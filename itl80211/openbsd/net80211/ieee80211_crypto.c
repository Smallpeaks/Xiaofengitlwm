/*
* Copyright (C) 2020  钟先耀
*
* This program is free software; you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation; either version 2 of the License, or
* (at your option) any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
* GNU General Public License for more details.
*/
/*    $OpenBSD: ieee80211_crypto.c,v 1.75 2019/08/16 19:53:32 procter Exp $    */

/*-
 * Copyright (c) 2008 Damien Bergamini <damien.bergamini@free.fr>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/malloc.h>
#include <sys/kernel.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/sysctl.h>
#ifdef __APPLE__
#include <sys/fcntl.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#endif

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>

#include <netinet/in.h>
#include <netinet/if_ether.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_priv.h>

#include <crypto/arc4.h>
#include <crypto/md5.h>
#include <crypto/sha1.h>
#include <crypto/sha2.h>
#include <crypto/hmac.h>
#include <crypto/aes.h>
#include <crypto/cmac.h>
#include <crypto/key_wrap.h>
#include <crypto/ec_p256_m31.h>

void    ieee80211_prf(const u_int8_t *, size_t, const u_int8_t *, size_t,
        const u_int8_t *, size_t, u_int8_t *, size_t);
void    ieee80211_derive_pmkid(enum ieee80211_akm, const u_int8_t *,
        const u_int8_t *, const u_int8_t *, u_int8_t *);

void
ieee80211_crypto_attach(struct _ifnet *ifp)
{
    struct ieee80211com *ic = (struct ieee80211com *)ifp;

    TAILQ_INIT(&ic->ic_pmksa);
    if (ic->ic_caps & IEEE80211_C_RSN) {
        ic->ic_rsnprotos = IEEE80211_PROTO_RSN;
        ic->ic_rsnakms = IEEE80211_AKM_PSK;
        ic->ic_rsnciphers = IEEE80211_CIPHER_CCMP;
        ic->ic_rsngroupcipher = IEEE80211_CIPHER_CCMP;
        ic->ic_rsngroupmgmtcipher = IEEE80211_CIPHER_BIP;
    }
    ic->ic_set_key = ieee80211_set_key;
    ic->ic_delete_key = ieee80211_delete_key;
#ifndef IEEE80211_STA_ONLY
    timeout_set(&ic->ic_tkip_micfail_timeout,
        ieee80211_michael_mic_failure_timeout, ic);
#endif
}

void
ieee80211_crypto_detach(struct _ifnet *ifp)
{
    XYLog("%s\n", __FUNCTION__);
	struct ieee80211com *ic = (struct ieee80211com *)ifp;
	struct ieee80211_pmk *pmk;

	/* purge the PMKSA cache */
	while ((pmk = TAILQ_FIRST(&ic->ic_pmksa)) != NULL) {
		TAILQ_REMOVE(&ic->ic_pmksa, pmk, pmk_next);
		explicit_bzero(pmk, sizeof(*pmk));
		free(pmk);
	}

	/* clear all group keys from memory */
	ieee80211_crypto_clear_groupkeys(ic);

	/* clear pre-shared key from memory */
	explicit_bzero(ic->ic_psk, IEEE80211_PMK_LEN);

#ifndef IEEE80211_STA_ONLY
	timeout_del(&ic->ic_tkip_micfail_timeout);
    timeout_free(&ic->ic_tkip_micfail_timeout);
#endif
}

/* MLD per-link group-key handling. Compiled on every target alongside the
 * shared node/key code paths that call it. */
void
ieee80211_mld_clear_groupkeys(struct ieee80211com *ic)
{
    for (int i = 0; i < ic->ic_mld_link_count; i++) {
        struct ieee80211_mld_link_info *link = &ic->ic_mld_links[i];
        for (int kid = 0; kid < IEEE80211_GROUP_NKID; kid++) {
            struct ieee80211_key *k = &link->keys[kid];
            if (k->k_cipher != IEEE80211_CIPHER_NONE)
                (*ic->ic_delete_key)(ic, link->ni, k);
            explicit_bzero(k, sizeof(*k));
        }
    }
}

static struct ieee80211_mld_link_info *
ieee80211_mld_key_link(struct ieee80211com *ic, const uint8_t *addr, int tx)
{
    for (int i = 0; i < ic->ic_mld_link_count; i++) {
        struct ieee80211_mld_link_info *link = &ic->ic_mld_links[i];
        if (link->assoc_accepted && link->ni != NULL &&
            IEEE80211_ADDR_EQ(addr, tx ? link->local_addr : link->ni->ni_macaddr))
            return link;
    }
    return NULL;
}

void
ieee80211_crypto_clear_groupkeys(struct ieee80211com *ic)
{
	int i;
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    ieee80211_mld_clear_groupkeys(ic);
#endif

	for (i = 0; i < IEEE80211_GROUP_NKID; i++) {
        struct ieee80211_key *k = &ic->ic_nw_keys[i];
        if (k->k_cipher != IEEE80211_CIPHER_NONE)
            (*ic->ic_delete_key)(ic, NULL, k);
        explicit_bzero(k, sizeof(*k));
    }
}

/*
 * Return the length in bytes of a cipher suite key (see Table 60).
 */
int
ieee80211_cipher_keylen(enum ieee80211_cipher cipher)
{
	switch (cipher) {
	case IEEE80211_CIPHER_WEP40:
		return 5;
	case IEEE80211_CIPHER_TKIP:
		return 32;
	case IEEE80211_CIPHER_CCMP:
		return 16;
	case IEEE80211_CIPHER_WEP104:
		return 13;
	case IEEE80211_CIPHER_BIP:
		return 16;
	case IEEE80211_CIPHER_BIP_GMAC_128:
		return 16;
	case IEEE80211_CIPHER_BIP_GMAC_256:
		return 32;
	case IEEE80211_CIPHER_CCMP_256:
	case IEEE80211_CIPHER_GCMP_256:
		return 32;
	case IEEE80211_CIPHER_GCMP_128:
		return 16;
	default:	/* unknown cipher */
		return 0;
	}
}

int
ieee80211_cipher_mmie_len(enum ieee80211_cipher cipher)
{
	switch (cipher) {
	case IEEE80211_CIPHER_BIP:
		return IEEE80211_MMIE_LEN;
	case IEEE80211_CIPHER_BIP_GMAC_128:
	case IEEE80211_CIPHER_BIP_GMAC_256:
		return 26;
	default:
		return 0;
	}
}

int
ieee80211_set_key(struct ieee80211com *ic, struct ieee80211_node *ni,
    struct ieee80211_key *k)
{
	int error;

	switch (k->k_cipher) {
    case IEEE80211_CIPHER_WEP40:
    case IEEE80211_CIPHER_WEP104:
        error = ieee80211_wep_set_key(ic, k);
        break;
    case IEEE80211_CIPHER_TKIP:
        error = ieee80211_tkip_set_key(ic, k);
        break;
    case IEEE80211_CIPHER_CCMP:
        error = ieee80211_ccmp_set_key(ic, k);
        break;
    case IEEE80211_CIPHER_BIP:
    case IEEE80211_CIPHER_BIP_GMAC_128:
    case IEEE80211_CIPHER_BIP_GMAC_256:
        error = ieee80211_bip_set_key(ic, k);
        break;
    default:
        /* should not get there */
        error = EINVAL;
    }

    if (error == 0)
        k->k_flags |= IEEE80211_KEY_SWCRYPTO;
    
    XYLog("%s kid=%d cipher=%d, error=%d\n", __FUNCTION__, k->k_id, k->k_cipher, error);

    return error;
}

void
ieee80211_delete_key(struct ieee80211com *ic, struct ieee80211_node *ni,
    struct ieee80211_key *k)
{
	switch (k->k_cipher) {
    case IEEE80211_CIPHER_WEP40:
    case IEEE80211_CIPHER_WEP104:
        ieee80211_wep_delete_key(ic, k);
        break;
    case IEEE80211_CIPHER_TKIP:
        ieee80211_tkip_delete_key(ic, k);
        break;
    case IEEE80211_CIPHER_CCMP:
        ieee80211_ccmp_delete_key(ic, k);
        break;
    case IEEE80211_CIPHER_BIP:
        ieee80211_bip_delete_key(ic, k);
        break;
    default:
        /* should not get there */
        break;
    }
    explicit_bzero(k, sizeof(*k));
}

struct ieee80211_key *
ieee80211_get_txkey(struct ieee80211com *ic, const struct ieee80211_frame *wh,
    struct ieee80211_node *ni)
{
	int kid;
	ni = ieee80211_mld_primary_node(ic, ni);

	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
        !IEEE80211_IS_MULTICAST(wh->i_addr1) &&
        ni->ni_rsncipher != IEEE80211_CIPHER_USEGROUP)
        return &ni->ni_pairwise_key;

#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (ni->ni_sae.sae_auth.mld) {
        struct ieee80211_mld_link_info *link =
            ieee80211_mld_key_link(ic, wh->i_addr2, 1);
        if (link == NULL)
            return NULL;
        kid = (ni->ni_flags & IEEE80211_NODE_MFP) ? link->igtk_kid : link->def_txkey;
        return &link->keys[kid];
    }
#endif
    /* All other cases (including WEP) use a group key. */
    if (ni->ni_flags & IEEE80211_NODE_MFP)
        kid = ic->ic_igtk_kid;
    else
        kid = ic->ic_def_txkey;

    return &ic->ic_nw_keys[kid];
}

struct ieee80211_key *
ieee80211_get_rxgroupkeys(struct ieee80211com *ic, const uint8_t *addr)
{
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (ic->ic_bss->ni_sae.sae_auth.mld) {
        struct ieee80211_mld_link_info *link = ieee80211_mld_key_link(ic, addr, 0);
        return link != NULL ? link->keys : NULL;
    }
#endif
    return ic->ic_nw_keys;
}

struct ieee80211_key *
ieee80211_get_rxkey(struct ieee80211com *ic, mbuf_t m,
    struct ieee80211_node *ni)
{
   struct ieee80211_key *k = NULL;
   struct ieee80211_frame *wh;
   u_int16_t kid;
   u_int8_t *ivp, *mmie;
   int hdrlen, firstkid, lastkid, mmie_len;
   struct ieee80211_key *groupkeys = ic->ic_nw_keys;

   ni = ieee80211_mld_primary_node(ic, ni);

   wh = mtod(m, struct ieee80211_frame *);
   if (IEEE80211_IS_MULTICAST(wh->i_addr1)) {
       groupkeys = ieee80211_get_rxgroupkeys(ic, wh->i_addr2);
       if (groupkeys == NULL)
           return NULL;
   }
   if ((ic->ic_flags & IEEE80211_F_RSNON) &&
       !IEEE80211_IS_MULTICAST(wh->i_addr1) &&
       ni->ni_rsncipher != IEEE80211_CIPHER_USEGROUP) {
       k = &ni->ni_pairwise_key;
   } else if (!IEEE80211_IS_MULTICAST(wh->i_addr1) ||
       (wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) !=
       IEEE80211_FC0_TYPE_MGT) {
       /* retrieve group data key id from IV field */
       hdrlen = ieee80211_get_hdrlen(wh);
       /* check that IV field is present */
       if (mbuf_len(m) < hdrlen + 4)
           return NULL;
       ivp = (u_int8_t *)wh + hdrlen;
       kid = ivp[3] >> 6;
       k = &groupkeys[kid];
   } else {
       /* retrieve the IGTK or BIGTK id using its cipher-specific MMIE */
       if ((wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK) ==
           IEEE80211_FC0_SUBTYPE_BEACON) {
           firstkid = 6;
           lastkid = 7;
       } else {
           firstkid = 4;
           lastkid = 5;
       }
       for (kid = firstkid; kid <= lastkid; kid++) {
           k = &groupkeys[kid];
           if ((firstkid == 6 && !(k->k_flags & IEEE80211_KEY_BIGTK)) ||
               (firstkid == 4 && !(k->k_flags & IEEE80211_KEY_IGTK)))
               continue;
           mmie_len = ieee80211_cipher_mmie_len(k->k_cipher);
           if (mmie_len == 0 || mbuf_len(m) < sizeof(*wh) + mmie_len)
               continue;
           /* management frames are contiguous in the receive path */
           mmie = (u_int8_t *)wh + mbuf_len(m) - mmie_len;
           if (mmie[0] != IEEE80211_ELEMID_MMIE ||
               mmie[1] != mmie_len - 2 || LE_READ_2(&mmie[2]) != kid)
               continue;
           return k;
       }
       return NULL;
   }

   return k;
}

mbuf_t
ieee80211_encrypt(struct ieee80211com *ic, mbuf_t m0,
    struct ieee80211_key *k)
{
    if ((k->k_flags & IEEE80211_KEY_SWCRYPTO) == 0) {
		XYLog("%s: BUG! key unset for sw crypto. k_id: %d k_cipher: %d k_flags: %d\n", __FUNCTION__, k->k_id, k->k_cipher, k->k_flags);
        mbuf_freem(m0);
        return NULL;
    }
    
    XYLog("%s kid=%d cipher=%d\n", __FUNCTION__, k->k_id, k->k_cipher);

	switch (k->k_cipher) {
	case IEEE80211_CIPHER_WEP40:
	case IEEE80211_CIPHER_WEP104:
		m0 = ieee80211_wep_encrypt(ic, m0, k);
		break;
	case IEEE80211_CIPHER_TKIP:
		m0 = ieee80211_tkip_encrypt(ic, m0, k);
		break;
	case IEEE80211_CIPHER_CCMP:
		m0 = ieee80211_ccmp_encrypt(ic, m0, k);
		break;
	case IEEE80211_CIPHER_BIP:
	case IEEE80211_CIPHER_BIP_GMAC_128:
	case IEEE80211_CIPHER_BIP_GMAC_256:
		m0 = ieee80211_bip_encap(ic, m0, k);
		break;
	default:
		/* should not get there */
		XYLog("%s: unsupported cipher 0x%x\n", __FUNCTION__,
		    k->k_cipher);
		mbuf_freem(m0);
		return NULL;
	}
	return m0;
}

mbuf_t
ieee80211_decrypt(struct ieee80211com *ic, mbuf_t m0,
    struct ieee80211_node *ni)
{
	struct ieee80211_key *k;

	/* find key for decryption */
    k = ieee80211_get_rxkey(ic, m0, ni);
    if (k == NULL || (k->k_flags & IEEE80211_KEY_SWCRYPTO) == 0) {
        mbuf_freem(m0);
        return NULL;
    }

    switch (k->k_cipher) {
    case IEEE80211_CIPHER_WEP40:
    case IEEE80211_CIPHER_WEP104:
        m0 = ieee80211_wep_decrypt(ic, m0, k);
        break;
    case IEEE80211_CIPHER_TKIP:
        m0 = ieee80211_tkip_decrypt(ic, m0, k);
        break;
    case IEEE80211_CIPHER_CCMP:
        m0 = ieee80211_ccmp_decrypt(ic, m0, k);
        break;
    case IEEE80211_CIPHER_BIP:
    case IEEE80211_CIPHER_BIP_GMAC_128:
    case IEEE80211_CIPHER_BIP_GMAC_256:
        m0 = ieee80211_bip_decap(ic, m0, k);
        break;
    default:
        /* key not defined */
        mbuf_freem(m0);
        m0 = NULL;
    }
    return m0;
}

/*
 * SHA1-based Pseudo-Random Function (see 8.5.1.1).
 */
void
ieee80211_prf(const u_int8_t *key, size_t key_len, const u_int8_t *label,
    size_t label_len, const u_int8_t *context, size_t context_len,
    u_int8_t *output, size_t len)
{
	HMAC_SHA1_CTX ctx;
    u_int8_t digest[SHA1_DIGEST_LENGTH];
    u_int8_t count;

    for (count = 0; len != 0; count++) {
        HMAC_SHA1_Init(&ctx, key, key_len);
        HMAC_SHA1_Update(&ctx, label, label_len);
        HMAC_SHA1_Update(&ctx, context, context_len);
        HMAC_SHA1_Update(&ctx, &count, 1);
        if (len < SHA1_DIGEST_LENGTH) {
            HMAC_SHA1_Final(digest, &ctx);
            /* truncate HMAC-SHA1 to len bytes */
            memcpy(output, digest, len);
            break;
        }
        HMAC_SHA1_Final(output, &ctx);
        output += SHA1_DIGEST_LENGTH;
        len -= SHA1_DIGEST_LENGTH;
    }
}

/*
 * SHA256-based Key Derivation Function (see 8.5.1.5.2).
 */
void
ieee80211_kdf(const u_int8_t *key, size_t key_len, const u_int8_t *label,
    size_t label_len, const u_int8_t *context, size_t context_len,
    u_int8_t *output, size_t len)
{
	HMAC_SHA256_CTX ctx;
    u_int8_t digest[SHA256_DIGEST_LENGTH];
    u_int16_t i, iter, length;

    length = htole16(len * NBBY);
    for (i = 1; len != 0; i++) {
        HMAC_SHA256_Init(&ctx, key, key_len);
        iter = htole16(i);
        HMAC_SHA256_Update(&ctx, (u_int8_t *)&iter, sizeof iter);
        HMAC_SHA256_Update(&ctx, label, label_len);
        HMAC_SHA256_Update(&ctx, context, context_len);
        HMAC_SHA256_Update(&ctx, (u_int8_t *)&length, sizeof length);
        if (len < SHA256_DIGEST_LENGTH) {
            HMAC_SHA256_Final(digest, &ctx);
            /* truncate HMAC-SHA-256 to len bytes */
            memcpy(output, digest, len);
            break;
        }
        HMAC_SHA256_Final(output, &ctx);
        output += SHA256_DIGEST_LENGTH;
        len -= SHA256_DIGEST_LENGTH;
    }
}


/*
 * IEEE 802.11r FT helper routines.
 *
 * FT-SAE uses the SAE PMK as the XXKey, derives PMK-R0 from
 * SSID || MDID || R0KH-ID || S0KH-ID, then PMK-R1 from R1KH-ID || S1KH-ID.
 * The 4-way handshake uses the FT-PTK KDF (SNonce || ANonce || BSSID ||
 * STA-ADDR).  Only the 256-bit/SHA-256 variant is implemented; FT-SAE-EXT
 * with a 32-byte PMK uses the same code path, while 384/512-bit PMKs are
 * deliberately rejected rather than silently truncated.
 */

static void
ieee80211_ft_hash(const u_int8_t *a, size_t alen,
    const u_int8_t *b, size_t blen,
    const u_int8_t *c, size_t clen,
    const u_int8_t *d, size_t dlen, u_int8_t *out)
{
	SHA2_CTX ctx;
	u_int8_t digest[SHA256_DIGEST_LENGTH];

	SHA256Init(&ctx);
	if (alen)
		SHA256Update(&ctx, a, alen);
	if (blen)
		SHA256Update(&ctx, b, blen);
	if (clen)
		SHA256Update(&ctx, c, clen);
	if (dlen)
		SHA256Update(&ctx, d, dlen);
	SHA256Final(digest, &ctx);
	memcpy(out, digest, IEEE80211_FT_PMK_NAME_LEN);
	explicit_bzero(digest, sizeof(digest));
	explicit_bzero(&ctx, sizeof(ctx));
}

void
ieee80211_ft_reset_keys(struct ieee80211_node *ni)
{
	struct ieee80211_ft *ft = &ni->ni_ft;

	ft->ft_pmk_r0_valid = 0;
	ft->ft_pmk_r1_valid = 0;
	ft->ft_r0kh_id_len = 0;
	ft->ft_r1kh_id_valid = 0;
	ft->ft_assoc_mdie_len = 0;
	ft->ft_assoc_ftie_len = 0;
	ft->ft_reassoc_complete = 0;
	explicit_bzero(ft->ft_pmk_r0, sizeof(ft->ft_pmk_r0));
	explicit_bzero(ft->ft_pmk_r1, sizeof(ft->ft_pmk_r1));
	explicit_bzero(ft->ft_pmk_r0_name, sizeof(ft->ft_pmk_r0_name));
	explicit_bzero(ft->ft_pmk_r1_name, sizeof(ft->ft_pmk_r1_name));
	explicit_bzero(ft->ft_r0kh_id, sizeof(ft->ft_r0kh_id));
	explicit_bzero(ft->ft_r1kh_id, sizeof(ft->ft_r1kh_id));
}

int
ieee80211_ft_parse_mdie(struct ieee80211_ft *ft, const u_int8_t *mdie)
{
	if (ft == NULL || mdie == NULL ||
	    mdie[0] != IEEE80211_ELEMID_MDE || mdie[1] < 3)
		return -1;
	memcpy(ft->ft_mdid, mdie + 2, IEEE80211_FT_MDID_LEN);
	ft->ft_capab = mdie[4];
	ft->ft_mdid_valid = 1;
	return 0;
}

static int
ieee80211_ft_parse_subelems(struct ieee80211_ft *ft, const u_int8_t *frm,
    size_t len)
{
	const u_int8_t *p = frm, *end = frm + len;

	while (p + 2 <= end) {
		if (p + 2 + p[1] > end)
			return -1;
		switch (p[0]) {
		case IEEE80211_FTIE_SUBELEM_R1KH_ID:
			if (p[1] != IEEE80211_FT_R1KH_ID_LEN)
				return -1;
			memcpy(ft->ft_r1kh_id, p + 2, IEEE80211_FT_R1KH_ID_LEN);
			ft->ft_r1kh_id_valid = 1;
			break;
		case IEEE80211_FTIE_SUBELEM_R0KH_ID:
			/*
			 * Hostapd omits this subelement when ft_r0_key_holder is
			 * unset, and RFC 8180 permits an empty R0KH-ID.  Treat both
			 * forms as a zero-length identity rather than rejecting the
			 * association; the KDF context then carries len=0.
			 */
			if (p[1] > IEEE80211_FT_R0KH_ID_MAX)
				return -1;
			memcpy(ft->ft_r0kh_id, p + 2, p[1]);
			ft->ft_r0kh_id_len = p[1];
			break;
		default:
			break;
		}
		p += 2 + p[1];
	}
	return 0;
}

/*
 * Parse an FTIE.  store selects whether this is the (Re)Association Response
 * FTIE that must be replayed byte-for-byte in Message 2 and validated against
 * Message 3.  Nonces and the MIC are not interpreted here; for initial FT
 * association the AP sends zero nonces/MIC and the FTIE is only an identity
 * and PMK-name carrier.
 */
int
ieee80211_ft_parse_ftie(struct ieee80211_ft *ft, const u_int8_t *ftie,
    int store)
{
	const u_int8_t *opt, *end;
	size_t len;

	if (ft == NULL || ftie == NULL || ftie[0] != IEEE80211_ELEMID_FTE)
		return -1;
	len = 2 + ftie[1];
	if (ftie[1] < IEEE80211_FTIE_FIXED_LEN ||
	    len > IEEE80211_FTIE_MAX_LEN)
		return -1;
	opt = ftie + 2 + IEEE80211_FTIE_FIXED_LEN;
	end = ftie + len;
	if (ieee80211_ft_parse_subelems(ft, opt, end - opt) != 0)
		return -1;
	if (store) {
		memcpy(ft->ft_assoc_ftie, ftie, len);
		ft->ft_assoc_ftie_len = len;
	}
	return 0;
}

int
ieee80211_ft_store_assoc_ies(struct ieee80211_node *ni,
    const u_int8_t *mdie, const u_int8_t *ftie)
{
	struct ieee80211_ft *ft = &ni->ni_ft;

	ft->ft_assoc_mdie_len = 0;
	ft->ft_assoc_ftie_len = 0;
	if (mdie == NULL || ftie == NULL)
		return -1;
	if (mdie[1] < 3 || 2 + mdie[1] > IEEE80211_MDIE_LEN)
		return -1;
	if (ieee80211_ft_parse_mdie(ft, mdie) != 0 ||
	    ieee80211_ft_parse_ftie(ft, ftie, 1) != 0)
		return -1;
	if (!ft->ft_r1kh_id_valid)
		return -1;
	memcpy(ft->ft_assoc_mdie, mdie, 2 + mdie[1]);
	ft->ft_assoc_mdie_len = 2 + mdie[1];
	return 0;
}

int
ieee80211_ft_validate_assoc_ies(struct ieee80211_node *ni,
    const u_int8_t *mdie, const u_int8_t *ftie)
{
	const struct ieee80211_ft *ft = &ni->ni_ft;

	/*
	 * Hostapd's initial FT 4-way message 3 carries the FTIE but not the
	 * MDIE (kde_len allocates only FTIE+PMKR1Name).  Therefore the MDIE
	 * is optional here: when present it must match the association
	 * response exactly, when absent only the FTIE is checked.  Requiring
	 * the MDIE unconditionally rejects every interoperable FT-SAE AP.
	 */
	if (ft->ft_assoc_ftie_len == 0 || ftie == NULL)
		return -1;
	if (2 + ftie[1] != ft->ft_assoc_ftie_len ||
	    memcmp(ftie, ft->ft_assoc_ftie, ft->ft_assoc_ftie_len) != 0)
		return -1;
	if (mdie != NULL &&
	    (ft->ft_assoc_mdie_len == 0 ||
	     2 + mdie[1] != ft->ft_assoc_mdie_len ||
	     memcmp(mdie, ft->ft_assoc_mdie, ft->ft_assoc_mdie_len) != 0))
		return -1;
	return 0;
}

int
ieee80211_ft_validate_rsn_pmkid(const u_int8_t *rsnie, size_t len,
    const u_int8_t *pmk_r1_name)
{
	const u_int8_t *p, *end;
	u_int16_t count;

	if (rsnie == NULL || len < 2 || rsnie[0] != IEEE80211_ELEMID_RSN ||
	    2 + rsnie[1] > len)
		return -1;
	p = rsnie + 2;
	end = p + rsnie[1];
	if (end - p < 8)
		return -1;
	p += 2;			/* version */
	p += 4;			/* group cipher */
	count = LE_READ_2(p); p += 2;
	if (count > (end - p) / 4)
		return -1;
	p += 4 * count;		/* pairwise list */
	if (end - p < 2)
		return -1;
	count = LE_READ_2(p); p += 2;
	if (count > (end - p) / 4)
		return -1;
	p += 4 * count;		/* AKM list */
	if (end - p < 4)
		return -1;
	p += 2;			/* RSN capabilities */
	count = LE_READ_2(p); p += 2;
	if (count != 1 || (size_t)(end - p) < IEEE80211_PMKID_LEN)
		return -1;
	return timingsafe_bcmp(p, pmk_r1_name, IEEE80211_PMKID_LEN) == 0 ? 0 : -1;
}

int
ieee80211_ft_validate_reassoc_resp(struct ieee80211com *ic,
    struct ieee80211_node *ni, const u_int8_t *rsnie, size_t rsnie_len,
    const u_int8_t *mdie, const u_int8_t *ftie, const u_int8_t *rsnxe,
    size_t rsnxe_len)
{
	struct ieee80211_ft_roam *roam = &ic->ic_ft_roam;
	struct ieee80211_ft parsed;
	u_int8_t mic[EAPOL_KEY_MIC_LEN];
	size_t ftie_len;

	if (roam->active == 0 || roam->state != IEEE80211_FT_ROAM_WAIT_REASSOC ||
	    roam->ptk_valid == 0 || rsnie == NULL || mdie == NULL ||
	    ftie == NULL || ftie[0] != IEEE80211_ELEMID_FTE)
		return -1;
	ftie_len = 2 + ftie[1];
	if (ftie[1] < IEEE80211_FTIE_FIXED_LEN ||
	    ftie_len > IEEE80211_FTIE_MAX_LEN)
		return -1;

	/*
	 * Reassociation Response uses the same 16-octet MIC as AKM 9/25.
	 * The IE count covers the elements actually present (RSNE, MDIE,
	 * FTIE and optionally RSNXE).  Hostap sets the RSNXE-Used bit from
	 * its SAE PWE configuration independently of whether it appends the
	 * element, so only reject the dangerous direction: a set bit with no
	 * element to feed into the MIC calculation.
	 */
	{
		int rsnxe_used = (ftie[2] &
		    IEEE80211_FTE_MIC_CTRL_RSNXE_USED) != 0;

		if ((ftie[2] & IEEE80211_FTE_MIC_CTRL_MIC_LEN_MASK) !=
		    (IEEE80211_FTE_MIC_LEN_16 <<
		     IEEE80211_FTE_MIC_CTRL_MIC_LEN_SHIFT) ||
		    ftie[3] != 3 + (rsnxe != NULL ? 1 : 0) ||
		    (rsnxe_used && rsnxe == NULL) ||
		    (rsnxe != NULL && rsnxe_len < 3))
			return -1;
	}

	memset(&parsed, 0, sizeof(parsed));
	if (ieee80211_ft_parse_mdie(&parsed, mdie) != 0 ||
	    ieee80211_ft_parse_ftie(&parsed, ftie, 0) != 0)
		return -1;

	if (memcmp(parsed.ft_mdid, roam->mdid, IEEE80211_FT_MDID_LEN) != 0)
		return -1;
	if (memcmp(parsed.ft_r0kh_id, roam->r0kh_id,
	    roam->r0kh_id_len) != 0 ||
	    parsed.ft_r0kh_id_len != roam->r0kh_id_len)
		return -1;
	if (!parsed.ft_r1kh_id_valid || !roam->r1kh_id_valid ||
	    memcmp(parsed.ft_r1kh_id, roam->r1kh_id,
	    IEEE80211_FT_R1KH_ID_LEN) != 0)
		return -1;

	/* struct rsn_ftie: MIC Control[2] || MIC[16] ||
	 *                  ANonce[32] || SNonce[32]. */
	if (memcmp(ftie + 20, roam->anonce, EAPOL_KEY_NONCE_LEN) != 0 ||
	    memcmp(ftie + 52, roam->snonce, EAPOL_KEY_NONCE_LEN) != 0)
		return -1;

	if (ieee80211_ft_validate_rsn_pmkid(rsnie, rsnie_len,
	    roam->pmk_r1_name) != 0)
		return -1;
	{
		struct ieee80211_rsnparams rsn;
		if (ieee80211_parse_rsn(ic, rsnie, &rsn) != 0 ||
		    (rsn.rsn_akms & roam->akm) == 0 ||
		    (rsn.rsn_ciphers & IEEE80211_CIPHER_CCMP) == 0 ||
		    rsn.rsn_groupcipher != IEEE80211_CIPHER_CCMP ||
		    (rsn.rsn_caps & IEEE80211_RSNCAP_MFPC) == 0)
			return -1;
	}

	if (ieee80211_ft_mic((enum ieee80211_akm)roam->akm, roam->ptk.kck,
	    ic->ic_myaddr, ni->ni_macaddr, 6, rsnie, rsnie_len, mdie,
	    2 + mdie[1], ftie, ftie_len, rsnxe, rsnxe_len, mic) != 0)
		return -1;

	if (timingsafe_bcmp(mic, ftie + 4, EAPOL_KEY_MIC_LEN) != 0) {
		XYLog("%s: FT-SAE Reassociation Response MIC mismatch\n",
		    __func__);
		return -1;
	}
	return 0;
}

int
ieee80211_ft_derive_keys(struct ieee80211_node *ni, const u_int8_t *xxkey,
    const u_int8_t *s0kh_id)
{
	struct ieee80211_ft *ft = &ni->ni_ft;
	u_int8_t ctx[1 + IEEE80211_NWID_LEN + IEEE80211_FT_MDID_LEN + 1 +
	    IEEE80211_FT_R0KH_ID_MAX + IEEE80211_ADDR_LEN];
	u_int8_t r0data[IEEE80211_FT_PMK_LEN + 16];
	u_int8_t *p;
	int len;

	if (xxkey == NULL || s0kh_id == NULL || !ft->ft_mdid_valid ||
	    !ft->ft_r1kh_id_valid || ni->ni_esslen > IEEE80211_NWID_LEN)
		return -1;

	p = ctx;
	*p++ = ni->ni_esslen;
	memcpy(p, ni->ni_essid, ni->ni_esslen); p += ni->ni_esslen;
	memcpy(p, ft->ft_mdid, IEEE80211_FT_MDID_LEN);
	p += IEEE80211_FT_MDID_LEN;
	*p++ = ft->ft_r0kh_id_len;
	memcpy(p, ft->ft_r0kh_id, ft->ft_r0kh_id_len);
	p += ft->ft_r0kh_id_len;
	memcpy(p, s0kh_id, IEEE80211_ADDR_LEN);
	p += IEEE80211_ADDR_LEN;

	ieee80211_kdf(xxkey, IEEE80211_PMK_LEN, (const u_int8_t *)"FT-R0",
	    5, ctx, p - ctx, r0data, sizeof(r0data));
	memcpy(ft->ft_pmk_r0, r0data, IEEE80211_FT_PMK_LEN);
	ieee80211_ft_hash((const u_int8_t *)"FT-R0N", 6,
	    r0data + IEEE80211_FT_PMK_LEN, 16, NULL, 0, NULL, 0,
	    ft->ft_pmk_r0_name);
	ft->ft_pmk_r0_valid = 1;

	/* PMK-R1 = KDF(PMK-R0, "FT-R1", R1KH-ID || S1KH-ID) */
	len = IEEE80211_FT_R1KH_ID_LEN + IEEE80211_ADDR_LEN;
	memcpy(ctx, ft->ft_r1kh_id, IEEE80211_FT_R1KH_ID_LEN);
	memcpy(ctx + IEEE80211_FT_R1KH_ID_LEN, s0kh_id, IEEE80211_ADDR_LEN);
	ieee80211_kdf(ft->ft_pmk_r0, IEEE80211_FT_PMK_LEN,
	    (const u_int8_t *)"FT-R1", 5, ctx, len, ft->ft_pmk_r1,
	    IEEE80211_FT_PMK_LEN);

	/* PMKR1Name = Truncate-128(SHA256("FT-R1N" || PMKR0Name ||
	 *                                R1KH-ID || S1KH-ID)) */
	ieee80211_ft_hash((const u_int8_t *)"FT-R1N", 6,
	    ft->ft_pmk_r0_name, IEEE80211_FT_PMK_NAME_LEN,
	    ft->ft_r1kh_id, IEEE80211_FT_R1KH_ID_LEN, s0kh_id,
	    IEEE80211_ADDR_LEN, ft->ft_pmk_r1_name);
	ft->ft_pmk_r1_valid = 1;

	explicit_bzero(r0data, sizeof(r0data));
	explicit_bzero(ctx, sizeof(ctx));
	return 0;
}

void
ieee80211_ft_derive_r1(const u_int8_t *pmk_r0, const u_int8_t *pmk_r0_name,
    const u_int8_t *r1kh_id, const u_int8_t *s1kh_id, u_int8_t *pmk_r1,
    u_int8_t *pmk_r1_name)
{
	u_int8_t ctx[IEEE80211_FT_R1KH_ID_LEN + IEEE80211_ADDR_LEN];

	if (pmk_r0 == NULL || pmk_r0_name == NULL || r1kh_id == NULL ||
	    s1kh_id == NULL || pmk_r1 == NULL || pmk_r1_name == NULL)
		return;

	/* PMK-R1 = KDF(PMK-R0, "FT-R1", R1KH-ID || S1KH-ID) */
	memcpy(ctx, r1kh_id, IEEE80211_FT_R1KH_ID_LEN);
	memcpy(ctx + IEEE80211_FT_R1KH_ID_LEN, s1kh_id, IEEE80211_ADDR_LEN);
	ieee80211_kdf(pmk_r0, IEEE80211_FT_PMK_LEN,
	    (const u_int8_t *)"FT-R1", 5, ctx, sizeof(ctx), pmk_r1,
	    IEEE80211_FT_PMK_LEN);

	/* PMKR1Name = Truncate-128(SHA256("FT-R1N" || PMKR0Name ||
	 *                                  R1KH-ID || S1KH-ID)) */
	ieee80211_ft_hash((const u_int8_t *)"FT-R1N", 6,
	    pmk_r0_name, IEEE80211_FT_PMK_NAME_LEN,
	    r1kh_id, IEEE80211_FT_R1KH_ID_LEN, s1kh_id,
	    IEEE80211_ADDR_LEN, pmk_r1_name);
	explicit_bzero(ctx, sizeof(ctx));
}

/*
 * Compute the FT MIC (802.11-2020 12.8.5.3).  The input is exactly:
 * STA-ADDR || AP-ADDR || Transaction Sequence Number || RSNE || MDIE ||
 * FTIE (MIC field zeroed) || optional RSNXE.
 * AKM 9 uses AES-128-CMAC; AKM 25 uses HMAC-SHA-256 truncated to 128 bits.
 */
int
ieee80211_ft_mic(enum ieee80211_akm akm, const u_int8_t *kck,
    const u_int8_t *sta_addr, const u_int8_t *ap_addr, u_int8_t seq,
    const u_int8_t *rsne, size_t rsne_len, const u_int8_t *mdie,
    size_t mdie_len, const u_int8_t *ftie, size_t ftie_len,
    const u_int8_t *rsnxe, size_t rsnxe_len, u_int8_t *mic)
{
	u_int8_t zero_ftie[IEEE80211_FTIE_MAX_LEN];
	u_int8_t digest[SHA256_DIGEST_LENGTH];
	AES_CMAC_CTX cmac;
	HMAC_SHA256_CTX hmac;

	if (kck == NULL || sta_addr == NULL || ap_addr == NULL || ftie == NULL ||
	    mic == NULL || ftie_len < 2 + IEEE80211_FTIE_FIXED_LEN ||
	    ftie_len > sizeof(zero_ftie))
		return -1;

	memcpy(zero_ftie, ftie, ftie_len);
	memset(zero_ftie + 4, 0, EAPOL_KEY_MIC_LEN);

	if (akm == IEEE80211_AKM_FT_SAE) {
		AES_CMAC_Init(&cmac);
		AES_CMAC_SetKey(&cmac, kck);
	} else if (akm == IEEE80211_AKM_FT_SAE_EXT) {
		HMAC_SHA256_Init(&hmac, kck, 16);
	} else {
		return -1;
	}

	/* Keep the two contexts in a union-compatible layout by branching. */
	if (akm == IEEE80211_AKM_FT_SAE) {
		AES_CMAC_Update(&cmac, sta_addr, IEEE80211_ADDR_LEN);
		AES_CMAC_Update(&cmac, ap_addr, IEEE80211_ADDR_LEN);
		AES_CMAC_Update(&cmac, &seq, 1);
		if (rsne_len)
			AES_CMAC_Update(&cmac, rsne, rsne_len);
		if (mdie_len)
			AES_CMAC_Update(&cmac, mdie, mdie_len);
		AES_CMAC_Update(&cmac, zero_ftie, ftie_len);
		if (rsnxe_len)
			AES_CMAC_Update(&cmac, rsnxe, rsnxe_len);
		AES_CMAC_Final(mic, &cmac);
	} else {
		HMAC_SHA256_Update(&hmac, sta_addr, IEEE80211_ADDR_LEN);
		HMAC_SHA256_Update(&hmac, ap_addr, IEEE80211_ADDR_LEN);
		HMAC_SHA256_Update(&hmac, &seq, 1);
		if (rsne_len)
			HMAC_SHA256_Update(&hmac, rsne, rsne_len);
		if (mdie_len)
			HMAC_SHA256_Update(&hmac, mdie, mdie_len);
		HMAC_SHA256_Update(&hmac, zero_ftie, ftie_len);
		if (rsnxe_len)
			HMAC_SHA256_Update(&hmac, rsnxe, rsnxe_len);
		HMAC_SHA256_Final(digest, &hmac);
		memcpy(mic, digest, EAPOL_KEY_MIC_LEN);
	}
#undef FT_MIC_ADD

	explicit_bzero(zero_ftie, sizeof(zero_ftie));
	explicit_bzero(digest, sizeof(digest));
	explicit_bzero(&cmac, sizeof(cmac));
	explicit_bzero(&hmac, sizeof(hmac));
	return 0;
}

void
ieee80211_ft_derive_ptk(const u_int8_t *pmk_r1, const u_int8_t *aa,
    const u_int8_t *spa, const u_int8_t *anonce, const u_int8_t *snonce,
    struct ieee80211_ptk *ptk)
{
	u_int8_t buf[2 * EAPOL_KEY_NONCE_LEN + 2 * IEEE80211_ADDR_LEN];

	/* SNonce || ANonce || BSSID || STA-ADDR */
	memcpy(buf, snonce, EAPOL_KEY_NONCE_LEN);
	memcpy(buf + EAPOL_KEY_NONCE_LEN, anonce, EAPOL_KEY_NONCE_LEN);
	memcpy(buf + 2 * EAPOL_KEY_NONCE_LEN, aa, IEEE80211_ADDR_LEN);
	memcpy(buf + 2 * EAPOL_KEY_NONCE_LEN + IEEE80211_ADDR_LEN, spa,
	    IEEE80211_ADDR_LEN);
	ieee80211_kdf(pmk_r1, IEEE80211_FT_PMK_LEN, (const u_int8_t *)"FT-PTK",
	    6, buf, sizeof(buf), (u_int8_t *)ptk,
	    MIN(48, sizeof(*ptk)));
	static_assert(sizeof(struct ieee80211_ptk) >= 48, "FT CCMP PTK size");
}

u_int8_t *
ieee80211_ft_add_mdie(u_int8_t *frm, const struct ieee80211_node *ni)
{
	const struct ieee80211_ft *ft = &ni->ni_ft;

	if (ft->ft_assoc_mdie_len != 0) {
		memcpy(frm, ft->ft_assoc_mdie, ft->ft_assoc_mdie_len);
		return frm + ft->ft_assoc_mdie_len;
	}
	if (!ft->ft_mdid_valid)
		return frm;
	*frm++ = IEEE80211_ELEMID_MDE;
	*frm++ = 3;
	memcpy(frm, ft->ft_mdid, IEEE80211_FT_MDID_LEN); frm += IEEE80211_FT_MDID_LEN;
	*frm++ = ft->ft_capab;
	return frm;
}

u_int8_t *
ieee80211_ft_add_ftie(u_int8_t *frm, const struct ieee80211_node *ni)
{
	const struct ieee80211_ft *ft = &ni->ni_ft;

	if (ft->ft_assoc_ftie_len == 0)
		return frm;
	memcpy(frm, ft->ft_assoc_ftie, ft->ft_assoc_ftie_len);
	return frm + ft->ft_assoc_ftie_len;
}

/*
 * Derive Pairwise Transient Key (PTK) (see 8.5.1.2).
 */
void
ieee80211_derive_ptk(enum ieee80211_akm akm, const u_int8_t *pmk,
    const u_int8_t *aa, const u_int8_t *spa, const u_int8_t *anonce,
    const u_int8_t *snonce, struct ieee80211_ptk *ptk)
{
    u_int8_t buf[2 * IEEE80211_ADDR_LEN + 2 * EAPOL_KEY_NONCE_LEN];
    int ret;

    /* Min(AA,SPA) || Max(AA,SPA) */
    ret = memcmp(aa, spa, IEEE80211_ADDR_LEN) < 0;
    memcpy(&buf[ 0], ret ? aa : spa, IEEE80211_ADDR_LEN);
    memcpy(&buf[ 6], ret ? spa : aa, IEEE80211_ADDR_LEN);

    /* Min(ANonce,SNonce) || Max(ANonce,SNonce) */
    ret = memcmp(anonce, snonce, EAPOL_KEY_NONCE_LEN) < 0;
    memcpy(&buf[12], ret ? anonce : snonce, EAPOL_KEY_NONCE_LEN);
    memcpy(&buf[44], ret ? snonce : anonce, EAPOL_KEY_NONCE_LEN);

    if (ieee80211_is_sha256_akm(akm)) {
        ieee80211_kdf(pmk, IEEE80211_PMK_LEN,
            (const u_int8_t *)"Pairwise key expansion",
            22 /* KDF omits \0 */, buf, sizeof buf, (u_int8_t *)ptk,
            /* expected output size of 48 is mixed into hash */
            MIN(48, sizeof(*ptk)));
        static_assert(sizeof(struct ieee80211_ptk) >= 48, "CCMP PTK size");
    } else {
        ieee80211_prf(pmk, IEEE80211_PMK_LEN,
            (const u_int8_t *)"Pairwise key expansion",
            23 /* PRF uses \0 */, buf, sizeof buf, (u_int8_t *)ptk,
            sizeof(*ptk));
    }
}

static void
ieee80211_pmkid_sha1(const u_int8_t *pmk, const u_int8_t *aa,
    const u_int8_t *spa, u_int8_t *pmkid)
{
	HMAC_SHA1_CTX ctx;
	u_int8_t digest[SHA1_DIGEST_LENGTH];

	HMAC_SHA1_Init(&ctx, pmk, IEEE80211_PMK_LEN);
	HMAC_SHA1_Update(&ctx, (const u_int8_t *)"PMK Name", 8);
	HMAC_SHA1_Update(&ctx, aa, IEEE80211_ADDR_LEN);
	HMAC_SHA1_Update(&ctx, spa, IEEE80211_ADDR_LEN);
	HMAC_SHA1_Final(digest, &ctx);
	/* use the first 128 bits of HMAC-SHA1 */
	memcpy(pmkid, digest, IEEE80211_PMKID_LEN);
}

static void
ieee80211_pmkid_sha256(const u_int8_t *pmk, const u_int8_t *aa,
    const u_int8_t *spa, u_int8_t *pmkid)
{
	HMAC_SHA256_CTX ctx;
	u_int8_t digest[SHA256_DIGEST_LENGTH];

	HMAC_SHA256_Init(&ctx, pmk, IEEE80211_PMK_LEN);
	HMAC_SHA256_Update(&ctx, (uint8_t *)"PMK Name", 8);
	HMAC_SHA256_Update(&ctx, aa, IEEE80211_ADDR_LEN);
	HMAC_SHA256_Update(&ctx, spa, IEEE80211_ADDR_LEN);
	HMAC_SHA256_Final(digest, &ctx);
	/* use the first 128 bits of HMAC-SHA-256 */
	memcpy(pmkid, digest, IEEE80211_PMKID_LEN);
}

/*
 * Derive Pairwise Master Key Identifier (PMKID) (see 8.5.1.2).
 */
void
ieee80211_derive_pmkid(enum ieee80211_akm akm, const u_int8_t *pmk,
    const u_int8_t *aa, const u_int8_t *spa, u_int8_t *pmkid)
{
	if (ieee80211_is_sha256_akm(akm))
		ieee80211_pmkid_sha256(pmk, aa, spa, pmkid);
	else
		ieee80211_pmkid_sha1(pmk, aa, spa, pmkid);
}


int
ieee80211_owe_prepare(struct ieee80211_node *ni)
{
    const br_ec_impl *ec = &br_ec_p256_m31;
    const unsigned char *order;
    size_t order_len;
    uint8_t point[65], bits;
    int i, tries;

    explicit_bzero(&ni->ni_owe, sizeof(ni->ni_owe));
    explicit_bzero(ni->ni_pmk, sizeof(ni->ni_pmk));
    explicit_bzero(ni->ni_pmkid, sizeof(ni->ni_pmkid));
    ni->ni_flags &= ~(IEEE80211_NODE_PMK | IEEE80211_NODE_PMKID);
    order = ec->order(BR_EC_secp192r1, &order_len);
    for (tries = 0; tries < 100; tries++) {
        arc4random_buf(ni->ni_owe.private_key, sizeof(ni->ni_owe.private_key));
        bits = 0;
        for (i = 0; i < 32; i++)
            bits |= ni->ni_owe.private_key[i];
        if (bits && memcmp(ni->ni_owe.private_key, order, order_len) < 0)
            break;
    }
    if (tries == 100 || ec->mulgen(point, ni->ni_owe.private_key, 32,
            BR_EC_secp192r1) != sizeof(point)) {
        explicit_bzero(&ni->ni_owe, sizeof(ni->ni_owe));
        explicit_bzero(point, sizeof(point));
        return EINVAL;
    }
    memcpy(ni->ni_owe.public_key, point + 1, IEEE80211_OWE_PUBLIC_LEN);
    ni->ni_owe.state = 1;
    explicit_bzero(point, sizeof(point));
    return 0;
}

int
ieee80211_owe_process_response(struct ieee80211_node *ni,
    const uint8_t *ies, size_t len)
{
    const uint8_t *dh = NULL;
    uint8_t point[65] = {}, salt[66] = {}, prk[32] = {}, hash[32] = {};
    const uint8_t counter = 1;
    SHA2_CTX sha;
    HMAC_SHA256_CTX hmac;
    int error = EINVAL;

    if (ni->ni_owe.state != 1)
        goto out;
    while (len != 0) {
        if (len < 2 || (size_t)ies[1] + 2 > len)
            goto out;
        if (ies[0] == IEEE80211_ELEMID_EXTENSION && ies[1] >= 1 &&
            ies[2] == IEEE80211_ELEMID_EXT_OWE_DH_PARAM) {
            if (dh != NULL || ies[1] != IEEE80211_OWE_IE_LEN - 2)
                goto out;
            dh = ies;
        }
        len -= ies[1] + 2;
        ies += ies[1] + 2;
    }
    if (dh == NULL || LE_READ_2(dh + 3) != IEEE80211_OWE_GROUP ||
        !br_ec_p256_hnp_point(point, dh + 5, 0) ||
        !br_ec_p256_m31.mul(point, sizeof(point), ni->ni_owe.private_key,
            sizeof(ni->ni_owe.private_key), BR_EC_secp192r1))
        goto out;

    /* RFC 8110: HKDF-extract(C || A || group, x-coordinate shared secret). */
    memcpy(salt, ni->ni_owe.public_key, 32);
    memcpy(salt + 32, dh + 5, 32);
    LE_WRITE_2(salt + 64, IEEE80211_OWE_GROUP);
    HMAC_SHA256_Init(&hmac, salt, sizeof(salt));
    HMAC_SHA256_Update(&hmac, point + 1, 32);
    HMAC_SHA256_Final(prk, &hmac);
    HMAC_SHA256_Init(&hmac, prk, sizeof(prk));
    HMAC_SHA256_Update(&hmac, (const uint8_t *)"OWE Key Generation", 18);
    HMAC_SHA256_Update(&hmac, &counter, 1);
    HMAC_SHA256_Final(ni->ni_pmk, &hmac);
    SHA256Init(&sha);
    SHA256Update(&sha, salt, 64);
    SHA256Final(hash, &sha);
    memcpy(ni->ni_pmkid, hash, IEEE80211_PMKID_LEN);
    ni->ni_flags |= IEEE80211_NODE_PMK;
    ni->ni_owe.state = 2;
    error = 0;
out:
    explicit_bzero(ni->ni_owe.private_key, sizeof(ni->ni_owe.private_key));
    if (error) {
        explicit_bzero(&ni->ni_owe, sizeof(ni->ni_owe));
        explicit_bzero(ni->ni_pmk, sizeof(ni->ni_pmk));
        explicit_bzero(ni->ni_pmkid, sizeof(ni->ni_pmkid));
        ni->ni_flags &= ~(IEEE80211_NODE_PMK | IEEE80211_NODE_PMKID);
    }
    explicit_bzero(point, sizeof(point));
    explicit_bzero(salt, sizeof(salt));
    explicit_bzero(prk, sizeof(prk));
    explicit_bzero(hash, sizeof(hash));
    explicit_bzero(&hmac, sizeof(hmac));
    explicit_bzero(&sha, sizeof(sha));
    return error;
}

typedef union _ANY_CTX {
	HMAC_MD5_CTX	md5;
	HMAC_SHA1_CTX	sha1;
	HMAC_SHA256_CTX	sha256;
	AES_CMAC_CTX	cmac;
} ANY_CTX;

/*
 * Compute the Key MIC field of an EAPOL-Key frame using the specified Key
 * Confirmation Key (KCK).  The hash function can be HMAC-MD5, HMAC-SHA1
 * or AES-128-CMAC depending on the descriptor version and negotiated AKM.
 * OWE group 19 uses HMAC-SHA-256 truncated to 128 bits (RFC 8110).
 */
void
ieee80211_eapol_key_mic(struct ieee80211_eapol_key *key, const u_int8_t *kck,
    u_int32_t akm)
{
    XYLog("%s\n", __FUNCTION__);
	u_int8_t digest[SHA256_DIGEST_LENGTH];
	ANY_CTX ctx;	/* XXX off stack? */
	u_int len;

	len = BE_READ_2(key->len) + 4;

    switch (BE_READ_2(key->info) & EAPOL_KEY_VERSION_MASK) {
    case EAPOL_KEY_DESC_V1:
        HMAC_MD5_Init(&ctx.md5, kck, 16);
        HMAC_MD5_Update(&ctx.md5, (u_int8_t *)key, len);
        HMAC_MD5_Final(key->mic, &ctx.md5);
        break;
    case EAPOL_KEY_DESC_V2:
        HMAC_SHA1_Init(&ctx.sha1, kck, 16);
        HMAC_SHA1_Update(&ctx.sha1, (u_int8_t *)key, len);
        HMAC_SHA1_Final(digest, &ctx.sha1);
        /* truncate HMAC-SHA1 to its 128 MSBs */
        memcpy(key->mic, digest, EAPOL_KEY_MIC_LEN);
        break;
    case EAPOL_KEY_DESC_USE_AKM:
        if (akm == IEEE80211_AKM_OWE ||
            akm == IEEE80211_AKM_FT_SAE_EXT) {
            /*
             * OWE and FT-SAE-EXT-KDF use an AKM-defined HMAC-SHA-256 MIC.
             * FT-SAE (AKM 9) stays on AES-CMAC, as does ordinary SAE.
             */
            HMAC_SHA256_Init(&ctx.sha256, kck, 16);
            HMAC_SHA256_Update(&ctx.sha256, (u_int8_t *)key, len);
            HMAC_SHA256_Final(digest, &ctx.sha256);
            memcpy(key->mic, digest, EAPOL_KEY_MIC_LEN);
            break;
        }
        /* FALLTHROUGH */
    case EAPOL_KEY_DESC_V3:
        AES_CMAC_Init(&ctx.cmac);
        AES_CMAC_SetKey(&ctx.cmac, kck);
        AES_CMAC_Update(&ctx.cmac, (u_int8_t *)key, len);
        AES_CMAC_Final(key->mic, &ctx.cmac);
        break;
    }
}

/*
 * Check the MIC of a received EAPOL-Key frame using the specified Key
 * Confirmation Key (KCK).
 */
int
ieee80211_eapol_key_check_mic(struct ieee80211_eapol_key *key,
    const u_int8_t *kck, u_int32_t akm)
{
	u_int8_t mic[EAPOL_KEY_MIC_LEN];

    memcpy(mic, key->mic, EAPOL_KEY_MIC_LEN);
    memset(key->mic, 0, EAPOL_KEY_MIC_LEN);
    ieee80211_eapol_key_mic(key, kck, akm);

    return timingsafe_bcmp(key->mic, mic, EAPOL_KEY_MIC_LEN) != 0;
}

#ifndef IEEE80211_STA_ONLY
/*
 * Encrypt the Key Data field of an EAPOL-Key frame using the specified Key
 * Encryption Key (KEK).  The encryption algorithm can be either ARC4 or
 * AES Key Wrap depending on the EAPOL-Key Key Descriptor Version.
 */
void
ieee80211_eapol_key_encrypt(struct ieee80211com *ic,
    struct ieee80211_eapol_key *key, const u_int8_t *kek)
{
	union {
		struct rc4_ctx rc4;
		aes_key_wrap_ctx aes;
	} ctx;	/* XXX off stack? */
	u_int8_t keybuf[EAPOL_KEY_IV_LEN + 16];
	u_int16_t len, info;
	u_int8_t *data;
	int n;

	len  = BE_READ_2(key->paylen);
    info = BE_READ_2(key->info);
    data = (u_int8_t *)(key + 1);

    switch (info & EAPOL_KEY_VERSION_MASK) {
    case EAPOL_KEY_DESC_V1:
        /* set IV to the lower 16 octets of our global key counter */
        memcpy(key->iv, ic->ic_globalcnt + 16, 16);
        /* increment our global key counter (256-bit, big-endian) */
        for (n = 31; n >= 0 && ++ic->ic_globalcnt[n] == 0; n--);

        /* concatenate the EAPOL-Key IV field and the KEK */
        memcpy(keybuf, key->iv, EAPOL_KEY_IV_LEN);
        memcpy(keybuf + EAPOL_KEY_IV_LEN, kek, 16);

        rc4_keysetup(&ctx.rc4, keybuf, sizeof keybuf);
        /* discard the first 256 octets of the ARC4 key stream */
        rc4_skip(&ctx.rc4, RC4STATE);
        rc4_crypt(&ctx.rc4, data, data, len);
        break;
    case EAPOL_KEY_DESC_V2:
    case EAPOL_KEY_DESC_V3:
        if (len < 16 || (len & 7) != 0) {
            /* insert padding */
            n = (len < 16) ? 16 - len : 8 - (len & 7);
            data[len++] = IEEE80211_ELEMID_VENDOR;
            memset(&data[len], 0, n - 1);
            len += n - 1;
        }
        aes_key_wrap_set_key_wrap_only(&ctx.aes, kek, 16);
        aes_key_wrap(&ctx.aes, data, len / 8, data);
        len += 8;    /* AES Key Wrap adds 8 bytes */
        /* update key data length */
        BE_WRITE_2(key->paylen, len);
        /* update packet body length */
        BE_WRITE_2(key->len, sizeof(*key) + len - 4);
        break;
    }
}
#endif	/* IEEE80211_STA_ONLY */

/*
 * Decrypt the Key Data field of an EAPOL-Key frame using the specified Key
 * Encryption Key (KEK).  The encryption algorithm can be either ARC4 or
 * AES Key Wrap depending on the EAPOL-Key Key Descriptor Version.
 */
int
ieee80211_eapol_key_decrypt(struct ieee80211_eapol_key *key,
    const u_int8_t *kek)
{
	union {
        struct rc4_ctx rc4;
        aes_key_wrap_ctx aes;
    } ctx;    /* XXX off stack? */
    u_int8_t keybuf[EAPOL_KEY_IV_LEN + 16];
    u_int16_t len, info;
    u_int8_t *data;

    len  = BE_READ_2(key->paylen);
    info = BE_READ_2(key->info);
    data = (u_int8_t *)(key + 1);

    switch (info & EAPOL_KEY_VERSION_MASK) {
    case EAPOL_KEY_DESC_V1:
        /* concatenate the EAPOL-Key IV field and the KEK */
        memcpy(keybuf, key->iv, EAPOL_KEY_IV_LEN);
        memcpy(keybuf + EAPOL_KEY_IV_LEN, kek, 16);

        rc4_keysetup(&ctx.rc4, keybuf, sizeof keybuf);
        /* discard the first 256 octets of the ARC4 key stream */
        rc4_skip(&ctx.rc4, RC4STATE);
        rc4_crypt(&ctx.rc4, data, data, len);
        return 0;
    case EAPOL_KEY_DESC_V2:
    case EAPOL_KEY_DESC_V3:
    case EAPOL_KEY_DESC_USE_AKM:
        /* Key Data Length must be a multiple of 8 */
        if (len < 16 + 8 || (len & 7) != 0)
            return 1;
        len -= 8;    /* AES Key Wrap adds 8 bytes */
        aes_key_wrap_set_key(&ctx.aes, kek, 16);
        return aes_key_unwrap(&ctx.aes, data, data, len / 8);
    }

    return 1;    /* unknown Key Descriptor Version */
}

/*
 * Add a PMK entry to the PMKSA cache.
 */
struct ieee80211_pmk *
ieee80211_pmksa_add(struct ieee80211com *ic, enum ieee80211_akm akm,
    const u_int8_t *macaddr, const u_int8_t *key, u_int32_t lifetime)
{
	struct ieee80211_pmk *pmk;

	/* SAE PMKIDs come from the commit scalars, not from the PMK. */
	if (ieee80211_is_sae_akm(akm))
		return NULL;

	/* check if an entry already exists for this (STA,AKMP) */
	TAILQ_FOREACH(pmk, &ic->ic_pmksa, pmk_next) {
		if (pmk->pmk_akm == akm &&
		    IEEE80211_ADDR_EQ(pmk->pmk_macaddr, macaddr))
			break;
	}
	if (pmk == NULL) {
		/* allocate a new PMKSA entry */
		if ((pmk = (struct ieee80211_pmk *)malloc(sizeof(*pmk), 0, 0)) == NULL)
			return NULL;
		pmk->pmk_akm = akm;
		IEEE80211_ADDR_COPY(pmk->pmk_macaddr, macaddr);
		pmk->pmk_ssid_len = 0;
		TAILQ_INSERT_TAIL(&ic->ic_pmksa, pmk, pmk_next);
	}
	memcpy(pmk->pmk_key, key, IEEE80211_PMK_LEN);
	pmk->pmk_lifetime = lifetime;	/* XXX not used yet */
#ifndef IEEE80211_STA_ONLY
	if (ic->ic_opmode == IEEE80211_M_HOSTAP) {
		ieee80211_derive_pmkid(pmk->pmk_akm, pmk->pmk_key,
		    ic->ic_myaddr, macaddr, pmk->pmk_pmkid);
	} else
#endif
	{
		ieee80211_derive_pmkid(pmk->pmk_akm, pmk->pmk_key,
		    macaddr, ic->ic_myaddr, pmk->pmk_pmkid);
	}
	return pmk;
}

/*
 * Add an SAE PMKSA entry to the cache.
 *
 * An SAE PMKID is the KDF context derived from the two commit scalars, so it
 * cannot be recomputed from the PMK the way an 802.1X PMKID can. The entry
 * therefore stores the PMK and PMKID produced by the dragonfly exchange and
 * is looked up by (peer address, AKM) when the station reconnects.
 */
struct ieee80211_pmk *
ieee80211_pmksa_add_sae(struct ieee80211com *ic, enum ieee80211_akm akm,
    const u_int8_t *macaddr, const u_int8_t *key, const u_int8_t *pmkid,
    u_int32_t lifetime)
{
	struct ieee80211_pmk *pmk;

	/* Only non-FT SAE suites carry scalar-derived PMKIDs.  FT-SAE uses a
	 * per-target PMK-R1 hierarchy and must not enter this cache. */
	if (!ieee80211_is_sae_akm(akm) ||
	    ieee80211_is_ft_sae_akm(akm) ||
	    macaddr == NULL || key == NULL || pmkid == NULL)
		return NULL;

	TAILQ_FOREACH(pmk, &ic->ic_pmksa, pmk_next) {
		if (ieee80211_is_sae_akm(pmk->pmk_akm) &&
		    IEEE80211_ADDR_EQ(pmk->pmk_macaddr, macaddr))
			break;
	}
	if (pmk == NULL) {
		/* allocate a new PMKSA entry */
		if ((pmk = (struct ieee80211_pmk *)malloc(sizeof(*pmk), 0, 0)) == NULL)
			return NULL;
		pmk->pmk_akm = akm;
		IEEE80211_ADDR_COPY(pmk->pmk_macaddr, macaddr);
		TAILQ_INSERT_TAIL(&ic->ic_pmksa, pmk, pmk_next);
	}
	pmk->pmk_akm = akm;
	memcpy(pmk->pmk_key, key, IEEE80211_PMK_LEN);
	memcpy(pmk->pmk_pmkid, pmkid, IEEE80211_PMKID_LEN);
	pmk->pmk_lifetime = lifetime;	/* IEEE80211_PMK_INFINITE == 0 */
	if (ic->ic_des_esslen > 0 &&
	    ic->ic_des_esslen <= IEEE80211_NWID_LEN) {
		pmk->pmk_ssid_len = (u_int8_t)ic->ic_des_esslen;
		memcpy(pmk->pmk_ssid, ic->ic_des_essid,
		    (size_t)ic->ic_des_esslen);
	} else {
		pmk->pmk_ssid_len = 0;
	}
	if (!ic->ic_sae_pmksa_loading)
		ieee80211_sae_pmksa_save(ic);
	return pmk;
}

/*
 * Remove the cached SAE PMKSA for a given peer. Used when a join that relied
 * on the cache never reached a usable link.
 */
void
ieee80211_pmksa_remove_sae(struct ieee80211com *ic, const u_int8_t *macaddr)
{
	struct ieee80211_pmk *pmk;

	TAILQ_FOREACH(pmk, &ic->ic_pmksa, pmk_next) {
		if (ieee80211_is_sae_akm(pmk->pmk_akm) &&
		    IEEE80211_ADDR_EQ(pmk->pmk_macaddr, macaddr)) {
			TAILQ_REMOVE(&ic->ic_pmksa, pmk, pmk_next);
			explicit_bzero(pmk, sizeof(*pmk));
			free(pmk);
			if (!ic->ic_sae_pmksa_loading)
				ieee80211_sae_pmksa_save(ic);
			return;
		}
	}
}

/*
 * Drop every cached SAE PMKSA. Switching to another ESS may change the
 * password or PT, and the cache is keyed only by peer address.
 */
void
ieee80211_pmksa_flush_sae(struct ieee80211com *ic)
{
	struct ieee80211_pmk *pmk, *victim;

	for (;;) {
		victim = NULL;
		TAILQ_FOREACH(pmk, &ic->ic_pmksa, pmk_next) {
			if (ieee80211_is_sae_akm(pmk->pmk_akm)) {
				victim = pmk;
				break;
			}
		}
		if (victim == NULL)
			break;
		TAILQ_REMOVE(&ic->ic_pmksa, victim, pmk_next);
		explicit_bzero(victim, sizeof(*victim));
		free(victim);
	}
	if (!ic->ic_sae_pmksa_loading)
		ieee80211_sae_pmksa_save(ic);
}

/*
 * Drop SAE PMKSA entries that belong to another ESS while keeping entries
 * already loaded for the ESS being joined.
 */
void
ieee80211_pmksa_flush_sae_other(struct ieee80211com *ic, const uint8_t *ssid,
    size_t ssid_len)
{
	struct ieee80211_pmk *pmk, *victim;

	if (ssid == NULL || ssid_len == 0) {
		ieee80211_pmksa_flush_sae(ic);
		return;
	}
	for (;;) {
		victim = NULL;
		TAILQ_FOREACH(pmk, &ic->ic_pmksa, pmk_next) {
			if (!ieee80211_is_sae_akm(pmk->pmk_akm))
				continue;
			if (pmk->pmk_ssid_len == ssid_len &&
			    memcmp(pmk->pmk_ssid, ssid, ssid_len) == 0)
				continue;
			victim = pmk;
			break;
		}
		if (victim == NULL)
			break;
		TAILQ_REMOVE(&ic->ic_pmksa, victim, pmk_next);
		explicit_bzero(victim, sizeof(*victim));
		free(victim);
	}
	if (!ic->ic_sae_pmksa_loading)
		ieee80211_sae_pmksa_save(ic);
}

#ifdef __APPLE__
/*
 * Encrypted, reboot-persistent SAE PMKSA cache.
 *
 * The cache lives in /var/db/itlwm-sae-pmksa-<hex ssid> with mode 0600.
 * Entries are keyed by a 64-byte secret derived from the configured SAE
 * passphrase and the SSID (HKDF-SHA256). Each PMK is encrypted with
 * AES-256-CTR under a fresh random IV and authenticated with a truncated
 * HMAC-SHA256. A wrong passphrase, a different SSID, or a damaged file makes
 * every tag fail, so stale entries are ignored instead of being trusted.
 *
 * The driver never writes the passphrase itself to disk. PMKIDs and peer
 * addresses stay in clear because they are already visible on the air; the
 * long-term PMK is the only secret that must not be recoverable from the file.
 */
#define SAE_PMKSA_MAGIC		0x53414550	/* "SAEP" */
#define SAE_PMKSA_VERSION	1
#define SAE_PMKSA_MAX_ENTRIES	16

struct sae_pmksa_file_hdr {
	uint32_t	magic;
	uint16_t	version;
	uint16_t	count;
	uint8_t		ssid_len;
	uint8_t		ssid[IEEE80211_NWID_LEN];
	uint8_t		reserved[7];
} __attribute__((packed));

struct sae_pmksa_file_ent {
	uint8_t		macaddr[IEEE80211_ADDR_LEN];
	uint16_t	akm;
	uint8_t		pmkid[IEEE80211_PMKID_LEN];
	uint8_t		iv[16];
	uint8_t		ciphertext[IEEE80211_PMK_LEN];
	uint8_t		tag[16];
} __attribute__((packed));

struct sae_pmksa_file {
	struct sae_pmksa_file_hdr	hdr;
	struct sae_pmksa_file_ent	ent[SAE_PMKSA_MAX_ENTRIES];
} __attribute__((packed));

static int
sae_pmksa_path(const uint8_t *ssid, size_t ssid_len, char *path, size_t pathlen)
{
	size_t i;
	int n;

	if (ssid_len == 0 || ssid_len > IEEE80211_NWID_LEN)
		return -1;
	n = snprintf(path, pathlen, "/var/db/itlwm-sae-pmksa-");
	if (n < 0 || (size_t)n >= pathlen)
		return -1;
	for (i = 0; i < ssid_len; i++) {
		if ((size_t)n + 2 >= pathlen)
			return -1;
		n += snprintf(path + n, pathlen - (size_t)n, "%02x", ssid[i]);
	}
	return 0;
}

static void
sae_pmksa_derive_keys(const uint8_t *password, size_t password_len,
    const uint8_t *ssid, size_t ssid_len, const uint8_t *identifier,
    size_t identifier_len, uint8_t *enc_key, uint8_t *mac_key)
{
	static const uint8_t label[] = "SAE PMKSA FILE";
	uint8_t out[64];
	uint8_t context[IEEE80211_NWID_LEN + IEEE80211_SAE_PASSWORD_ID_MAX];
	size_t context_len;

	/*
	 * The Password Identifier changes the PT and therefore the PMK even
	 * when the passphrase is identical. Bind the file key to it so a cache
	 * written with identifier A cannot be loaded for identifier B.
	 */
	context_len = ssid_len;
	memcpy(context, ssid, ssid_len);
	if (identifier_len != 0) {
		memcpy(context + context_len, identifier, identifier_len);
		context_len += identifier_len;
	}
	ieee80211_kdf(password, password_len, label, sizeof(label) - 1,
	    context, context_len, out, sizeof(out));
	memcpy(enc_key, out, 32);
	memcpy(mac_key, out + 32, 32);
	explicit_bzero(context, sizeof(context));
	explicit_bzero(out, sizeof(out));
}

static void
sae_pmksa_ctr_crypt(const uint8_t *key, const uint8_t *iv, uint8_t *data,
    size_t len)
{
	AES_CTX aes;
	uint8_t ctr[16], ks[16];
	size_t i, n;

	memcpy(ctr, iv, sizeof(ctr));
	AES_Setkey(&aes, key, 32);
	while (len != 0) {
		AES_Encrypt(&aes, ctr, ks);
		n = len < sizeof(ks) ? len : sizeof(ks);
		for (i = 0; i < n; i++)
			data[i] ^= ks[i];
		data += n;
		len -= n;
		for (i = sizeof(ctr); i > 0; i--) {
			if (++ctr[i - 1] != 0)
				break;
		}
	}
	explicit_bzero(&aes, sizeof(aes));
	explicit_bzero(ctr, sizeof(ctr));
	explicit_bzero(ks, sizeof(ks));
}

static void
sae_pmksa_tag(const uint8_t *mac_key, const struct sae_pmksa_file_hdr *hdr,
    const struct sae_pmksa_file_ent *ent, uint8_t tag[16])
{
	HMAC_SHA256_CTX ctx;
	uint8_t digest[SHA256_DIGEST_LENGTH];

	HMAC_SHA256_Init(&ctx, mac_key, 32);
	HMAC_SHA256_Update(&ctx, (const u_int8_t *)hdr,
	    (u_int)sizeof(*hdr));
	HMAC_SHA256_Update(&ctx, (const u_int8_t *)ent,
	    (u_int)offsetof(struct sae_pmksa_file_ent, tag));
	HMAC_SHA256_Final(digest, &ctx);
	memcpy(tag, digest, 16);
	explicit_bzero(&ctx, sizeof(ctx));
	explicit_bzero(digest, sizeof(digest));
}
#endif /* __APPLE__ */

/*
 * Load the encrypted SAE PMKSA cache for the given SSID. Entries that fail
 * authentication (typically because the configured passphrase changed) are
 * silently ignored; they must never be used to skip a fresh SAE exchange.
 */
int
ieee80211_sae_pmksa_load(struct ieee80211com *ic, const uint8_t *ssid,
    size_t ssid_len)
{
#ifdef __APPLE__
	struct sae_pmksa_file file;
	struct vnode *vp = NULL;
	vfs_context_t ctx;
	uint8_t enc_key[32], mac_key[32], pmk_key[IEEE80211_PMK_LEN];
	char path[160];
	int resid = 0, error, i;
	size_t bytes;

	if (ic == NULL || ssid == NULL || ssid_len == 0 ||
	    ssid_len > IEEE80211_NWID_LEN || ic->ic_sae_password_len == 0)
		return -1;
	if (sae_pmksa_path(ssid, ssid_len, path, sizeof(path)) != 0)
		return -1;

	ctx = vfs_context_create(NULL);
	error = vnode_open(path, O_RDONLY | FREAD, 0, 0, &vp, ctx);
	if (error != 0) {
		vfs_context_rele(ctx);
		return (error == ENOENT) ? 0 : -1;
	}

	memset(&file, 0, sizeof(file));
	error = vn_rdwr(UIO_READ, vp, (caddr_t)&file, sizeof(file), 0,
	    UIO_SYSSPACE, IO_NOCACHE, vfs_context_ucred(ctx), &resid, NULL);
	vnode_close(vp, FREAD, ctx);
	vfs_context_rele(ctx);
	if (error != 0)
		return -1;
	bytes = sizeof(file) - (size_t)resid;
	if (bytes < sizeof(file.hdr) ||
	    file.hdr.magic != SAE_PMKSA_MAGIC ||
	    file.hdr.version != SAE_PMKSA_VERSION ||
	    (size_t)file.hdr.ssid_len != ssid_len ||
	    memcmp(file.hdr.ssid, ssid, ssid_len) != 0 ||
	    file.hdr.count > SAE_PMKSA_MAX_ENTRIES ||
	    bytes < sizeof(file.hdr) +
	        (size_t)file.hdr.count * sizeof(file.ent[0]))
		return -1;

	sae_pmksa_derive_keys(ic->ic_sae_password, ic->ic_sae_password_len,
	    ssid, ssid_len, ic->ic_sae_pw_id, ic->ic_sae_pw_id_len,
	    enc_key, mac_key);
	for (i = 0; i < (int)file.hdr.count; i++) {
		struct sae_pmksa_file_ent *ent = &file.ent[i];
		struct ieee80211_pmk *entry;
		uint8_t tag[16];

		sae_pmksa_tag(mac_key, &file.hdr, ent, tag);
		if (memcmp(tag, ent->tag, sizeof(tag)) != 0)
			continue;
		if (!ieee80211_is_sae_akm((enum ieee80211_akm)ent->akm) ||
		    ieee80211_is_ft_sae_akm((enum ieee80211_akm)ent->akm))
			continue;
		memcpy(pmk_key, ent->ciphertext, sizeof(pmk_key));
		sae_pmksa_ctr_crypt(enc_key, ent->iv, pmk_key, sizeof(pmk_key));
		entry = ieee80211_pmksa_add_sae(ic,
		    (enum ieee80211_akm)ent->akm, ent->macaddr, pmk_key,
		    ent->pmkid, IEEE80211_PMK_INFINITE);
		if (entry != NULL) {
			entry->pmk_ssid_len = (u_int8_t)ssid_len;
			memcpy(entry->pmk_ssid, ssid, ssid_len);
		}
		explicit_bzero(pmk_key, sizeof(pmk_key));
	}
	explicit_bzero(enc_key, sizeof(enc_key));
	explicit_bzero(mac_key, sizeof(mac_key));
	explicit_bzero(&file, sizeof(file));
	return 0;
#else
	(void)ic;
	(void)ssid;
	(void)ssid_len;
	return 0;
#endif
}

/*
 * Rewrite the encrypted SAE PMKSA cache for the current ESS. Called after a
 * successful SAE exchange and after cache eviction. A zero-entry file is valid
 * and records that the cache was flushed under this credential.
 */
void
ieee80211_sae_pmksa_save(struct ieee80211com *ic)
{
#ifdef __APPLE__
	struct sae_pmksa_file file;
	struct ieee80211_pmk *pmk;
	struct vnode *vp = NULL;
	vfs_context_t ctx;
	uint8_t enc_key[32], mac_key[32];
	char path[160];
	int resid = 0, error, count = 0, i;

	if (ic == NULL || ic->ic_sae_pmksa_loading ||
	    ic->ic_sae_password_len == 0 || ic->ic_des_esslen <= 0 ||
	    ic->ic_des_esslen > IEEE80211_NWID_LEN)
		return;
	if (sae_pmksa_path(ic->ic_des_essid, (size_t)ic->ic_des_esslen,
	    path, sizeof(path)) != 0)
		return;

	sae_pmksa_derive_keys(ic->ic_sae_password, ic->ic_sae_password_len,
	    ic->ic_des_essid, (size_t)ic->ic_des_esslen,
	    ic->ic_sae_pw_id, ic->ic_sae_pw_id_len, enc_key, mac_key);
	memset(&file, 0, sizeof(file));
	file.hdr.magic = SAE_PMKSA_MAGIC;
	file.hdr.version = SAE_PMKSA_VERSION;
	file.hdr.ssid_len = (uint8_t)ic->ic_des_esslen;
	memcpy(file.hdr.ssid, ic->ic_des_essid, ic->ic_des_esslen);

	TAILQ_FOREACH(pmk, &ic->ic_pmksa, pmk_next) {
		struct sae_pmksa_file_ent *ent;

		if (count >= SAE_PMKSA_MAX_ENTRIES)
			break;
		if (!ieee80211_is_sae_akm(pmk->pmk_akm) ||
		    pmk->pmk_ssid_len != ic->ic_des_esslen ||
		    memcmp(pmk->pmk_ssid, ic->ic_des_essid,
		        (size_t)ic->ic_des_esslen) != 0)
			continue;
		ent = &file.ent[count++];
		memcpy(ent->macaddr, pmk->pmk_macaddr, sizeof(ent->macaddr));
		ent->akm = (uint16_t)pmk->pmk_akm;
		memcpy(ent->pmkid, pmk->pmk_pmkid, sizeof(ent->pmkid));
		read_random(ent->iv, sizeof(ent->iv));
		memcpy(ent->ciphertext, pmk->pmk_key, sizeof(ent->ciphertext));
		sae_pmksa_ctr_crypt(enc_key, ent->iv, ent->ciphertext,
		    sizeof(ent->ciphertext));
	}
	file.hdr.count = (uint16_t)count;
	for (i = 0; i < count; i++)
		sae_pmksa_tag(mac_key, &file.hdr, &file.ent[i],
		    file.ent[i].tag);

	ctx = vfs_context_create(NULL);
	error = vnode_open(path, FWRITE | O_CREAT | O_TRUNC, 0600, 0,
	    &vp, ctx);
	if (error != 0) {
		vfs_context_rele(ctx);
		goto done;
	}
	error = vn_rdwr(UIO_WRITE, vp, (caddr_t)&file, sizeof(file), 0,
	    UIO_SYSSPACE, IO_SYNC, vfs_context_ucred(ctx), &resid, NULL);
	vnode_close(vp, FWRITE, ctx);
	vfs_context_rele(ctx);
	if (error == 0 && resid != 0)
		error = EIO;
	if (error != 0)
		printf("itlwm: cannot persist SAE PMKSA cache: %d\n", error);
done:
	explicit_bzero(enc_key, sizeof(enc_key));
	explicit_bzero(mac_key, sizeof(mac_key));
	explicit_bzero(&file, sizeof(file));
#else
	(void)ic;
#endif
}

/*
 * Check if we have a cached PMK entry for the specified node and PMKID.
 */
struct ieee80211_pmk *
ieee80211_pmksa_find(struct ieee80211com *ic, struct ieee80211_node *ni,
    const u_int8_t *pmkid)
{
	struct ieee80211_pmk *pmk;

	TAILQ_FOREACH(pmk, &ic->ic_pmksa, pmk_next) {
        if (pmk->pmk_ssid_len != 0 &&
            (pmk->pmk_ssid_len != ni->ni_esslen ||
             memcmp(pmk->pmk_ssid, ni->ni_essid,
             pmk->pmk_ssid_len) != 0))
            continue;
        if ((pmk->pmk_akm == ni->ni_rsnakms ||
             (!ieee80211_is_ft_sae_akm(pmk->pmk_akm) &&
              !ieee80211_is_ft_sae_akm(
                  (enum ieee80211_akm)ni->ni_rsnakms) &&
              ieee80211_is_sae_akm(pmk->pmk_akm) &&
              ieee80211_is_sae_akm((enum ieee80211_akm)ni->ni_rsnakms))) &&
            IEEE80211_ADDR_EQ(pmk->pmk_macaddr, ni->ni_macaddr) &&
            (pmkid == NULL ||
             memcmp(pmk->pmk_pmkid, pmkid, IEEE80211_PMKID_LEN) == 0))
            break;
    }
	return pmk;
}
