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
/*	$OpenBSD: ieee80211_crypto_bip.c,v 1.10 2018/11/09 14:14:31 claudio Exp $	*/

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

/*
 * This code implements the Broadcast/Multicast Integrity Protocol (BIP)
 * defined in IEEE 802.11w, including the AES-GMAC variants introduced for
 * WPA3 / Wi-Fi 6E (BIP-GMAC-128 and BIP-GMAC-256).
 *
 * BIP-CMAC-128 uses AES-128-CMAC truncated to 64 bits over the masked frame
 * header, the frame body and a zeroed MMIE.  BIP-GMAC-128/256 replace the
 * CMAC with GMAC: the same byte string is authenticated as GCM additional
 * authenticated data, the nonce is transmitter address || IPN, and a
 * 128-bit tag is placed into the (16-octet MIC) MMIE.  Both variants share
 * the 26-octet MMIE format; only the IGTK length differs (16 vs 32 bytes).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/malloc.h>
#include <sys/kernel.h>
#include <sys/socket.h>
#include <sys/endian.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>

#include <netinet/in.h>
#include <netinet/if_ether.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_crypto.h>
#include <net80211/ieee80211_priv.h>

#include <crypto/aes.h>
#include <crypto/cmac.h>
#include <crypto/gmac.h>

#define BIP_GMAC_MIC_LEN	16
#define BIP_GMAC_MMIE_LEN	(2 + 2 + 6 + BIP_GMAC_MIC_LEN)
#define BIP_GMAC_NONCE_LEN	12

/* BIP software crypto context */
struct ieee80211_bip_ctx {
	int		is_gmac;
	AES_CMAC_CTX	cmac;
	AES_CTX		aes;		/* GMAC key schedule */
	uint8_t		h[GMAC_BLOCK_LEN];	/* GMAC hash subkey */
};

/*
 * Initialize software crypto context.  This function can be overridden
 * by drivers doing hardware crypto.
 */
int
ieee80211_bip_set_key(struct ieee80211com *ic, struct ieee80211_key *k)
{
	struct ieee80211_bip_ctx *ctx;
	uint8_t zero[GMAC_BLOCK_LEN];

	ctx = (struct ieee80211_bip_ctx *)malloc(sizeof(*ctx), 0, 0);
	if (ctx == NULL)
		return ENOMEM;
	memset(ctx, 0, sizeof(*ctx));

	switch (k->k_cipher) {
	case IEEE80211_CIPHER_BIP:
		AES_CMAC_SetKey(&ctx->cmac, k->k_key);
		break;
	case IEEE80211_CIPHER_BIP_GMAC_128:
	case IEEE80211_CIPHER_BIP_GMAC_256:
		ctx->is_gmac = 1;
		if (AES_Setkey(&ctx->aes, k->k_key,
		    ieee80211_cipher_keylen(k->k_cipher)) != 0) {
			explicit_bzero(ctx, sizeof(*ctx));
			free(ctx);
			return EINVAL;
		}
		/* H = AES_K(0^128) */
		memset(zero, 0, sizeof(zero));
		AES_Encrypt(&ctx->aes, zero, ctx->h);
		break;
	default:
		explicit_bzero(ctx, sizeof(*ctx));
		free(ctx);
		return EINVAL;
	}

	k->k_priv = ctx;
	return 0;
}

void
ieee80211_bip_delete_key(struct ieee80211com *ic, struct ieee80211_key *k)
{
	if (k->k_priv != NULL) {
		explicit_bzero(k->k_priv, sizeof(struct ieee80211_bip_ctx));
		free(k->k_priv);
	}
	k->k_priv = NULL;
}

/* pseudo-header used for BIP MIC computation */
struct ieee80211_bip_frame {
	u_int8_t	i_fc[2];
	u_int8_t	i_addr1[IEEE80211_ADDR_LEN];
	u_int8_t	i_addr2[IEEE80211_ADDR_LEN];
	u_int8_t	i_addr3[IEEE80211_ADDR_LEN];
} __packed;

/*
 * Incremental GHASH used by GMAC.  Data may arrive in several segments
 * (header AAD, frame body, MMIE) and must be processed as one byte string,
 * so partial blocks are carried across calls.
 */
struct ieee80211_bip_ghash {
	GHASH_CTX	ctx;
	uint8_t		buf[GMAC_BLOCK_LEN];
	size_t		fill;
};

static void
ieee80211_bip_ghash_init(struct ieee80211_bip_ghash *st, const uint8_t *h)
{
	memset(st, 0, sizeof(*st));
	memcpy(st->ctx.H, h, GMAC_BLOCK_LEN);
}

static void
ieee80211_bip_ghash_feed(struct ieee80211_bip_ghash *st, const uint8_t *p,
    size_t len)
{
	size_t n;

	while (len > 0) {
		if (st->fill == 0 && len >= GMAC_BLOCK_LEN) {
			n = len - (len % GMAC_BLOCK_LEN);
			ghash_update(&st->ctx, (uint8_t *)(uintptr_t)p, n);
			p += n;
			len -= n;
			continue;
		}
		n = GMAC_BLOCK_LEN - st->fill;
		if (n > len)
			n = len;
		memcpy(st->buf + st->fill, p, n);
		st->fill += n;
		p += n;
		len -= n;
		if (st->fill == GMAC_BLOCK_LEN) {
			ghash_update(&st->ctx, st->buf, GMAC_BLOCK_LEN);
			st->fill = 0;
		}
	}
}

static void
ieee80211_bip_put_be64(uint8_t *p, uint64_t v)
{
	int i;

	for (i = 7; i >= 0; i--) {
		p[i] = v & 0xff;
		v >>= 8;
	}
}

/*
 * Compute the GMAC tag over AAD || body || MMIE(zeroed MIC).
 *
 * GCM is used with an empty plaintext, so the GHASH input is the whole
 * authenticated byte string followed by [len(A)]64 || 0^64.  The 96-bit
 * nonce is address2 || IPN, giving J0 = nonce || 0^31 || 1.
 */
static void
ieee80211_bip_gmac_tag(struct ieee80211_bip_ctx *ctx, const uint8_t *nonce,
    const uint8_t *aad, size_t aad_len, const uint8_t *body, size_t body_len,
    const uint8_t *mmie, size_t mmie_len, uint8_t *mic)
{
	struct ieee80211_bip_ghash st;
	uint8_t j0[GMAC_BLOCK_LEN], ks[GMAC_BLOCK_LEN];
	uint8_t lenblk[GMAC_BLOCK_LEN];
	uint64_t bits;
	int i;

	ieee80211_bip_ghash_init(&st, ctx->h);
	ieee80211_bip_ghash_feed(&st, aad, aad_len);
	ieee80211_bip_ghash_feed(&st, body, body_len);
	ieee80211_bip_ghash_feed(&st, mmie, mmie_len);

	if (st.fill != 0) {
		memset(st.buf + st.fill, 0, GMAC_BLOCK_LEN - st.fill);
		ghash_update(&st.ctx, st.buf, GMAC_BLOCK_LEN);
	}

	/* GHASH length block: authenticated bits, then zero ciphertext bits. */
	memset(lenblk, 0, sizeof(lenblk));
	bits = (uint64_t)(aad_len + body_len + mmie_len) * 8;
	ieee80211_bip_put_be64(lenblk, bits);
	ghash_update(&st.ctx, lenblk, GMAC_BLOCK_LEN);

	memset(j0, 0, sizeof(j0));
	memcpy(j0, nonce, BIP_GMAC_NONCE_LEN);
	j0[GMAC_BLOCK_LEN - 1] = 0x01;
	AES_Encrypt(&ctx->aes, j0, ks);

	for (i = 0; i < BIP_GMAC_MIC_LEN; i++)
		mic[i] = st.ctx.S[i] ^ ks[i];

	explicit_bzero(&st, sizeof(st));
	explicit_bzero(ks, sizeof(ks));
}

/* Fill the MMIE fixed fields; the MIC field is left for the caller. */
static void
ieee80211_bip_fill_mmie(uint8_t *mmie, size_t mmie_len, struct ieee80211_key *k)
{
	mmie[0] = IEEE80211_ELEMID_MMIE;
	mmie[1] = mmie_len - 2;
	LE_WRITE_2(&mmie[2], k->k_id);
	LE_WRITE_6(&mmie[4], k->k_tsc);
	memset(&mmie[10], 0, mmie_len - 10);
}

mbuf_t
ieee80211_bip_encap(struct ieee80211com *ic, mbuf_t m0,
    struct ieee80211_key *k)
{
	struct ieee80211_bip_ctx *ctx = (struct ieee80211_bip_ctx *)k->k_priv;
	struct ieee80211_bip_frame aad;
	struct ieee80211_frame *wh;
	u_int8_t *mmie;
	u_int8_t mic[AES_CMAC_DIGEST_LENGTH];
	u_int8_t nonce[BIP_GMAC_NONCE_LEN];
	size_t mmie_len, body_len, i;
	mbuf_t m;
    mbuf_t temp;

	if (ctx == NULL) {
		mbuf_freem(m0);
		return NULL;
	}
	mmie_len = ieee80211_cipher_mmie_len(k->k_cipher);
	if (mmie_len == 0) {
		mbuf_freem(m0);
		return NULL;
	}

	wh = mtod(m0, struct ieee80211_frame *);
	_KASSERT((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) ==
	    IEEE80211_FC0_TYPE_MGT);
	/* clear Protected bit from group management frames */
	wh->i_fc[1] &= ~IEEE80211_FC1_PROTECTED;

	/* construct AAD (additional authenticated data) */
	aad.i_fc[0] = wh->i_fc[0];
	aad.i_fc[1] = wh->i_fc[1] & ~(IEEE80211_FC1_RETRY |
	    IEEE80211_FC1_PWR_MGT | IEEE80211_FC1_MORE_DATA);
	/* XXX 11n may require clearing the Order bit too */
	IEEE80211_ADDR_COPY(aad.i_addr1, wh->i_addr1);
	IEEE80211_ADDR_COPY(aad.i_addr2, wh->i_addr2);
	IEEE80211_ADDR_COPY(aad.i_addr3, wh->i_addr3);

	body_len = mbuf_len(m0) - sizeof(*wh);

	m = m0;
	/* reserve trailing space for MMIE */
	if (mbuf_trailingspace(m) < mmie_len) {
        temp = NULL;
        mbuf_mclget(MBUF_DONTWAIT, mbuf_type(m), &temp);
		if (temp == NULL)
			goto nospace;
        mbuf_setnext(m, temp);
		m = temp;
        mbuf_setlen(m, 0);
	}

	/* construct Management MIC IE */
	mmie = mtod(m, u_int8_t *) + mbuf_len(m);
	ieee80211_bip_fill_mmie(mmie, mmie_len, k);

	if (ctx->is_gmac) {
		memcpy(nonce, wh->i_addr2, IEEE80211_ADDR_LEN);
		/* The nonce carries the IPN most significant octet first. */
		for (i = 0; i < 6; i++)
			nonce[IEEE80211_ADDR_LEN + i] = mmie[4 + 5 - i];
		ieee80211_bip_gmac_tag(ctx, nonce, (u_int8_t *)&aad,
		    sizeof(aad), (u_int8_t *)&wh[1], body_len, mmie,
		    mmie_len, &mmie[10]);
	} else {
		AES_CMAC_Init(&ctx->cmac);
		AES_CMAC_Update(&ctx->cmac, (u_int8_t *)&aad, sizeof aad);
		AES_CMAC_Update(&ctx->cmac, (u_int8_t *)&wh[1], body_len);
		AES_CMAC_Update(&ctx->cmac, mmie, mmie_len);
		AES_CMAC_Final(mic, &ctx->cmac);
		/* truncate AES-128-CMAC to 64-bit */
		memcpy(&mmie[10], mic, 8);
	}

    mbuf_setlen(m, mbuf_len(m) + mmie_len);
    mbuf_pkthdr_setlen(m0, mbuf_pkthdr_len(m0) + mmie_len);

	k->k_tsc++;

	return m0;
 nospace:
	ic->ic_stats.is_tx_nombuf++;
	mbuf_freem(m0);
	return NULL;
}

mbuf_t
ieee80211_bip_decap(struct ieee80211com *ic, mbuf_t m0,
    struct ieee80211_key *k)
{
	struct ieee80211_bip_ctx *ctx = (struct ieee80211_bip_ctx *)k->k_priv;
	struct ieee80211_frame *wh;
	struct ieee80211_bip_frame aad;
	u_int8_t *mmie;
	u_int8_t mic0[BIP_GMAC_MIC_LEN], mic[BIP_GMAC_MIC_LEN];
	u_int8_t nonce[BIP_GMAC_NONCE_LEN];
	u_int64_t ipn;
	size_t mmie_len, mic_len, i;
	int fail;

	if (ctx == NULL) {
		mbuf_freem(m0);
		return NULL;
	}
	mmie_len = ieee80211_cipher_mmie_len(k->k_cipher);
	if (mmie_len == 0) {
		mbuf_freem(m0);
		return NULL;
	}
	mic_len = mmie_len - 10;

	wh = mtod(m0, struct ieee80211_frame *);
	_KASSERT((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) ==
	    IEEE80211_FC0_TYPE_MGT);

	/*
	 * It is assumed that management frames are contiguous and that
	 * the mbuf length has already been checked to contain at least
	 * a header and a MMIE (checked in ieee80211_decrypt()).
	 */
	if (mbuf_len(m0) < sizeof(*wh) + mmie_len) {
		mbuf_freem(m0);
		return NULL;
	}
	mmie = mtod(m0, u_int8_t *) + mbuf_len(m0) - mmie_len;
	if (mmie[0] != IEEE80211_ELEMID_MMIE || mmie[1] != mmie_len - 2) {
		ic->ic_stats.is_cmac_icv_errs++;
		mbuf_freem(m0);
		return NULL;
	}

	ipn = LE_READ_6(&mmie[4]);
	if (ipn <= k->k_mgmt_rsc) {
		/* replayed frame, discard */
		ic->ic_stats.is_cmac_replays++;
		mbuf_freem(m0);
		return NULL;
	}

	/* save and mask MMIE MIC field to 0 */
	memcpy(mic0, &mmie[10], mic_len);
	memset(&mmie[10], 0, mic_len);

	/* construct AAD (additional authenticated data) */
	aad.i_fc[0] = wh->i_fc[0];
	aad.i_fc[1] = wh->i_fc[1] & ~(IEEE80211_FC1_RETRY |
	    IEEE80211_FC1_PWR_MGT | IEEE80211_FC1_MORE_DATA);
	/* XXX 11n may require clearing the Order bit too */
	IEEE80211_ADDR_COPY(aad.i_addr1, wh->i_addr1);
	IEEE80211_ADDR_COPY(aad.i_addr2, wh->i_addr2);
	IEEE80211_ADDR_COPY(aad.i_addr3, wh->i_addr3);

	if (ctx->is_gmac) {
		memcpy(nonce, wh->i_addr2, IEEE80211_ADDR_LEN);
		for (i = 0; i < 6; i++)
			nonce[IEEE80211_ADDR_LEN + i] = mmie[4 + 5 - i];
		ieee80211_bip_gmac_tag(ctx, nonce, (u_int8_t *)&aad,
		    sizeof(aad), (u_int8_t *)&wh[1],
		    mbuf_len(m0) - sizeof(*wh), mmie, mmie_len, mic);
		fail = timingsafe_bcmp(mic, mic0, mic_len) != 0;
	} else {
		AES_CMAC_Init(&ctx->cmac);
		AES_CMAC_Update(&ctx->cmac, (u_int8_t *)&aad, sizeof aad);
		AES_CMAC_Update(&ctx->cmac, (u_int8_t *)&wh[1],
		    mbuf_len(m0) - sizeof(*wh));
		AES_CMAC_Final(mic, &ctx->cmac);
		fail = timingsafe_bcmp(mic, mic0, mic_len) != 0;
	}

	/* check that MIC matches the one in MMIE */
	if (fail) {
		ic->ic_stats.is_cmac_icv_errs++;
		mbuf_freem(m0);
		return NULL;
	}
	/*
	 * There is no need to trim the MMIE from the mbuf since it is
	 * an information element and will be ignored by upper layers.
	 * We do it anyway as it is cheap to do it here and because it
	 * may be confused with fixed fields by upper layers.
	 */
	mbuf_adj(m0, -mmie_len);

	/* update last seen packet number (MIC is validated) */
	k->k_mgmt_rsc = ipn;

	return m0;
}
