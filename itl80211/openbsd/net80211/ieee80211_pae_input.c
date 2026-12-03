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
/*	$OpenBSD: ieee80211_pae_input.c,v 1.33 2019/09/02 12:54:21 stsp Exp $	*/

/*-
 * Copyright (c) 2007,2008 Damien Bergamini <damien.bergamini@free.fr>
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
 * This code implements the 4-Way Handshake and Group Key Handshake protocols
 * (both Supplicant and Authenticator Key Receive state machines) defined in
 * IEEE Std 802.11-2007 section 8.5.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/kernel.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/errno.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>

#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <sys/_arc4random.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_priv.h>
#include <crypto/aes.h>
#include <crypto/key_wrap.h>

void	ieee80211_recv_4way_msg1(struct ieee80211com *,
                                 struct ieee80211_eapol_key *, struct ieee80211_node *);
#ifndef IEEE80211_STA_ONLY
void	ieee80211_recv_4way_msg2(struct ieee80211com *,
                                 struct ieee80211_eapol_key *, struct ieee80211_node *,
                                 const u_int8_t *);
#endif
int	ieee80211_must_update_group_key(struct ieee80211_key *, const uint8_t *,
                                    int);
/*
 * Ported from the Eric tree. A driver that re-programs its station once the
 * handshake has run gets the chance here. Unlike the Eric tree a rejected
 * re-program does not tear the link down: the station keeps the settings it
 * had at AUTH time, which is the behaviour before this hook existed.
 */
static int
ieee80211_authorize_port(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    if (!ni->ni_port_valid && ic->ic_opmode == IEEE80211_M_STA &&
        ic->ic_authorize_sta && ic->ic_authorize_sta(ic, ni))
        XYLog("%s: driver rejected station re-programming for %s\n", __func__,
            ether_sprintf(ni->ni_macaddr));
    ni->ni_port_valid = 1;
    ieee80211_set_link_state(ic, LINK_STATE_UP);
    return 1;
}

static void ieee80211_reset_key_slot(struct ieee80211com *,
    struct ieee80211_node *, struct ieee80211_key *);
void	ieee80211_recv_4way_msg3(struct ieee80211com *,
                                 struct ieee80211_eapol_key *, struct ieee80211_node *);
#ifndef IEEE80211_STA_ONLY
void	ieee80211_recv_4way_msg4(struct ieee80211com *,
                                 struct ieee80211_eapol_key *, struct ieee80211_node *);
void	ieee80211_recv_4way_msg2or4(struct ieee80211com *,
                                    struct ieee80211_eapol_key *, struct ieee80211_node *);
#endif
void	ieee80211_recv_rsn_group_msg1(struct ieee80211com *,
                                      struct ieee80211_eapol_key *, struct ieee80211_node *);
void	ieee80211_recv_wpa_group_msg1(struct ieee80211com *,
                                      struct ieee80211_eapol_key *, struct ieee80211_node *);
#ifndef IEEE80211_STA_ONLY
void	ieee80211_recv_group_msg2(struct ieee80211com *,
                                  struct ieee80211_eapol_key *, struct ieee80211_node *);
void	ieee80211_recv_eapol_key_req(struct ieee80211com *,
                                     struct ieee80211_eapol_key *, struct ieee80211_node *);
#endif

/*
 * Process an incoming EAPOL frame.  Notice that we are only interested in
 * EAPOL-Key frames with an IEEE 802.11 or WPA descriptor type.
 */
void
ieee80211_eapol_key_input(struct ieee80211com *ic, mbuf_t m,
                          struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    struct _ifnet *ifp = &ic->ic_if;
    struct ether_header *eh;
    struct ieee80211_eapol_key *key;
    u_int16_t info, desc;
    int totlen, bodylen, paylen;
    
    ifp->if_ibytes += mbuf_pkthdr_len(m);
    
    eh = mtod(m, struct ether_header *);
    if (IEEE80211_IS_MULTICAST(eh->ether_dhost)) {
        ifp->if_imcasts++;
        goto done;
    }
    mbuf_adj(m, sizeof(*eh));
    
    if (mbuf_pkthdr_len(m) < sizeof(*key))
        goto done;
    if (mbuf_len(m) < sizeof(*key) &&
        (mbuf_pullup(&m, sizeof(*key)))) {
        ic->ic_stats.is_rx_nombuf++;
        goto done;
    }
    key = mtod(m, struct ieee80211_eapol_key *);
    
    if (key->type != EAPOL_KEY)
        goto done;
    ic->ic_stats.is_rx_eapol_key++;
    
    if ((ni->ni_rsnprotos == IEEE80211_PROTO_RSN &&
         key->desc != EAPOL_KEY_DESC_IEEE80211) ||
        (ni->ni_rsnprotos == IEEE80211_PROTO_WPA &&
         key->desc != EAPOL_KEY_DESC_WPA))
        goto done;
    
    /* check packet body length */
    bodylen = BE_READ_2(key->len);
    totlen = 4 + bodylen;
    if (mbuf_pkthdr_len(m) < totlen || totlen > MCLBYTES)
        goto done;
    
    /* check key data length */
    paylen = BE_READ_2(key->paylen);
    if (paylen > totlen - sizeof(*key))
        goto done;
    
    info = BE_READ_2(key->info);
    
    /* discard EAPOL-Key frames with an unknown descriptor version */
    desc = info & EAPOL_KEY_VERSION_MASK;
    if (ni->ni_rsnakms == IEEE80211_AKM_OWE ||
        ieee80211_sae_pmk_available(ni)) {
        if (desc != EAPOL_KEY_DESC_USE_AKM)
            goto done;
    } else if (desc < EAPOL_KEY_DESC_V1 || desc > EAPOL_KEY_DESC_V3)
        goto done;
    
    if (ieee80211_is_sha256_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
        if (ni->ni_rsnakms == IEEE80211_AKM_OWE ||
            ieee80211_sae_pmk_available(ni)) {
            if (desc != EAPOL_KEY_DESC_USE_AKM)
                goto done;
        } else if (desc != EAPOL_KEY_DESC_V3)
            goto done;
    } else if (ni->ni_rsncipher == IEEE80211_CIPHER_CCMP ||
               ni->ni_rsngroupcipher == IEEE80211_CIPHER_CCMP) {
        if (desc != EAPOL_KEY_DESC_V2)
            goto done;
    }
    
    /* make sure the key data field is contiguous */
    if (mbuf_len(m) < totlen && mbuf_pullup(&m, totlen)) {
        ic->ic_stats.is_rx_nombuf++;
        goto done;
    }
    key = mtod(m, struct ieee80211_eapol_key *);
    
    /* determine message type (see 8.5.3.7) */
    if (info & EAPOL_KEY_REQUEST) {
#ifndef IEEE80211_STA_ONLY
        /* EAPOL-Key Request frame */
        ieee80211_recv_eapol_key_req(ic, key, ni);
#endif
    } else if (info & EAPOL_KEY_PAIRWISE) {
        /* 4-Way Handshake */
        if (info & EAPOL_KEY_KEYMIC) {
            if (info & EAPOL_KEY_KEYACK)
                ieee80211_recv_4way_msg3(ic, key, ni);
#ifndef IEEE80211_STA_ONLY
            else
                ieee80211_recv_4way_msg2or4(ic, key, ni);
#endif
        } else if (info & EAPOL_KEY_KEYACK)
            ieee80211_recv_4way_msg1(ic, key, ni);
    } else {
        /* Group Key Handshake */
        if (!(info & EAPOL_KEY_KEYMIC))
            goto done;
        if (info & EAPOL_KEY_KEYACK) {
            if (key->desc == EAPOL_KEY_DESC_WPA)
                ieee80211_recv_wpa_group_msg1(ic, key, ni);
            else
                ieee80211_recv_rsn_group_msg1(ic, key, ni);
        }
#ifndef IEEE80211_STA_ONLY
        else
            ieee80211_recv_group_msg2(ic, key, ni);
#endif
    }
done:
    mbuf_freem(m);
}


#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
struct ieee80211_mlo_kdes {
    const uint8_t *mac;
    const uint8_t *link[IEEE80211_MLD_MAX_LINKS];
    const uint8_t *key[IEEE80211_MLD_MAX_LINKS][3];
};

static int
ieee80211_parse_mlo_kdes(struct ieee80211com *ic, const uint8_t *frm,
    size_t len, struct ieee80211_mlo_kdes *kdes)
{
    memset(kdes, 0, sizeof(*kdes));
    while (len != 0) {
        if ((len == 1 && frm[0] == 0) ||
            (len >= 2 && frm[0] == IEEE80211_ELEMID_VENDOR && frm[1] == 0)) {
            for (size_t i = 1; i < len; i++)
                if (frm[i] != 0)
                    return EINVAL;
            break;
        }
        if (len < 2 || (size_t)frm[1] + 2 > len)
            return EINVAL;
        if (frm[0] == IEEE80211_ELEMID_VENDOR && frm[1] >= 4 &&
            memcmp(frm + 2, IEEE80211_OUI, 3) == 0) {
            int type = frm[5], id, slot;
            const uint8_t **dest = NULL;
            if (type == IEEE80211_KDE_MACADDR) {
                if (frm[1] != 10 || kdes->mac != NULL)
                    return EINVAL;
                kdes->mac = frm + 6;
            } else if (type >= IEEE80211_KDE_MLO_GTK &&
                type <= IEEE80211_KDE_MLO_LINK) {
                int prefix = type == IEEE80211_KDE_MLO_LINK ? 7 :
                    type == IEEE80211_KDE_MLO_GTK ? 7 : 9;
                if (frm[1] < 4 + prefix)
                    return EINVAL;
                id = type == IEEE80211_KDE_MLO_LINK ? frm[6] & 15 :
                    type == IEEE80211_KDE_MLO_GTK ? frm[6] >> 4 : frm[14] >> 4;
                for (slot = 0; slot < ic->ic_mld_link_count; slot++)
                    if (ic->ic_mld_links[slot].ap_link_id == id)
                        break;
                if (slot < ic->ic_mld_link_count) {
                    dest = type == IEEE80211_KDE_MLO_LINK ? &kdes->link[slot] :
                        &kdes->key[slot][type - IEEE80211_KDE_MLO_GTK];
                    if (*dest != NULL)
                        return EINVAL;
                    *dest = frm;
                }
            }
        }
        len -= frm[1] + 2;
        frm += frm[1] + 2;
    }
    return 0;
}

static int
ieee80211_validate_mlo_keys(struct ieee80211com *ic,
    struct ieee80211_node *ni, const struct ieee80211_mlo_kdes *kdes, int initial)
{
    int found = 0;
    if (initial && (kdes->mac == NULL ||
        !IEEE80211_ADDR_EQ(kdes->mac, ieee80211_rsn_peer_addr(ic, ni))))
        return EINVAL;
    for (int i = 0; i < ic->ic_mld_link_count; i++) {
        struct ieee80211_mld_link_info *link = &ic->ic_mld_links[i];
        const uint8_t *p = kdes->link[i];
        if (initial) {
            if (p == NULL || link->ni == NULL ||
                !IEEE80211_ADDR_EQ(p + 7, link->ni->ni_macaddr) || !(p[6] & 0x10))
                return EINVAL;
            size_t left = p[1] - 11;
            const uint8_t *rsn = p + 13;
            if (left < 2 || rsn[0] != IEEE80211_ELEMID_RSN || rsn[1] + 2 > left ||
                link->ni->ni_rsnie == NULL || rsn[1] != link->ni->ni_rsnie[1] ||
                memcmp(rsn, link->ni->ni_rsnie, rsn[1] + 2) != 0)
                return EINVAL;
            left -= rsn[1] + 2;
            const uint8_t *rsnxe = rsn + rsn[1] + 2;
            if (p[6] & 0x20) {
                if (left < 2 || rsnxe[0] != IEEE80211_ELEMID_RSNXE ||
                    rsnxe[1] + 2 != left ||
                    !ieee80211_rsnxe_matches(link->ni->ni_rsnxe,
                        link->ni->ni_rsnxe_len, rsnxe, left))
                    return EINVAL;
            } else if (left != 0 || link->ni->ni_rsnxe_len != 0)
                return EINVAL;
        }
        if (!link->assoc_accepted)
            continue;
        for (int kind = 0; kind < 3; kind++) {
            p = kdes->key[i][kind];
            int required = kind == 0 || (kind == 1 && (ni->ni_flags & IEEE80211_NODE_MFP)) ||
                (kind == 2 && (ni->ni_flags & IEEE80211_NODE_BEACON_PROT));
            if (p == NULL) {
                if (initial && required)
                    return EINVAL;
                continue;
            }
            int keylen = ieee80211_cipher_keylen(kind == 0 ?
                ni->ni_rsngroupcipher : ni->ni_rsngroupmgmtcipher);
            int prefix = kind == 0 ? 7 : 9;
            if (!required || keylen == 0 || p[1] != 4 + prefix + keylen)
                return EINVAL;
            if (kind != 0) {
                int kid = LE_READ_2(p + 6);
                if (kid < 2 + 2 * kind || kid > 3 + 2 * kind)
                    return EINVAL;
            } else
                found++;
        }
    }
    return found != 0 ? 0 : EINVAL;
}

static int
ieee80211_install_mlo_keys(struct ieee80211com *ic, struct ieee80211_node *ni,
    const struct ieee80211_mlo_kdes *kdes)
{
    for (int i = 0; i < ic->ic_mld_link_count; i++) {
        struct ieee80211_mld_link_info *link = &ic->ic_mld_links[i];
        if (!link->assoc_accepted)
            continue;
        for (int kind = 0; kind < 3; kind++) {
            const uint8_t *p = kdes->key[i][kind];
            if (p == NULL)
                continue;
            int kid = kind == 0 ? p[6] & 3 : LE_READ_2(p + 6);
            int offset = kind == 0 ? 13 : 15;
            enum ieee80211_cipher cipher = kind == 0 ? ni->ni_rsngroupcipher : ni->ni_rsngroupmgmtcipher;
            int keylen = ieee80211_cipher_keylen(cipher);
            struct ieee80211_key *k = &link->keys[kid];
            if (ieee80211_must_update_group_key(k, p + offset, keylen)) {
                ieee80211_reset_key_slot(ic, link->ni, k);
                k->k_id = kid;
                k->k_cipher = cipher;
                k->k_flags = IEEE80211_KEY_MLO | (kind == 0 ? IEEE80211_KEY_GROUP :
                    kind == 1 ? IEEE80211_KEY_IGTK : IEEE80211_KEY_BIGTK);
                k->k_len = (u_int)keylen;
                memcpy(k->k_key, p + offset, keylen);
                uint64_t pn = LE_READ_6(p + (kind == 0 ? 7 : 8));
                if (kind == 0) {
                    if (p[6] & 4)
                        k->k_flags |= IEEE80211_KEY_TX;
                    for (int tid = 0; tid < IEEE80211_NUM_TID; tid++)
                        k->k_rsc[tid] = pn;
                } else
                    k->k_mgmt_rsc = pn;
                int err = (*ic->ic_set_key)(ic, link->ni, k);
                if (err != 0) {
                    ieee80211_reset_key_slot(ic, link->ni, k);
                    return err;
                }
            }
            if (kind == 0)
                link->def_txkey = kid;
            else if (kind == 1) {
                link->igtk_kid = kid;
                ni->ni_flags |= IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_RXMGMTPROT;
                link->ni->ni_flags |= IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_RXMGMTPROT;
            }
        }
    }
    return 0;
}
#endif

/*
 * Process Message 1 of the 4-Way Handshake (sent by Authenticator).
 */
void
ieee80211_recv_4way_msg1(struct ieee80211com *ic,
                         struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211_ptk tptk;
    struct ieee80211_pmk *pmk;
    const u_int8_t *frm, *efrm;
    const u_int8_t *pmkid;
    
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode != IEEE80211_M_STA &&
        ic->ic_opmode != IEEE80211_M_IBSS)
        return;
#endif
    /*
     * Message 1 is always expected while RSN is active since some
     * APs will rekey the PTK by sending Msg1/4 after some time.
     */
    if (ni->ni_rsn_supp_state == RSNA_SUPP_INITIALIZE) {
        DPRINTF(("unexpected in state: %d\n", ni->ni_rsn_supp_state));
        return;
    }
    /*
     * FT fast transition installed the PTK from the Reassociation Response
     * and does not run a separate 4-way handshake.  A delayed Msg1 from the
     * old AP must not replace the FT PTK.
     */
    if (ni->ni_ft.ft_reassoc_complete) {
        XYLog("%s: ignoring 4-way Msg1 after FT reassociation\n", __func__);
        return;
    }
    /* enforce monotonicity of key request replay counter */
    if (ni->ni_replaycnt_ok &&
        BE_READ_8(key->replaycnt) <= ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    
    /* parse key data field (may contain an encapsulated PMKID) */
    frm = (const u_int8_t *)&key[1];
    efrm = frm + BE_READ_2(key->paylen);
    
    pmkid = NULL;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm)
            break;
        switch (frm[0]) {
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4)
                    break;
                if (memcmp(&frm[2], IEEE80211_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case IEEE80211_KDE_PMKID:
                            pmkid = frm;
                            break;
                    }
                }
                break;
        }
        frm += 2 + frm[1];
    }
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (ieee80211_rsn_uses_mld(ic, ni)) {
        struct ieee80211_mlo_kdes kdes;
        if (ieee80211_parse_mlo_kdes(ic, (const uint8_t *)&key[1],
                BE_READ_2(key->paylen), &kdes) != 0 || kdes.mac == NULL ||
            !IEEE80211_ADDR_EQ(kdes.mac, ieee80211_rsn_peer_addr(ic, ni)))
            return;
    }
#endif
    /* check that the PMKID KDE is valid (if present) */
    if (pmkid != NULL && pmkid[1] != 4 + 16)
        return;
    /*
     * Initial FT-SAE association always runs the SAE exchange first.  Do not
     * let a stale PMKSA cache entry (possibly a non-FT SAE or PSK entry) stand
     * in for the XXKey and then derive PMK-R0/R1 from the wrong key.
     */
    if (ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms) &&
        (!ieee80211_node_allow_wpa3(ic, ni) ||
         ni->ni_sae.sae_state != SAE_STATE_ACCEPTED))
        return;
    
    if (ieee80211_is_8021x_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
        /* retrieve the PMK for this (AP,PMKID) */
        pmk = ieee80211_pmksa_find(ic, ni,
                                   (pmkid != NULL) ? &pmkid[6] : NULL);
        if (pmk == NULL) {
            DPRINTF(("no PMK available for %s\n",
                     ether_sprintf(ni->ni_macaddr)));
            return;
        }
        memcpy(ni->ni_pmk, pmk->pmk_key, IEEE80211_PMK_LEN);
    } else if (ieee80211_node_allow_wpa3(ic, ni) &&
        ni->ni_sae.sae_state == SAE_STATE_ACCEPTED) {
        memcpy(ni->ni_pmk, ni->ni_sae.sae_pmk, IEEE80211_PMK_LEN);
    } else if (ieee80211_is_sae_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
        /*
         * SAE PMKSA reuse: this join skipped the dragonfly exchange. Drop
         * the message instead of falling through to the pre-shared key when
         * the cache has no usable entry for this AP/PMKID - an SAE session
         * never runs on the PSK.
         */
        if ((pmk = ieee80211_pmksa_find(ic, ni,
             (pmkid != NULL) ? &pmkid[6] : NULL)) == NULL) {
            DPRINTF(("no PMK available for %s\n",
                     ether_sprintf(ni->ni_macaddr)));
            return;
        }
        memcpy(ni->ni_pmk, pmk->pmk_key, IEEE80211_PMK_LEN);
    } else if (ni->ni_rsnakms == IEEE80211_AKM_OWE) {
        if (ni->ni_owe.state != 2 || !(ni->ni_flags & IEEE80211_NODE_PMK) ||
            (pmkid != NULL && timingsafe_bcmp(pmkid + 6, ni->ni_pmkid,
                IEEE80211_PMKID_LEN) != 0))
            return;
    } else    /* use pre-shared key */
        memcpy(ni->ni_pmk, ic->ic_psk, IEEE80211_PMK_LEN);
    ni->ni_flags |= IEEE80211_NODE_PMK;

    if (ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
        /*
         * FT-SAE over an MLD would require FT IEs and key-holder identities
         * inside the MLE per-link profile, which this implementation does
         * not build.  Refuse the handshake explicitly instead of deriving a
         * link PTK from incomplete FT state.
         */
        if (ieee80211_rsn_uses_mld(ic, ni)) {
            XYLog("%s: FT-SAE over MLO is not implemented\n", __func__);
            return;
        }
        /*
         * The SAE PMK is the XXKey.  PMK-R0/R1 and their names need the
         * MDIE and R0KH-ID/R1KH-ID captured from the Association Response.
         */
        if (!ni->ni_ft.ft_pmk_r1_valid &&
            ieee80211_ft_derive_keys(ni, ni->ni_pmk,
                ieee80211_rsn_own_addr(ic, ni)) != 0) {
            XYLog("%s: FT key derivation failed for %s\n", __func__,
                ether_sprintf(ni->ni_macaddr));
            return;
        }
        if (!ni->ni_ft.ft_pmk_r1_valid)
            return;
        memcpy(ni->ni_pmk, ni->ni_ft.ft_pmk_r1, IEEE80211_PMK_LEN);
        memcpy(ni->ni_pmkid, ni->ni_ft.ft_pmk_r1_name, IEEE80211_PMKID_LEN);
        ni->ni_flags |= IEEE80211_NODE_PMKID | IEEE80211_NODE_PMK;
    }

    /* save authenticator's nonce (ANonce) */
    memcpy(ni->ni_nonce, key->nonce, EAPOL_KEY_NONCE_LEN);

    /* generate supplicant's nonce (SNonce) */
    arc4random_buf(ic->ic_nonce, EAPOL_KEY_NONCE_LEN);

    /* TPTK = CalcPTK(PMK, ANonce, SNonce) */
    if (ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms))
        ieee80211_ft_derive_ptk(ni->ni_pmk, ieee80211_rsn_peer_addr(ic, ni),
            ieee80211_rsn_own_addr(ic, ni), ni->ni_nonce, ic->ic_nonce,
            &tptk);
    else
        ieee80211_derive_ptk((enum ieee80211_akm)ni->ni_rsnakms, ni->ni_pmk, ieee80211_rsn_peer_addr(ic, ni),
                         ieee80211_rsn_own_addr(ic, ni), ni->ni_nonce, ic->ic_nonce, &tptk);
    
    /* We are now expecting a new pairwise key. */
    ni->ni_flags |= IEEE80211_NODE_RSN_NEW_PTK;
    
    if (ic->ic_if.if_flags & IFF_DEBUG)
        XYLog("%s: received msg %d/%d of the %s handshake from %s\n",
              ic->ic_if.if_xname, 1, 4, "4-way",
              ether_sprintf(ni->ni_macaddr));
    
    /* send message 2 to authenticator using TPTK */
    (void)ieee80211_send_4way_msg2(ic, ni, key->replaycnt, &tptk);
}

#ifndef IEEE80211_STA_ONLY
/*
 * Process Message 2 of the 4-Way Handshake (sent by Supplicant).
 */
void
ieee80211_recv_4way_msg2(struct ieee80211com *ic,
                         struct ieee80211_eapol_key *key, struct ieee80211_node *ni,
                         const u_int8_t *rsnie)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211_ptk tptk;
    
    if (ic->ic_opmode != IEEE80211_M_HOSTAP &&
        ic->ic_opmode != IEEE80211_M_IBSS)
        return;
    
    /* discard if we're not expecting this message */
    if (ni->ni_rsn_state != RSNA_PTKSTART &&
        ni->ni_rsn_state != RSNA_PTKCALCNEGOTIATING) {
        DPRINTF(("unexpected in state: %d\n", ni->ni_rsn_state));
        return;
    }
    ni->ni_rsn_state = RSNA_PTKCALCNEGOTIATING;
    
    /* NB: replay counter has already been verified by caller */
    
    /* PTK = CalcPTK(ANonce, SNonce) */
    ieee80211_derive_ptk((enum ieee80211_akm)ni->ni_rsnakms, ni->ni_pmk, ic->ic_myaddr,
                         ni->ni_macaddr, ni->ni_nonce, key->nonce, &tptk);
    
    /* check Key MIC field using KCK */
    if (ieee80211_eapol_key_check_mic(key, tptk.kck, ni->ni_rsnakms) != 0) {
        DPRINTF(("key MIC failed\n"));
        ic->ic_stats.is_rx_eapol_badmic++;
        return;    /* will timeout.. */
    }
    
    timeout_del(&ni->ni_eapol_to);
    ni->ni_rsn_state = RSNA_PTKCALCNEGOTIATING_2;
    ni->ni_rsn_retries = 0;
    
    /* install TPTK as PTK now that MIC is verified */
    memcpy(&ni->ni_ptk, &tptk, sizeof(tptk));
    
    /*
     * The RSN IE must match bit-wise with what the STA included in its
     * (Re)Association Request.
     */
    if (ni->ni_rsnie == NULL || rsnie[1] != ni->ni_rsnie[1] ||
        memcmp(rsnie, ni->ni_rsnie, 2 + rsnie[1]) != 0) {
        IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH,
                            IEEE80211_REASON_RSN_DIFFERENT_IE);
        ieee80211_node_leave(ic, ni);
        return;
    }
    
    if (ic->ic_if.if_flags & IFF_DEBUG)
        XYLog("%s: received msg %d/%d of the %s handshake from %s\n",
              ic->ic_if.if_xname, 2, 4, "4-way",
              ether_sprintf(ni->ni_macaddr));
    
    /* send message 3 to supplicant */
    (void)ieee80211_send_4way_msg3(ic, ni);
}
#endif	/* IEEE80211_STA_ONLY */

/* 
 * Check if a group key must be updated with a new GTK from an EAPOL frame.
 * Manipulated group key handshake messages could trick clients into
 * reinstalling an already used group key and hence lower or reset the
 * associated replay counter. This check prevents such attacks.
 */
int
ieee80211_must_update_group_key(struct ieee80211_key *k, const uint8_t *gtk,
                                int len)
{
    XYLog("%s\n", __FUNCTION__);
    return (k->k_cipher == IEEE80211_CIPHER_NONE || k->k_len != len ||
            memcmp(k->k_key, gtk, len) != 0);
}

static void
ieee80211_reset_key_slot(struct ieee80211com *ic,
    struct ieee80211_node *ni, struct ieee80211_key *k)
{
    if (k->k_priv != NULL)
        ieee80211_delete_key(ic, ni, k);
    memset(k, 0, sizeof(*k));
}

static int
ieee80211_ft_unwrap_key(struct ieee80211_node *ni, const u_int8_t *wrapped,
    size_t wrapped_len, u_int8_t *key, size_t key_len)
{
    aes_key_wrap_ctx ctx;

    if (wrapped_len != key_len + 8 || key_len == 0 || key_len % 8 != 0)
        return -1;
    aes_key_wrap_set_key_wrap_only(&ctx, ni->ni_ptk.kek, 16);
    if (aes_key_unwrap(&ctx, wrapped, key, key_len / 8) != 0) {
        explicit_bzero(&ctx, sizeof(ctx));
        return -1;
    }
    explicit_bzero(&ctx, sizeof(ctx));
    return 0;
}

/*
 * Install one FT key.  A driver can reject the key for timing reasons (the
 * firmware node does not exist yet), because its command ring is momentarily
 * full, or because the key cannot be offloaded at this point.  Rather than
 * abandoning the whole roam, retry once with the software crypto backend; it
 * keeps the link usable and a later key update can move the key back to
 * hardware.
 */
static int
ieee80211_ft_set_key(struct ieee80211com *ic, struct ieee80211_node *ni,
    struct ieee80211_key *k, const char *what)
{
    int error;

    error = (*ic->ic_set_key)(ic, ni, k);
    if (error == 0)
        return 0;
    if (ieee80211_set_key(ic, ni, k) == 0) {
        XYLog("%s: %s key installed via software fallback after error %d\n",
            __func__, what, error);
        return 0;
    }
    return error;
}

/*
 * Install the PTK and the GTK/IGTK/BIGTK subelements carried by the FT
 * Reassociation Response.  FT derives and installs the PTK before the
 * 4-way handshake, so the key-holder identities in the FTIE have already
 * been validated by ieee80211_ft_validate_reassoc_resp().
 */
int
ieee80211_ft_install_keys(struct ieee80211com *ic,
    struct ieee80211_node *ni, const u_int8_t *ftie, size_t ftie_len)
{
    struct ieee80211_key *k;
    const u_int8_t *p, *end, *payload;
    u_int8_t keybuf[32];
    size_t keylen, plen;
    u_int16_t kid;
    int deferlink = 0;
    int cipherlen;

    if (ftie == NULL || ftie[0] != IEEE80211_ELEMID_FTE ||
        ftie[1] < IEEE80211_FTIE_FIXED_LEN ||
        2 + ftie[1] != ftie_len ||
        ic->ic_ft_roam.ptk_valid == 0)
        return -1;

    memcpy(&ni->ni_ptk, &ic->ic_ft_roam.ptk, sizeof(ni->ni_ptk));

    /* Pairwise key (CCMP TK). */
    cipherlen = ieee80211_cipher_keylen(ni->ni_rsncipher);
    if (cipherlen <= 0 || cipherlen > (int)sizeof(keybuf))
        return -1;
    k = &ni->ni_pairwise_key;
    ieee80211_reset_key_slot(ic, ni, k);
    k->k_cipher = ni->ni_rsncipher;
    k->k_len = cipherlen;
    memcpy(k->k_key, ni->ni_ptk.tk, cipherlen);
    switch (ieee80211_ft_set_key(ic, ni, k, "pairwise")) {
    case 0:
        break;
    default:
        XYLog("%s: FT pairwise key install failed\n", __func__);
        return -1;
    }
    ni->ni_flags |= IEEE80211_NODE_RXPROT;

    p = ftie + 2 + IEEE80211_FTIE_FIXED_LEN;
    end = ftie + ftie_len;
    while (p + 2 <= end) {
        plen = p[1];
        if (p + 2 + plen > end)
            break;
        payload = p + 2;
        switch (p[0]) {
        case IEEE80211_FTIE_SUBELEM_GTK:
            if (plen < 11 + 24)
                goto fail;
            keylen = plen - 19;
            if (keylen > sizeof(keybuf) || keylen == 0 ||
                (int)keylen != ieee80211_cipher_keylen(
                    ni->ni_rsngroupcipher) ||
                payload[2] != keylen)
                goto fail;
            kid = LE_READ_2(payload) & 3;
            if (ieee80211_ft_unwrap_key(ni, payload + 11, plen - 11,
                keybuf, keylen) != 0)
                goto fail;
            k = &ic->ic_nw_keys[kid];
            if (ieee80211_must_update_group_key(k, keybuf, (int)keylen)) {
                ieee80211_reset_key_slot(ic, ni, k);
                k->k_id = (u_int8_t)kid;
                k->k_cipher = ni->ni_rsngroupcipher;
                k->k_flags = IEEE80211_KEY_GROUP;
                if (LE_READ_2(payload) & (1 << 2))
                    k->k_flags |= IEEE80211_KEY_TX;
                k->k_rsc[0] = LE_READ_6(payload + 3);
                k->k_len = (u_int)keylen;
                memcpy(k->k_key, keybuf, keylen);
                if (ieee80211_ft_set_key(ic, ni, k, "GTK") != 0)
                    deferlink = 1;
            }
            break;
        case IEEE80211_FTIE_SUBELEM_IGTK:
        case IEEE80211_FTIE_SUBELEM_BIGTK:
            if (plen < 17 + 24)
                goto fail;
            keylen = payload[8];
            if (plen != 17 + keylen || keylen > sizeof(keybuf) ||
                keylen == 0 || (int)keylen != ieee80211_cipher_keylen(
                    ni->ni_rsngroupmgmtcipher))
                goto fail;
            kid = LE_READ_2(payload);
            if ((p[0] == IEEE80211_FTIE_SUBELEM_IGTK &&
                 kid != 4 && kid != 5) ||
                (p[0] == IEEE80211_FTIE_SUBELEM_BIGTK &&
                 kid != 6 && kid != 7))
                goto fail;
            if (ieee80211_ft_unwrap_key(ni, payload + 9, keylen + 8,
                keybuf, keylen) != 0)
                goto fail;
            k = &ic->ic_nw_keys[kid];
            if (ieee80211_must_update_group_key(k, keybuf, (int)keylen)) {
                ieee80211_reset_key_slot(ic, ni, k);
                k->k_id = (u_int8_t)kid;
                k->k_cipher = ni->ni_rsngroupmgmtcipher;
                k->k_flags = (p[0] == IEEE80211_FTIE_SUBELEM_IGTK) ?
                    IEEE80211_KEY_IGTK : IEEE80211_KEY_BIGTK;
                k->k_mgmt_rsc = LE_READ_6(payload + 2);
                k->k_len = (u_int)keylen;
                memcpy(k->k_key, keybuf, keylen);
                if (ieee80211_ft_set_key(ic, ni, k,
                    p[0] == IEEE80211_FTIE_SUBELEM_IGTK ? "IGTK" : "BIGTK")
                    != 0)
                    deferlink = 1;
                else if (p[0] == IEEE80211_FTIE_SUBELEM_IGTK) {
                    ni->ni_flags |= IEEE80211_NODE_TXMGMTPROT;
                    ni->ni_flags |= IEEE80211_NODE_RXMGMTPROT;
                    ic->ic_igtk_kid = kid;
                }
            } else if (p[0] == IEEE80211_FTIE_SUBELEM_IGTK)
                ic->ic_igtk_kid = kid;
            break;
        default:
            break;
        }
        p += 2 + plen;
    }

    if (deferlink) {
        XYLog("%s: FT group key install deferred, aborting roam\n",
            __func__);
        return -1;
    }
    ni->ni_flags |= IEEE80211_NODE_TXRXPROT;
    ni->ni_port_valid = 1;
    ni->ni_assoc_fail = 0;
    /*
     * FT skipped the 4-way handshake, so move the RSN supplicant state to
     * PTK-done explicitly.  Otherwise a later group-key handshake would be
     * discarded as "unexpected in state INITIALIZE".
     */
    ni->ni_rsn_supp_state = RNSA_SUPP_PTKDONE;
    ic->ic_rsngroupcipher = ni->ni_rsngroupcipher;
    ieee80211_set_link_state(ic, LINK_STATE_UP);
    explicit_bzero(keybuf, sizeof(keybuf));
    return 0;

fail:
    explicit_bzero(keybuf, sizeof(keybuf));
    return -1;
}

/*
 * Process Message 3 of the 4-Way Handshake (sent by Authenticator).
 */
void
ieee80211_recv_4way_msg3(struct ieee80211com *ic,
                         struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211_ptk tptk;
    struct ieee80211_key *k;
    const u_int8_t *frm, *efrm;
    const u_int8_t *rsnie1, *rsnie2, *rsnxe, *gtk, *igtk, *bigtk;
    const u_int8_t *mdie, *ftie;
    u_int16_t info, reason = 0;
    int keylen, deferlink = 0;
    int mlo = 0;
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    struct ieee80211_mlo_kdes kdes;
    mlo = ieee80211_rsn_uses_mld(ic, ni);
#endif
    
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode != IEEE80211_M_STA &&
        ic->ic_opmode != IEEE80211_M_IBSS)
        return;
#endif
    /* discard if we're not expecting this message */
    if (ni->ni_rsn_supp_state != RSNA_SUPP_PTKNEGOTIATING &&
        ni->ni_rsn_supp_state != RNSA_SUPP_PTKDONE) {
        DPRINTF(("unexpected in state: %d\n", ni->ni_rsn_supp_state));
        return;
    }
    /* enforce monotonicity of key request replay counter */
    if (ni->ni_replaycnt_ok &&
        BE_READ_8(key->replaycnt) <= ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    /* make sure that a PMK has been selected */
    if (!(ni->ni_flags & IEEE80211_NODE_PMK)) {
        DPRINTF(("no PMK found for %s\n",
                 ether_sprintf(ni->ni_macaddr)));
        return;
    }
    /* check that ANonce matches that of Message 1 */
    if (memcmp(key->nonce, ni->ni_nonce, EAPOL_KEY_NONCE_LEN) != 0) {
        DPRINTF(("ANonce does not match msg 1/4\n"));
        return;
    }
    /* TPTK = CalcPTK(PMK-R1, ANonce, SNonce) */
    if (ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms))
        ieee80211_ft_derive_ptk(ni->ni_pmk, ieee80211_rsn_peer_addr(ic, ni),
            ieee80211_rsn_own_addr(ic, ni), key->nonce, ic->ic_nonce,
            &tptk);
    else
        ieee80211_derive_ptk((enum ieee80211_akm)ni->ni_rsnakms, ni->ni_pmk, ieee80211_rsn_peer_addr(ic, ni),
                         ieee80211_rsn_own_addr(ic, ni), key->nonce, ic->ic_nonce, &tptk);
    
    info = BE_READ_2(key->info);
    
    /* check Key MIC field using KCK */
    if (ieee80211_eapol_key_check_mic(key, tptk.kck, ni->ni_rsnakms) != 0) {
        DPRINTF(("key MIC failed\n"));
        ic->ic_stats.is_rx_eapol_badmic++;
        return;
    }
    /* install TPTK as PTK now that MIC is verified */
    memcpy(&ni->ni_ptk, &tptk, sizeof(tptk));
    
    /* if encrypted, decrypt Key Data field using KEK */
    if ((info & EAPOL_KEY_ENCRYPTED) &&
        ieee80211_eapol_key_decrypt(key, ni->ni_ptk.kek) != 0) {
        DPRINTF(("decryption failed\n"));
        return;
    }
    
    /* parse key data field */
    frm = (const u_int8_t *)&key[1];
    efrm = frm + BE_READ_2(key->paylen);
    
    /*
     * Some WPA1+WPA2 APs (like hostapd) appear to include both WPA and
     * RSN IEs in message 3/4.  We only take into account the IE of the
     * version of the protocol we negotiated at association time.
     */
    rsnie1 = rsnie2 = rsnxe = gtk = igtk = bigtk = mdie = ftie = NULL;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm)
            break;
        switch (frm[0]) {
            case IEEE80211_ELEMID_RSN:
                if (ni->ni_rsnprotos != IEEE80211_PROTO_RSN)
                    break;
                if (rsnie1 == NULL)
                    rsnie1 = frm;
                else if (rsnie2 == NULL)
                    rsnie2 = frm;
                /* ignore others if more than two RSN IEs */
                break;
            case IEEE80211_ELEMID_RSNXE:
                rsnxe = frm;
                break;
            case IEEE80211_ELEMID_MDE:
                mdie = frm;
                break;
            case IEEE80211_ELEMID_FTE:
                ftie = frm;
                break;
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4)
                    break;
                if (memcmp(&frm[2], IEEE80211_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case IEEE80211_KDE_GTK:
                            gtk = frm;
                            break;
                        case IEEE80211_KDE_IGTK:
                            if (ni->ni_flags & IEEE80211_NODE_MFP)
                                igtk = frm;
                            break;
                        case IEEE80211_KDE_BIGTK:
                            if (ic->ic_beacon_prot &&
                                (ni->ni_flags & IEEE80211_NODE_BEACON_PROT))
                                bigtk = frm;
                            break;
                    }
                } else if (memcmp(&frm[2], MICROSOFT_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case 1:    /* WPA */
                            if (ni->ni_rsnprotos !=
                                IEEE80211_PROTO_WPA)
                                break;
                            rsnie1 = frm;
                            break;
                    }
                }
                break;
        }
        frm += 2 + frm[1];
    }
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (mlo && (((info & (EAPOL_KEY_ENCRYPTED | EAPOL_KEY_INSTALL | EAPOL_KEY_SECURE)) !=
            (EAPOL_KEY_ENCRYPTED | EAPOL_KEY_INSTALL | EAPOL_KEY_SECURE)) ||
        ieee80211_parse_mlo_kdes(ic, (const uint8_t *)&key[1], BE_READ_2(key->paylen), &kdes) != 0 ||
        ieee80211_validate_mlo_keys(ic, ni, &kdes, 1) != 0)) {
        reason = IEEE80211_REASON_RSN_DIFFERENT_IE;
        goto deauth;
    }
#endif
    /*
     * FT-SAE Message 3 must carry the MDIE/FTIE from the Association
     * Response and an RSNE whose sole PMKID is PMKR1Name.
     */
    if (mlo && ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
        XYLog("%s: FT-SAE over MLO is not implemented\n", __func__);
        reason = IEEE80211_REASON_RSN_DIFFERENT_IE;
        goto deauth;
    }
    if (!mlo && ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
        if (ieee80211_ft_validate_assoc_ies(ni, mdie, ftie) != 0) {
            DPRINTF(("FT: MDIE/FTIE mismatch in msg 3/4\n"));
            reason = IEEE80211_REASON_RSN_DIFFERENT_IE;
            goto deauth;
        }
        if (rsnie1 == NULL ||
            ieee80211_ft_validate_rsn_pmkid(rsnie1, 2 + rsnie1[1],
                ni->ni_ft.ft_pmk_r1_name) != 0) {
            DPRINTF(("FT: missing or wrong PMKR1Name in msg 3/4\n"));
            reason = IEEE80211_REASON_RSN_DIFFERENT_IE;
            goto deauth;
        }
    }
    /* first WPA/RSN IE is mandatory for a single-link association */
    if (!mlo && rsnie1 == NULL) {
        DPRINTF(("missing RSN IE\n"));
        return;
    }
    /* key data must be encrypted if GTK is included */
    if (gtk != NULL && !(info & EAPOL_KEY_ENCRYPTED)) {
        DPRINTF(("GTK not encrypted\n"));
        return;
    }
    /* GTK KDE must be included if IGTK KDE is present */
    if (igtk != NULL && gtk == NULL) {
        DPRINTF(("IGTK KDE found but GTK KDE missing\n"));
        return;
    }
    if (!mlo && ieee80211_node_allow_wpa3(ic, ni) && igtk == NULL) {
        reason = IEEE80211_REASON_AUTH_LEAVE;
        goto deauth;
    }
    /* Match the AP's pre-association RSNXE snapshot in the MIC-protected M3. */
    if (!mlo && ieee80211_node_allow_wpa3(ic, ni) && ni->ni_sae.sae_h2e &&
        (rsnxe == NULL ||
         !ieee80211_rsnxe_matches(ni->ni_rsnxe, ni->ni_rsnxe_len,
             rsnxe, (size_t)rsnxe[1] + 2))) {
        reason = IEEE80211_REASON_AUTH_LEAVE;
        goto deauth;
    }
    /* check that the Install bit is set if using pairwise keys */
    if (ni->ni_rsncipher != IEEE80211_CIPHER_USEGROUP &&
        !(info & EAPOL_KEY_INSTALL)) {
        DPRINTF(("pairwise cipher but !Install\n"));
        return;
    }
    
    /*
     * Check that first WPA/RSN IE is identical to the one received in
     * the beacon or probe response frame.
     */
    if (!mlo && !ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms) &&
        (ni->ni_rsnie == NULL || rsnie1[1] != ni->ni_rsnie[1] ||
        memcmp(rsnie1, ni->ni_rsnie, 2 + rsnie1[1]) != 0)) {
        reason = IEEE80211_REASON_RSN_DIFFERENT_IE;
        goto deauth;
    }
    
    /*
     * If a second RSN information element is present, use its pairwise
     * cipher suite or deauthenticate.
     */
    if (!mlo && rsnie2 != NULL) {
        struct ieee80211_rsnparams rsn;
        
        if (ieee80211_parse_rsn(ic, rsnie2, &rsn) == 0) {
            if (rsn.rsn_akms != ni->ni_rsnakms ||
                rsn.rsn_groupcipher != ni->ni_rsngroupcipher ||
                rsn.rsn_nciphers != 1 ||
                !(rsn.rsn_ciphers & ic->ic_rsnciphers)) {
                reason = IEEE80211_REASON_BAD_PAIRWISE_CIPHER;
                goto deauth;
            }
            /* use pairwise cipher suite of second RSN IE */
            ni->ni_rsnciphers = rsn.rsn_ciphers;
            ni->ni_rsncipher = (enum ieee80211_cipher)ni->ni_rsnciphers;
        }
    }
    
    /* update the last seen value of the key replay counter field */
    ni->ni_replaycnt = BE_READ_8(key->replaycnt);
    ni->ni_replaycnt_ok = 1;
    
    if (ic->ic_if.if_flags & IFF_DEBUG)
        XYLog("%s: received msg %d/%d of the %s handshake from %s\n",
              ic->ic_if.if_xname, 3, 4, "4-way",
              ether_sprintf(ni->ni_macaddr));
    
    /* send message 4 to authenticator */
    if (ieee80211_send_4way_msg4(ic, ni) != 0)
        return;    /* ..authenticator will retry */
    
    /*
     * Only install a new pairwise key if we are still expecting a new key,
     * as indicated by the NODE_RSN_NEW_PTK flag. An adversary could be
     * sending manipulated retransmissions of message 3 of the 4-way
     * handshake in an attempt to trick us into reinstalling an already
     * used pairwise key. If this attack succeeded, the incremental nonce
     * and replay counter associated with the key would be reset.
     * Against CCMP, the adversary could abuse this to replay and decrypt
     * packets. Against TKIP, it would become possible to replay, decrypt,
     * and forge packets.
     */
    if (ni->ni_rsncipher != IEEE80211_CIPHER_USEGROUP &&
        (ni->ni_flags & IEEE80211_NODE_RSN_NEW_PTK)) {
        u_int64_t prsc;
        
        /* check that key length matches that of pairwise cipher */
        keylen = ieee80211_cipher_keylen(ni->ni_rsncipher);
        if (BE_READ_2(key->keylen) != keylen) {
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        prsc = (!mlo && gtk == NULL) ? LE_READ_6(key->rsc) : 0;
        
        /* map PTK to 802.11 key */
        k = &ni->ni_pairwise_key;
        ieee80211_reset_key_slot(ic, ni, k);
        k->k_cipher = ni->ni_rsncipher;
        k->k_rsc[0] = prsc;
        k->k_len = (u_int)keylen;
        memcpy(k->k_key, ni->ni_ptk.tk, k->k_len);
        /* install the PTK */
        switch ((*ic->ic_set_key)(ic, ni, k)) {
            case 0:
                break;
            case EBUSY:
                deferlink = 1;
                break;
            default:
                reason = IEEE80211_REASON_AUTH_LEAVE;
                goto deauth;
        }
        ni->ni_flags &= ~IEEE80211_NODE_RSN_NEW_PTK;
        ni->ni_flags &= ~IEEE80211_NODE_TXRXPROT;
        ni->ni_flags |= IEEE80211_NODE_RXPROT;
    } else if (ni->ni_rsncipher != IEEE80211_CIPHER_USEGROUP)
        XYLog("%s: unexpected pairwise key update received from %s\n",
              ic->ic_if.if_xname, ether_sprintf(ni->ni_macaddr));
    
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (mlo) {
        if (ieee80211_install_mlo_keys(ic, ni, &kdes) != 0) {
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
    } else
#endif
    {
    if (gtk != NULL) {
        u_int8_t kid;
        
        /* check that key length matches that of group cipher */
        keylen = ieee80211_cipher_keylen(ni->ni_rsngroupcipher);
        if (gtk[1] != 6 + keylen) {
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        /* map GTK to 802.11 key */
        kid = gtk[6] & 3;
        k = &ic->ic_nw_keys[kid];
        if (ieee80211_must_update_group_key(k, &gtk[8], keylen)) {
            ieee80211_reset_key_slot(ic, ni, k);
            k->k_id = kid;    /* 0-3 */
            k->k_cipher = ni->ni_rsngroupcipher;
            k->k_flags = IEEE80211_KEY_GROUP;
            if (gtk[6] & (1 << 2))
                k->k_flags |= IEEE80211_KEY_TX;
            XYLog("%s k_len=%d rsc=%02X %02X %02X %02X %02X %02X\n", __FUNCTION__, keylen
                  , key->rsc[0], key->rsc[1], key->rsc[2], key->rsc[3], key->rsc[4], key->rsc[5]);
            k->k_rsc[0] = LE_READ_6(key->rsc);
            k->k_len = (u_int)keylen;
            memcpy(k->k_key, &gtk[8], k->k_len);
            /* install the GTK */
            switch ((*ic->ic_set_key)(ic, ni, k)) {
                case 0:
                    break;
                case EBUSY:
                    deferlink = 1;
                    break;
                default:
                reason = IEEE80211_REASON_AUTH_LEAVE;
                goto deauth;
            }
        }
    }
    if (igtk != NULL) {    /* implies MFP && gtk != NULL */
        u_int16_t kid;
        keylen = ieee80211_cipher_keylen(ni->ni_rsngroupmgmtcipher);
        
        /* check that the IGTK KDE is valid */
        if ((keylen != 16 && keylen != 32) ||
            igtk[1] != 4 + 8 + keylen) {
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        kid = LE_READ_2(&igtk[6]);
        if (kid != 4 && kid != 5) {
            DPRINTF(("unsupported IGTK id %u\n", kid));
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        /* map IGTK to 802.11 key */
        k = &ic->ic_nw_keys[kid];
        if (ieee80211_must_update_group_key(k, &igtk[14], keylen)) {
            ieee80211_reset_key_slot(ic, ni, k);
            k->k_id = kid;    /* either 4 or 5 */
            k->k_cipher = ni->ni_rsngroupmgmtcipher;
            k->k_flags = IEEE80211_KEY_IGTK;
            k->k_mgmt_rsc = LE_READ_6(&igtk[8]);    /* IPN */
            k->k_len = (u_int)keylen;
            memcpy(k->k_key, &igtk[14], k->k_len);
            /* install the IGTK */
            switch ((*ic->ic_set_key)(ic, ni, k)) {
                case 0:
                    ni->ni_flags |= IEEE80211_NODE_TXMGMTPROT;
                    ni->ni_flags |= IEEE80211_NODE_RXMGMTPROT;
                    ic->ic_igtk_kid = kid;
                    break;
                case EBUSY:
                    deferlink = 1;
                    break;
                default:
                    reason = IEEE80211_REASON_AUTH_LEAVE;
                    goto deauth;
            }
        } else {
            ic->ic_igtk_kid = kid;
        }
    }
    if (bigtk != NULL) {
        u_int16_t kid;

        keylen = ieee80211_cipher_keylen(ni->ni_rsngroupmgmtcipher);
        if ((keylen != 16 && keylen != 32) ||
            bigtk[1] != 4 + 8 + keylen) {
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        kid = LE_READ_2(&bigtk[6]);
        if (kid != 6 && kid != 7) {
            DPRINTF(("unsupported BIGTK id %u\n", kid));
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        k = &ic->ic_nw_keys[kid];
        if (ieee80211_must_update_group_key(k, &bigtk[14], keylen)) {
            ieee80211_reset_key_slot(ic, ni, k);
            k->k_id = kid;
            k->k_cipher = ni->ni_rsngroupmgmtcipher;
            k->k_flags = IEEE80211_KEY_BIGTK;
            k->k_mgmt_rsc = LE_READ_6(&bigtk[8]);
            k->k_len = (u_int)keylen;
            memcpy(k->k_key, &bigtk[14], k->k_len);
            switch ((*ic->ic_set_key)(ic, ni, k)) {
                case 0:
                    break;
                case EBUSY:
                    deferlink = 1;
                    break;
                default:
                    reason = IEEE80211_REASON_AUTH_LEAVE;
                    goto deauth;
            }
        }
    }
    }
    if (info & EAPOL_KEY_INSTALL)
        ni->ni_flags |= IEEE80211_NODE_TXRXPROT;
    
    if (info & EAPOL_KEY_SECURE) {
        ni->ni_flags |= IEEE80211_NODE_TXRXPROT;
#ifndef IEEE80211_STA_ONLY
        if (ic->ic_opmode != IEEE80211_M_IBSS ||
            ++ni->ni_key_count == 2)
#endif
        {
            if (deferlink == 0) {
                DPRINTF(("marking port %s valid\n",
                         ether_sprintf(ni->ni_macaddr)));
                ieee80211_authorize_port(ic, ni);
            }
            ni->ni_assoc_fail = 0;
            if (ic->ic_opmode == IEEE80211_M_STA)
                ic->ic_rsngroupcipher = ni->ni_rsngroupcipher;
        }
    }
deauth:
    if (reason != 0) {
        IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH,
                            reason);
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
    }
}

#ifndef IEEE80211_STA_ONLY
/*
 * Process Message 4 of the 4-Way Handshake (sent by Supplicant).
 */
void
ieee80211_recv_4way_msg4(struct ieee80211com *ic,
                         struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    if (ic->ic_opmode != IEEE80211_M_HOSTAP &&
        ic->ic_opmode != IEEE80211_M_IBSS)
        return;
    
    /* discard if we're not expecting this message */
    if (ni->ni_rsn_state != RSNA_PTKINITNEGOTIATING) {
        DPRINTF(("unexpected in state: %d\n", ni->ni_rsn_state));
        return;
    }
    
    /* NB: replay counter has already been verified by caller */
    
    /* check Key MIC field using KCK */
    if (ieee80211_eapol_key_check_mic(key, ni->ni_ptk.kck, ni->ni_rsnakms) != 0) {
        DPRINTF(("key MIC failed\n"));
        ic->ic_stats.is_rx_eapol_badmic++;
        return;    /* will timeout.. */
    }
    
    timeout_del(&ni->ni_eapol_to);
    ni->ni_rsn_state = RSNA_PTKINITDONE;
    ni->ni_rsn_retries = 0;
    
    if (ni->ni_rsncipher != IEEE80211_CIPHER_USEGROUP) {
        struct ieee80211_key *k;
        
        /* map PTK to 802.11 key */
        k = &ni->ni_pairwise_key;
        ieee80211_reset_key_slot(ic, ni, k);
        k->k_cipher = ni->ni_rsncipher;
        k->k_len = ieee80211_cipher_keylen(k->k_cipher);
        memcpy(k->k_key, ni->ni_ptk.tk, k->k_len);
        /* install the PTK */
        switch ((*ic->ic_set_key)(ic, ni, k)) {
            case 0:
            case EBUSY:
                break;
            default:
                IEEE80211_SEND_MGMT(ic, ni,
                                    IEEE80211_FC0_SUBTYPE_DEAUTH,
                                    IEEE80211_REASON_ASSOC_TOOMANY);
                ieee80211_node_leave(ic, ni);
                return;
        }
        ni->ni_flags |= IEEE80211_NODE_TXRXPROT;
    }
    if (ic->ic_opmode != IEEE80211_M_IBSS || ++ni->ni_key_count == 2) {
        DPRINTF(("marking port %s valid\n",
                 ether_sprintf(ni->ni_macaddr)));
        ni->ni_port_valid = 1;
    }
    
    if (ic->ic_if.if_flags & IFF_DEBUG)
        XYLog("%s: received msg %d/%d of the %s handshake from %s\n",
              ic->ic_if.if_xname, 4, 4, "4-way",
              ether_sprintf(ni->ni_macaddr));
    
    /* initiate a group key handshake for WPA */
    if (ni->ni_rsnprotos == IEEE80211_PROTO_WPA)
        (void)ieee80211_send_group_msg1(ic, ni);
    else
        ni->ni_rsn_gstate = RSNA_IDLE;
}

/*
 * Differentiate Message 2 from Message 4 of the 4-Way Handshake based on
 * the presence of an RSN or WPA Information Element.
 */
void
ieee80211_recv_4way_msg2or4(struct ieee80211com *ic,
                            struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    const u_int8_t *frm, *efrm;
    const u_int8_t *rsnie;
    
    if (BE_READ_8(key->replaycnt) != ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    
    /* parse key data field (check if an RSN IE is present) */
    frm = (const u_int8_t *)&key[1];
    efrm = frm + BE_READ_2(key->paylen);
    
    rsnie = NULL;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm)
            break;
        switch (frm[0]) {
            case IEEE80211_ELEMID_RSN:
                rsnie = frm;
                break;
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4)
                    break;
                if (memcmp(&frm[2], MICROSOFT_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case 1:    /* WPA */
                            rsnie = frm;
                            break;
                    }
                }
        }
        frm += 2 + frm[1];
    }
    if (rsnie != NULL)
        ieee80211_recv_4way_msg2(ic, key, ni, rsnie);
    else
        ieee80211_recv_4way_msg4(ic, key, ni);
}
#endif	/* IEEE80211_STA_ONLY */

/*
 * Process Message 1 of the RSN Group Key Handshake (sent by Authenticator).
 */
void
ieee80211_recv_rsn_group_msg1(struct ieee80211com *ic,
                              struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211_key *k;
    const u_int8_t *frm, *efrm;
    const u_int8_t *gtk, *igtk, *bigtk;
    u_int16_t info, kid, reason = 0;
    int keylen;
    
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode != IEEE80211_M_STA &&
        ic->ic_opmode != IEEE80211_M_IBSS)
        return;
#endif
    /* discard if we're not expecting this message */
    if (ni->ni_rsn_supp_state != RNSA_SUPP_PTKDONE) {
        DPRINTF(("unexpected in state: %d\n", ni->ni_rsn_supp_state));
        return;
    }
    /* enforce monotonicity of key request replay counter */
    if (BE_READ_8(key->replaycnt) <= ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    /* check Key MIC field using KCK */
    if (ieee80211_eapol_key_check_mic(key, ni->ni_ptk.kck, ni->ni_rsnakms) != 0) {
        DPRINTF(("key MIC failed\n"));
        ic->ic_stats.is_rx_eapol_badmic++;
        return;
    }
    info = BE_READ_2(key->info);
    
    /* check that encrypted and decrypt Key Data field using KEK */
    if (!(info & EAPOL_KEY_ENCRYPTED) ||
        ieee80211_eapol_key_decrypt(key, ni->ni_ptk.kek) != 0) {
        DPRINTF(("decryption failed\n"));
        return;
    }
    
    /* parse key data field (shall contain a GTK KDE) */
    frm = (const u_int8_t *)&key[1];
    efrm = frm + BE_READ_2(key->paylen);
    
    gtk = igtk = bigtk = NULL;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm)
            break;
        switch (frm[0]) {
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4)
                    break;
                if (memcmp(&frm[2], IEEE80211_OUI, 3) == 0) {
                    switch (frm[5]) {
                        case IEEE80211_KDE_GTK:
                            gtk = frm;
                            break;
                        case IEEE80211_KDE_IGTK:
                            if (ni->ni_flags & IEEE80211_NODE_MFP)
                                igtk = frm;
                            break;
                        case IEEE80211_KDE_BIGTK:
                            if (ic->ic_beacon_prot &&
                                (ni->ni_flags & IEEE80211_NODE_BEACON_PROT))
                                bigtk = frm;
                            break;
                    }
                }
                break;
        }
        frm += 2 + frm[1];
    }
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (ieee80211_rsn_uses_mld(ic, ni)) {
        struct ieee80211_mlo_kdes kdes;
        if (ieee80211_parse_mlo_kdes(ic, (const uint8_t *)&key[1], BE_READ_2(key->paylen), &kdes) != 0 ||
            ieee80211_validate_mlo_keys(ic, ni, &kdes, 0) != 0 ||
            ieee80211_install_mlo_keys(ic, ni, &kdes) != 0) {
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        ni->ni_replaycnt = BE_READ_8(key->replaycnt);
        ieee80211_send_group_msg2(ic, ni, NULL);
        return;
    }
#endif
    /* check that the GTK KDE is present */
    if (gtk == NULL) {
        DPRINTF(("GTK KDE missing\n"));
        return;
    }
    
    /* check that key length matches that of group cipher */
    keylen = ieee80211_cipher_keylen(ni->ni_rsngroupcipher);
    if (gtk[1] != 6 + keylen)
        return;
    
    /* map GTK to 802.11 key */
    kid = gtk[6] & 3;
    k = &ic->ic_nw_keys[kid];
    if (ieee80211_must_update_group_key(k, &gtk[8], keylen)) {
        ieee80211_reset_key_slot(ic, ni, k);
        k->k_id = kid;    /* 0-3 */
        k->k_cipher = ni->ni_rsngroupcipher;
        k->k_flags = IEEE80211_KEY_GROUP;
        if (gtk[6] & (1 << 2))
            k->k_flags |= IEEE80211_KEY_TX;
        k->k_rsc[0] = LE_READ_6(key->rsc);
        k->k_len = (u_int)keylen;
        memcpy(k->k_key, &gtk[8], k->k_len);
        /* install the GTK */
        switch ((*ic->ic_set_key)(ic, ni, k)) {
            case 0:
            case EBUSY:
                break;
            default:
                reason = IEEE80211_REASON_AUTH_LEAVE;
                goto deauth;
        }
    }
    if (igtk != NULL) {    /* implies MFP */
        keylen = ieee80211_cipher_keylen(ni->ni_rsngroupmgmtcipher);
        /* check that the IGTK KDE is valid */
        if ((keylen != 16 && keylen != 32) ||
            igtk[1] != 4 + 8 + keylen) {
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        kid = LE_READ_2(&igtk[6]);
        if (kid != 4 && kid != 5) {
            DPRINTF(("unsupported IGTK id %u\n", kid));
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        /* map IGTK to 802.11 key */
        k = &ic->ic_nw_keys[kid];
        if (ieee80211_must_update_group_key(k, &igtk[14], keylen)) {
            ieee80211_reset_key_slot(ic, ni, k);
            k->k_id = kid;    /* either 4 or 5 */
            k->k_cipher = ni->ni_rsngroupmgmtcipher;
            k->k_flags = IEEE80211_KEY_IGTK;
            k->k_mgmt_rsc = LE_READ_6(&igtk[8]);    /* IPN */
            k->k_len = (u_int)keylen;
            memcpy(k->k_key, &igtk[14], k->k_len);
            /* install the IGTK */
            switch ((*ic->ic_set_key)(ic, ni, k)) {
                case 0:
                    ni->ni_flags |= IEEE80211_NODE_TXMGMTPROT;
                    ni->ni_flags |= IEEE80211_NODE_RXMGMTPROT;
                    ic->ic_igtk_kid = kid;
                    break;
                case EBUSY:
                    break;
                default:
                    reason = IEEE80211_REASON_AUTH_LEAVE;
                    goto deauth;
            }
        } else {
            ic->ic_igtk_kid = kid;
        }
    }
    if (bigtk != NULL) {
        kid = LE_READ_2(&bigtk[6]);
        keylen = ieee80211_cipher_keylen(ni->ni_rsngroupmgmtcipher);
        if ((keylen != 16 && keylen != 32) ||
            bigtk[1] != 4 + 8 + keylen ||
            (kid != 6 && kid != 7)) {
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        k = &ic->ic_nw_keys[kid];
        if (ieee80211_must_update_group_key(k, &bigtk[14], keylen)) {
            ieee80211_reset_key_slot(ic, ni, k);
            k->k_id = kid;
            k->k_cipher = ni->ni_rsngroupmgmtcipher;
            k->k_flags = IEEE80211_KEY_BIGTK;
            k->k_mgmt_rsc = LE_READ_6(&bigtk[8]);
            k->k_len = (u_int)keylen;
            memcpy(k->k_key, &bigtk[14], k->k_len);
            switch ((*ic->ic_set_key)(ic, ni, k)) {
                case 0:
                case EBUSY:
                    break;
                default:
                    reason = IEEE80211_REASON_AUTH_LEAVE;
                    goto deauth;
            }
        }
    }
    if (info & EAPOL_KEY_SECURE) {
#ifndef IEEE80211_STA_ONLY
        if (ic->ic_opmode != IEEE80211_M_IBSS ||
            ++ni->ni_key_count == 2)
#endif
        {
            DPRINTF(("marking port %s valid\n",
                     ether_sprintf(ni->ni_macaddr)));
            ieee80211_authorize_port(ic, ni);
            ni->ni_assoc_fail = 0;
        }
    }
    /* update the last seen value of the key replay counter field */
    ni->ni_replaycnt = BE_READ_8(key->replaycnt);
    
    if (ic->ic_if.if_flags & IFF_DEBUG)
        XYLog("%s: received msg %d/%d of the %s handshake from %s\n",
              ic->ic_if.if_xname, 1, 2, "group key",
              ether_sprintf(ni->ni_macaddr));
    
    /* send message 2 to authenticator */
    (void)ieee80211_send_group_msg2(ic, ni, NULL);
    return;
deauth:
    IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH, reason);
    ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
}

/*
 * Process Message 1 of the WPA Group Key Handshake (sent by Authenticator).
 */
void
ieee80211_recv_wpa_group_msg1(struct ieee80211com *ic,
                              struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211_key *k;
    u_int16_t info;
    u_int8_t kid;
    int keylen;
    const uint8_t *gtk;
    
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode != IEEE80211_M_STA &&
        ic->ic_opmode != IEEE80211_M_IBSS)
        return;
#endif
    /* discard if we're not expecting this message */
    if (ni->ni_rsn_supp_state != RNSA_SUPP_PTKDONE) {
        DPRINTF(("unexpected in state: %d\n", ni->ni_rsn_supp_state));
        return;
    }
    /* enforce monotonicity of key request replay counter */
    if (BE_READ_8(key->replaycnt) <= ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    /* check Key MIC field using KCK */
    if (ieee80211_eapol_key_check_mic(key, ni->ni_ptk.kck, ni->ni_rsnakms) != 0) {
        DPRINTF(("key MIC failed\n"));
        ic->ic_stats.is_rx_eapol_badmic++;
        return;
    }
    /*
     * EAPOL-Key data field is encrypted even though WPA doesn't set
     * the ENCRYPTED bit in the info field.
     */
    if (ieee80211_eapol_key_decrypt(key, ni->ni_ptk.kek) != 0) {
        DPRINTF(("decryption failed\n"));
        return;
    }
    
    /* check that key length matches that of group cipher */
    keylen = ieee80211_cipher_keylen(ni->ni_rsngroupcipher);
    if (BE_READ_2(key->keylen) != keylen)
        return;
    
    /* check that the data length is large enough to hold the key */
    if (BE_READ_2(key->paylen) < keylen)
        return;
    
    info = BE_READ_2(key->info);
    
    /* map GTK to 802.11 key */
    kid = (info >> EAPOL_KEY_WPA_KID_SHIFT) & 3;
    k = &ic->ic_nw_keys[kid];
    gtk = (const uint8_t *)&key[1]; /* key data field contains the GTK */
    if (ieee80211_must_update_group_key(k, gtk, keylen)) {
        ieee80211_reset_key_slot(ic, ni, k);
        k->k_id = kid;    /* 0-3 */
        k->k_cipher = ni->ni_rsngroupcipher;
        k->k_flags = IEEE80211_KEY_GROUP;
        if (info & EAPOL_KEY_WPA_TX)
            k->k_flags |= IEEE80211_KEY_TX;
        k->k_rsc[0] = LE_READ_6(key->rsc);
        k->k_len = (u_int)keylen;
        memcpy(k->k_key, gtk, k->k_len);
        /* install the GTK */
        switch ((*ic->ic_set_key)(ic, ni, k)) {
            case 0:
            case EBUSY:
                break;
            default:
                IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH,
                                    IEEE80211_REASON_AUTH_LEAVE);
                ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
                return;
        }
    }
    if (info & EAPOL_KEY_SECURE) {
#ifndef IEEE80211_STA_ONLY
        if (ic->ic_opmode != IEEE80211_M_IBSS ||
            ++ni->ni_key_count == 2)
#endif
        {
            DPRINTF(("marking port %s valid\n",
                     ether_sprintf(ni->ni_macaddr)));
            ieee80211_authorize_port(ic, ni);
            ni->ni_assoc_fail = 0;
        }
    }
    /* update the last seen value of the key replay counter field */
    ni->ni_replaycnt = BE_READ_8(key->replaycnt);
    
    if (ic->ic_if.if_flags & IFF_DEBUG)
        XYLog("%s: received msg %d/%d of the %s handshake from %s\n",
              ic->ic_if.if_xname, 1, 2, "group key",
              ether_sprintf(ni->ni_macaddr));
    
    /* send message 2 to authenticator */
    (void)ieee80211_send_group_msg2(ic, ni, k);
}

#ifndef IEEE80211_STA_ONLY
/*
 * Process Message 2 of the Group Key Handshake (sent by Supplicant).
 */
void
ieee80211_recv_group_msg2(struct ieee80211com *ic,
                          struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    if (ic->ic_opmode != IEEE80211_M_HOSTAP &&
        ic->ic_opmode != IEEE80211_M_IBSS)
        return;
    
    /* discard if we're not expecting this message */
    if (ni->ni_rsn_gstate != RSNA_REKEYNEGOTIATING) {
        DPRINTF(("%s: unexpected in state: %d\n", ic->ic_if.if_xname,
                 ni->ni_rsn_gstate));
        return;
    }
    /* enforce monotonicity of key request replay counter */
    if (BE_READ_8(key->replaycnt) != ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    /* check Key MIC field using KCK */
    if (ieee80211_eapol_key_check_mic(key, ni->ni_ptk.kck, ni->ni_rsnakms) != 0) {
        DPRINTF(("key MIC failed\n"));
        ic->ic_stats.is_rx_eapol_badmic++;
        return;
    }
    
    timeout_del(&ni->ni_eapol_to);
    ni->ni_rsn_gstate = RSNA_REKEYESTABLISHED;
    
    if (ni->ni_flags & IEEE80211_NODE_REKEY) {
        int rekeysta = 0;
        ni->ni_flags &= ~IEEE80211_NODE_REKEY;
        ieee80211_iterate_nodes(ic,
                                ieee80211_count_rekeysta, &rekeysta);
        if (rekeysta == 0)
            ieee80211_setkeysdone(ic);
    }
    ni->ni_flags |= IEEE80211_NODE_TXRXPROT;
    
    ni->ni_rsn_gstate = RSNA_IDLE;
    ni->ni_rsn_retries = 0;
    
    if (ic->ic_if.if_flags & IFF_DEBUG)
        XYLog("%s: received msg %d/%d of the %s handshake from %s\n",
              ic->ic_if.if_xname, 2, 2, "group key",
              ether_sprintf(ni->ni_macaddr));
}

/*
 * EAPOL-Key Request frames are sent by the supplicant to request that the
 * authenticator initiates either a 4-Way Handshake or Group Key Handshake,
 * or to report a MIC failure in a TKIP MSDU.
 */
void
ieee80211_recv_eapol_key_req(struct ieee80211com *ic,
                             struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
{
    XYLog("%s\n", __FUNCTION__);
    u_int16_t info;
    
    if (ic->ic_opmode != IEEE80211_M_HOSTAP &&
        ic->ic_opmode != IEEE80211_M_IBSS)
        return;
    
    /* discard if we're not expecting this message */
    if (ni->ni_rsn_state != RSNA_PTKINITDONE) {
        DPRINTF(("unexpected in state: %d\n", ni->ni_rsn_state));
        return;
    }
    /* enforce monotonicity of key request replay counter */
    if (ni->ni_reqreplaycnt_ok &&
        BE_READ_8(key->replaycnt) <= ni->ni_reqreplaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    info = BE_READ_2(key->info);
    
    if (!(info & EAPOL_KEY_KEYMIC) ||
        ieee80211_eapol_key_check_mic(key, ni->ni_ptk.kck, ni->ni_rsnakms) != 0) {
        DPRINTF(("key request MIC failed\n"));
        ic->ic_stats.is_rx_eapol_badmic++;
        return;
    }
    /* update key request replay counter now that MIC is verified */
    ni->ni_reqreplaycnt = BE_READ_8(key->replaycnt);
    ni->ni_reqreplaycnt_ok = 1;
    
    if (info & EAPOL_KEY_ERROR) {    /* TKIP MIC failure */
        /* ignore reports from STAs not using TKIP */
        if (ic->ic_bss->ni_rsngroupcipher != IEEE80211_CIPHER_TKIP &&
            ni->ni_rsncipher != IEEE80211_CIPHER_TKIP) {
            DPRINTF(("MIC failure report from !TKIP STA: %s\n",
                     ether_sprintf(ni->ni_macaddr)));
            return;
        }
        ic->ic_stats.is_rx_remmicfail++;
        ieee80211_michael_mic_failure(ic, LE_READ_6(key->rsc));
        
    } else if (info & EAPOL_KEY_PAIRWISE) {
        /* initiate a 4-Way Handshake */
        
    } else {
        /*
         * Should change the GTK, initiate the 4-Way Handshake and
         * then execute a Group Key Handshake with all supplicants.
         */
    }
}
#endif	/* IEEE80211_STA_ONLY */
