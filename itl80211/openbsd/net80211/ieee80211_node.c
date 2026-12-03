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
/*	$OpenBSD: ieee80211_node.c,v 1.173 2019/09/02 12:54:21 stsp Exp $	*/
/*	$NetBSD: ieee80211_node.c,v 1.14 2004/05/09 09:18:47 dyoung Exp $	*/

/*-
 * Copyright (c) 2001 Atsushi Onoe
 * Copyright (c) 2002, 2003 Sam Leffler, Errno Consulting
 * Copyright (c) 2008 Damien Bergamini
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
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
#include <sys/tree.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>

#include <netinet/in.h>
#include <netinet/if_ether.h>

#if NBRIDGE > 0
#include <net/if_bridge.h>
#endif

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_priv.h>

struct ieee80211_node *ieee80211_node_alloc(struct ieee80211com *);
void ieee80211_node_free(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_node_copy(struct ieee80211com *, struct ieee80211_node *,
                         const struct ieee80211_node *);
void ieee80211_choose_rsnparams(struct ieee80211com *);
u_int8_t ieee80211_node_getrssi(struct ieee80211com *,
                                const struct ieee80211_node *);
int ieee80211_node_checkrssi(struct ieee80211com *,
                             const struct ieee80211_node *);
int ieee80211_ess_is_better(struct ieee80211com *ic, struct ieee80211_node *,
                            struct ieee80211_node *);
void ieee80211_node_set_timeouts(struct ieee80211_node *);
void ieee80211_setup_node(struct ieee80211com *, struct ieee80211_node *,
                          const u_int8_t *);
struct ieee80211_node *ieee80211_alloc_node_helper(struct ieee80211com *);
void ieee80211_node_switch_bss(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_node_addba_request(struct ieee80211_node *, int);
void ieee80211_node_addba_request_ac_be_to(void *);
void ieee80211_node_addba_request_ac_bk_to(void *);
void ieee80211_node_addba_request_ac_vi_to(void *);
void ieee80211_node_addba_request_ac_vo_to(void *);
void ieee80211_needs_auth(struct ieee80211com *, struct ieee80211_node *);
#ifndef IEEE80211_STA_ONLY
void ieee80211_node_join_ht(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_node_join_rsn(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_node_join_11g(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_node_leave_ht(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_node_leave_vht(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_node_leave_rsn(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_node_leave_11g(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_inact_timeout(void *);
void ieee80211_node_cache_timeout(void *);
#endif
void ieee80211_clean_inactive_nodes(struct ieee80211com *, int);

#ifndef IEEE80211_STA_ONLY
void
ieee80211_inact_timeout(void *arg)
{
    struct ieee80211com *ic = (struct ieee80211com *)arg;
    struct ieee80211_node *ni, *next_ni;
    int s;
    
    s = splnet();
    for (ni = RB_MIN(ieee80211_tree, &ic->ic_tree);
         ni != NULL; ni = next_ni) {
        next_ni = RB_NEXT(ieee80211_tree, &ic->ic_tree, ni);
        if (ni->ni_refcnt > 0)
            continue;
        if (ni->ni_inact < IEEE80211_INACT_MAX)
            ni->ni_inact++;
    }
    splx(s);
    
    timeout_add_sec(&ic->ic_inact_timeout, IEEE80211_INACT_WAIT);
}

void
ieee80211_node_cache_timeout(void *arg)
{
    struct ieee80211com *ic = (struct ieee80211com *)arg;
    
    ieee80211_clean_nodes(ic, 1);
    timeout_add_sec(&ic->ic_node_cache_timeout, IEEE80211_CACHE_WAIT);
}
#endif

/*
 * For debug purposes
 */
void
ieee80211_print_ess(struct ieee80211_ess *ess)
{
    ieee80211_print_essid(ess->essid, ess->esslen);
    if (ess->flags & IEEE80211_F_RSNON) {
        XYLog(" wpa");
        if (ess->rsnprotos & IEEE80211_PROTO_RSN)
            XYLog(",wpa2");
        if (ess->rsnprotos & IEEE80211_PROTO_WPA)
            XYLog(",wpa1");
        
        if (ess->rsnakms & IEEE80211_AKM_8021X ||
            ess->rsnakms & IEEE80211_AKM_SHA256_8021X)
            XYLog(",802.1x");
        XYLog(" ");
        
        if (ess->rsnciphers & IEEE80211_CIPHER_USEGROUP)
            XYLog(" usegroup");
        if (ess->rsnciphers & IEEE80211_CIPHER_WEP40)
            XYLog(" wep40");
        if (ess->rsnciphers & IEEE80211_CIPHER_WEP104)
            XYLog(" wep104");
        if (ess->rsnciphers & IEEE80211_CIPHER_TKIP)
            XYLog(" tkip");
        if (ess->rsnciphers & IEEE80211_CIPHER_CCMP)
            XYLog(" ccmp");
    }
    if (ess->flags & IEEE80211_F_WEPON) {
        int i = ess->def_txkey;
        
        XYLog(" wep,");
        if (ess->nw_keys[i].k_cipher & IEEE80211_CIPHER_WEP40)
            XYLog("wep40");
        if (ess->nw_keys[i].k_cipher & IEEE80211_CIPHER_WEP104)
            XYLog("wep104");
    }
    if (ess->flags == 0)
        XYLog(" clear");
    XYLog("\n");
}

void
ieee80211_print_ess_list(struct ieee80211com *ic)
{
    struct _ifnet		*ifp = &ic->ic_if;
    struct ieee80211_ess	*ess;
    
    XYLog("%s: known networks\n", ifp->if_xname);
    TAILQ_FOREACH(ess, &ic->ic_ess, ess_next) {
        ieee80211_print_ess(ess);
    }
}

struct ieee80211_ess *
ieee80211_get_ess(struct ieee80211com *ic, const char *nwid, int len)
{
    struct ieee80211_ess	*ess;
    
    TAILQ_FOREACH(ess, &ic->ic_ess, ess_next) {
        if (len == ess->esslen &&
            memcmp(ess->essid, nwid, ess->esslen) == 0)
            return ess;
    }
    
    return NULL;
}

void
ieee80211_del_ess(struct ieee80211com *ic, char *nwid, int len, int all)
{
    struct ieee80211_ess *ess, *next;
    
    TAILQ_FOREACH_SAFE(ess, &ic->ic_ess, ess_next, next) {
        if (ess == NULL) {
            XYLog("%s: ess == NULL!!!\n", __FUNCTION__);
            continue;
        }
        if (all == 1 || (ess->esslen == len &&
                         memcmp(ess->essid, nwid, len) == 0)) {
            TAILQ_REMOVE(&ic->ic_ess, ess, ess_next);
            explicit_bzero(ess, sizeof(*ess));
            free(ess);
            if (TAILQ_EMPTY(&ic->ic_ess))
                ic->ic_flags &= ~IEEE80211_F_AUTO_JOIN;
            if (all != 1)
                return;
        }
    }
}

/* Keep in sync with ieee80211_ioctl.c:ieee80211_ioctl_setnwkeys() */
static int
ieee80211_ess_setnwkeys(struct ieee80211_ess *ess,
                        const struct ieee80211_nwkey *nwkey)
{
    struct ieee80211_key *k;
    int error, i;
    
    if (nwkey->i_wepon == IEEE80211_NWKEY_OPEN) {
        if (!(ess->flags & IEEE80211_F_WEPON))
            return 0;
        ess->flags &= ~IEEE80211_F_WEPON;
        return ENETRESET;
    }
    if (nwkey->i_defkid < 1 || nwkey->i_defkid > IEEE80211_WEP_NKID)
        return EINVAL;
    
    for (i = 0; i < IEEE80211_WEP_NKID; i++) {
        if (nwkey->i_key[i].i_keylen == 0 ||
            nwkey->i_key[i].i_keydat == NULL)
            continue;	/* entry not set */
        if (nwkey->i_key[i].i_keylen > IEEE80211_KEYBUF_SIZE)
            return EINVAL;
        
        /* map wep key to ieee80211_key */
        k = &ess->nw_keys[i];
        memset(k, 0, sizeof(*k));
        if (nwkey->i_key[i].i_keylen <= 5)
            k->k_cipher = IEEE80211_CIPHER_WEP40;
        else
            k->k_cipher = IEEE80211_CIPHER_WEP104;
        k->k_len = ieee80211_cipher_keylen(k->k_cipher);
        k->k_flags = IEEE80211_KEY_GROUP | IEEE80211_KEY_TX;
        error = copyin((const user_addr_t)nwkey->i_key[i].i_keydat, k->k_key, k->k_len);
        if (error != 0)
            return error;
    }
    ess->def_txkey = nwkey->i_defkid - 1;
    ess->flags |= IEEE80211_F_WEPON;
    
    return ENETRESET;
}


/* Keep in sync with ieee80211_ioctl.c:ieee80211_ioctl_setwpaparms() */
static int
ieee80211_ess_setwpaparms(struct ieee80211_ess *ess,
                          const struct ieee80211_wpaparams *wpa)
{
    if (!wpa->i_enabled) {
        if (!(ess->flags & IEEE80211_F_RSNON))
            return 0;
        ess->flags &= ~IEEE80211_F_RSNON;
        ess->rsnprotos = 0;
        ess->rsnakms = 0;
        ess->rsngroupcipher = (enum ieee80211_cipher)0;
        ess->rsnciphers = 0;
        return ENETRESET;
    }
    
    ess->rsnprotos = 0;
    if (wpa->i_protos & IEEE80211_WPA_PROTO_WPA1)
        ess->rsnprotos |= IEEE80211_PROTO_WPA;
    if (wpa->i_protos & IEEE80211_WPA_PROTO_WPA2)
        ess->rsnprotos |= IEEE80211_PROTO_RSN;
    if (ess->rsnprotos == 0)	/* set to default (RSN) */
        ess->rsnprotos = IEEE80211_PROTO_RSN;
    
    ess->rsnakms = 0;
    if (wpa->i_akms & IEEE80211_WPA_AKM_PSK)
        ess->rsnakms |= IEEE80211_AKM_PSK;
    if (wpa->i_akms & IEEE80211_WPA_AKM_SHA256_PSK)
        ess->rsnakms |= IEEE80211_AKM_SHA256_PSK;
    if (wpa->i_akms & IEEE80211_WPA_AKM_8021X)
        ess->rsnakms |= IEEE80211_AKM_8021X;
    if (wpa->i_akms & IEEE80211_WPA_AKM_SHA256_8021X)
        ess->rsnakms |= IEEE80211_AKM_SHA256_8021X;
    if (wpa->i_akms & IEEE80211_WPA_AKM_SAE) {
        ess->rsnakms |= IEEE80211_AKM_SAE;
        ess->rsnakms |= IEEE80211_AKM_SAE_EXT;
        /*
         * FT-SAE is an explicit selection; do not add it implicitly here.
         */
    }
    if (wpa->i_akms & IEEE80211_WPA_AKM_FT_SAE)
        ess->rsnakms |= IEEE80211_AKM_FT_SAE;
    if (wpa->i_akms & IEEE80211_WPA_AKM_FT_SAE_EXT)
        ess->rsnakms |= IEEE80211_AKM_FT_SAE_EXT;
    if (wpa->i_akms & IEEE80211_WPA_AKM_OWE)
        ess->rsnakms |= IEEE80211_AKM_OWE;
    if (ess->rsnakms == 0)	/* set to default (PSK) */
        ess->rsnakms = IEEE80211_AKM_PSK;
    
    if (wpa->i_groupcipher == IEEE80211_WPA_CIPHER_WEP40)
        ess->rsngroupcipher = IEEE80211_CIPHER_WEP40;
    else if (wpa->i_groupcipher == IEEE80211_WPA_CIPHER_TKIP)
        ess->rsngroupcipher = IEEE80211_CIPHER_TKIP;
    else if (wpa->i_groupcipher == IEEE80211_WPA_CIPHER_CCMP)
        ess->rsngroupcipher = IEEE80211_CIPHER_CCMP;
    else if (wpa->i_groupcipher == IEEE80211_WPA_CIPHER_WEP104)
        ess->rsngroupcipher = IEEE80211_CIPHER_WEP104;
    else  {	/* set to default */
        if (ess->rsnprotos & IEEE80211_PROTO_WPA)
            ess->rsngroupcipher = IEEE80211_CIPHER_TKIP;
        else
            ess->rsngroupcipher = IEEE80211_CIPHER_CCMP;
    }
    
    ess->rsnciphers = 0;
    if (wpa->i_ciphers & IEEE80211_WPA_CIPHER_TKIP)
        ess->rsnciphers |= IEEE80211_CIPHER_TKIP;
    if (wpa->i_ciphers & IEEE80211_WPA_CIPHER_CCMP)
        ess->rsnciphers |= IEEE80211_CIPHER_CCMP;
    if (wpa->i_ciphers & IEEE80211_WPA_CIPHER_USEGROUP)
        ess->rsnciphers = IEEE80211_CIPHER_USEGROUP;
    if (ess->rsnciphers == 0) { /* set to default (CCMP, TKIP if WPA1) */
        ess->rsnciphers = IEEE80211_CIPHER_CCMP;
        if (ess->rsnprotos & IEEE80211_PROTO_WPA)
            ess->rsnciphers |= IEEE80211_CIPHER_TKIP;
    }
    
    ess->flags |= IEEE80211_F_RSNON;
    
    if (ess->rsnakms &
        (IEEE80211_AKM_8021X|IEEE80211_AKM_SHA256_8021X))
        ess->flags |= IEEE80211_JOIN_8021X;
    
    return ENETRESET;
}

static void
ieee80211_ess_clear_wep(struct ieee80211_ess *ess)
{
    int i;
    
    /* Disable WEP */
    for (i = 0; i < IEEE80211_WEP_NKID; i++) {
        explicit_bzero(&ess->nw_keys[i], sizeof(ess->nw_keys[0]));
    }
    ess->def_txkey = 0;
    ess->flags &= ~IEEE80211_F_WEPON;
}

static void
ieee80211_ess_clear_wpa(struct ieee80211_ess *ess)
{
    /* Disable WPA */
    ess->rsnprotos = ess->rsnakms =
    ess->rsnciphers = 0;
    ess->rsngroupcipher = (enum ieee80211_cipher)0;
    explicit_bzero(ess->psk, sizeof(ess->psk));
    explicit_bzero(ess->sae_pt, sizeof(ess->sae_pt));
    ess->sae_pt_valid = 0;
    explicit_bzero(ess->sae_pw_id, sizeof(ess->sae_pw_id));
    ess->sae_pw_id_len = 0;
    explicit_bzero(ess->sae_password, sizeof(ess->sae_password));
    ess->sae_password_len = 0;
    ess->flags &= ~(IEEE80211_F_PSK | IEEE80211_F_RSNON);
}

int
ieee80211_add_ess(struct ieee80211com *ic, struct ieee80211_join *join)
{
    struct ieee80211_ess *ess;
    int new_value = 0, ness = 0;
    
    /* only valid for station (aka, client) mode */
    if (ic->ic_opmode != IEEE80211_M_STA)
        return (0);
    
    TAILQ_FOREACH(ess, &ic->ic_ess, ess_next) {
        if (ess->esslen == join->i_len &&
            memcmp(ess->essid, join->i_nwid, ess->esslen) == 0)
            break;
        ness++;
    }
    
    if (ess == NULL) {
        /* if not found, and wpa/wep are set, then return */
        if ((join->i_flags & IEEE80211_JOIN_WPA) &&
            (join->i_flags & IEEE80211_JOIN_NWKEY)) {
            return (EINVAL);
        }
        if (ness > IEEE80211_CACHE_SIZE)
            return (ERANGE);
        new_value = 1;
        ess = (struct ieee80211_ess *)malloc(sizeof(*ess), 0, 0);
        if (ess == NULL)
            return (ENOMEM);
        memset(ess, 0, sizeof(*ess));
        memcpy(ess->essid, join->i_nwid, join->i_len);
        ess->esslen = join->i_len;
    }
    
    if (join->i_flags & IEEE80211_JOIN_WPA) {
        if (join->i_wpaparams.i_enabled) {
            if (!(ic->ic_caps & IEEE80211_C_RSN)) {
                free(ess);
                return ENODEV;
            }
            ieee80211_ess_setwpaparms(ess,
                                      &join->i_wpaparams);
            if (join->i_flags & IEEE80211_JOIN_WPAPSK) {
                ess->flags |= IEEE80211_F_PSK;
                explicit_bzero(ess->psk, sizeof(ess->psk));
                memcpy(ess->psk, &join->i_wpapsk.i_psk,
                       sizeof(ess->psk));
            }
            ieee80211_ess_clear_wep(ess);
        } else {
            ieee80211_ess_clear_wpa(ess);
        }
    } else if (join->i_flags & IEEE80211_JOIN_NWKEY) {
        if (join->i_nwkey.i_wepon) {
            if (!(ic->ic_caps & IEEE80211_C_WEP)) {
                free(ess);
                return ENODEV;
            }
            ieee80211_ess_setnwkeys(ess, &join->i_nwkey);
            ieee80211_ess_clear_wpa(ess);
        } else {
            ieee80211_ess_clear_wep(ess);
        }
    }
    
    if (new_value)
        TAILQ_INSERT_TAIL(&ic->ic_ess, ess, ess_next);
    
    return (0);
}

uint8_t
ieee80211_ess_adjust_rssi(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    uint8_t rssi = ni->ni_rssi;
    
    /*
     * Slightly punish 2 GHz RSSI values since they are usually
     * stronger than 5 GHz RSSI values.
     */
    if (IEEE80211_IS_CHAN_2GHZ(ni->ni_chan)) {
        if (ic->ic_max_rssi) {
            uint8_t p = (5 * ic->ic_max_rssi) / 100;
            if (rssi >= p)
                rssi -= p; /* punish by 5% */
        } else  {
            if (rssi >= 8)
                rssi -= 8; /* punish by 8 dBm */
        }
    }
    
    return rssi;
}

int
ieee80211_ess_calculate_score(struct ieee80211com *ic,
                              struct ieee80211_node *ni)
{
    int score = 0;
    uint8_t	min_5ghz_rssi;
    
    if (ic->ic_max_rssi)
        min_5ghz_rssi = IEEE80211_RSSI_THRES_RATIO_5GHZ;
    else
        min_5ghz_rssi = (uint8_t)IEEE80211_RSSI_THRES_5GHZ;
    
    /* not using join any */
    if (ieee80211_get_ess(ic, (const char*)ni->ni_essid, ni->ni_esslen))
        score += 32;
    
    /* Calculate the crypto score */
    if (ni->ni_rsnprotos & IEEE80211_PROTO_RSN)
        score += 16;
    if (ni->ni_rsnprotos & IEEE80211_PROTO_WPA)
        score += 8;
    if (ni->ni_capinfo & IEEE80211_CAPINFO_PRIVACY)
        score += 4;
    
    /* 5GHz with a good signal */
    if (IEEE80211_IS_CHAN_5GHZ(ni->ni_chan) &&
        ni->ni_rssi > min_5ghz_rssi)
        score += 2;
    
    /* HT/VHT available */
    if (ieee80211_node_supports_ht(ni))
        score++;
    if (ieee80211_node_supports_vht(ni))
        score++;
    
    /* Boost this AP if it had no auth/assoc failures in the past. */
    if (ni->ni_fails == 0)
        score += 21;
    
    return score;
}

/*
 * Given two APs, determine the "better" one of the two.
 * We compute a score based on the following attributes:
 *
 *  crypto: wpa2 > wpa1 > wep > open
 *  band: 5 GHz > 2 GHz provided 5 GHz rssi is above threshold
 *  supported standard revisions: 11ac > 11n > 11a/b/g
 *  rssi: rssi1 > rssi2 as a numeric comparison with a slight
 *         disadvantage for 2 GHz APs
 *
 * Crypto carries most weight, followed by band, followed by rssi.
 */
int
ieee80211_ess_is_better(struct ieee80211com *ic,
                        struct ieee80211_node *nicur, struct ieee80211_node *nican)
{
    struct _ifnet		*ifp = &ic->ic_if;
    int			 score_cur = 0, score_can = 0;
    int			 cur_rssi, can_rssi;
    
    score_cur = ieee80211_ess_calculate_score(ic, nicur);
    score_can = ieee80211_ess_calculate_score(ic, nican);
    
    cur_rssi = ieee80211_ess_adjust_rssi(ic, nicur);
    can_rssi = ieee80211_ess_adjust_rssi(ic, nican);
    
    if (can_rssi > cur_rssi)
        score_can++;
    
    if ((ifp->if_flags & IFF_DEBUG) && (score_can <= score_cur)) {
        XYLog("%s: AP %s ", ifp->if_xname,
              ether_sprintf(nican->ni_bssid));
        ieee80211_print_essid(nican->ni_essid, nican->ni_esslen);
        XYLog(" score %d\n", score_can);
    }
    
    return score_can > score_cur;
}

/* Determine whether a candidate AP belongs to a given ESS. */
int
ieee80211_match_ess(struct ieee80211_ess *ess, struct ieee80211_node *ni)
{
    if (ess->esslen != 0 &&
        (ess->esslen != ni->ni_esslen ||
         memcmp(ess->essid, ni->ni_essid, ess->esslen) != 0)) {
        ni->ni_assoc_fail |= IEEE80211_NODE_ASSOCFAIL_ESSID;
        return 0;
    }
    
    if (ess->flags & (IEEE80211_F_PSK | IEEE80211_F_RSNON)) {
        /* Ensure same WPA version. */
        if ((ni->ni_rsnprotos & IEEE80211_PROTO_RSN) &&
            (ess->rsnprotos & IEEE80211_PROTO_RSN) == 0) {
            ni->ni_assoc_fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
            return 0;
        }
        if ((ni->ni_rsnprotos & IEEE80211_PROTO_WPA) &&
            (ess->rsnprotos & IEEE80211_PROTO_WPA) == 0) {
            ni->ni_assoc_fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
            return 0;
        }
    } else if (ess->flags & IEEE80211_F_WEPON) {
        if ((ni->ni_capinfo & IEEE80211_CAPINFO_PRIVACY) == 0) {
            ni->ni_assoc_fail |= IEEE80211_NODE_ASSOCFAIL_PRIVACY;
            return 0;
        }
    } else {
        if ((ni->ni_capinfo & IEEE80211_CAPINFO_PRIVACY) != 0) {
            ni->ni_assoc_fail |= IEEE80211_NODE_ASSOCFAIL_PRIVACY;
            return 0;
        }
    }
    
    if (ess->esslen == 0 &&
        (ni->ni_capinfo & IEEE80211_CAPINFO_PRIVACY) != 0) {
        ni->ni_assoc_fail |= IEEE80211_NODE_ASSOCFAIL_PRIVACY;
        return 0;
    }
    
    return 1;
}

void
ieee80211_switch_ess(struct ieee80211com *ic)
{
    XYLog("%s\n", __FUNCTION__);
    struct _ifnet		*ifp = &ic->ic_if;
    struct ieee80211_ess	*ess, *seless = NULL;
    struct ieee80211_node	*ni, *selni = NULL;
    
    if (!ISSET(ifp->if_flags, IFF_RUNNING))
        return;
    
    /* Find the best AP matching an entry on our ESS join list. */
    RB_FOREACH(ni, ieee80211_tree, &ic->ic_tree) {
        if ((ic->ic_flags & IEEE80211_F_DESBSSID) &&
            !IEEE80211_ADDR_EQ(ic->ic_des_bssid, ni->ni_bssid))
            continue;
        
        TAILQ_FOREACH(ess, &ic->ic_ess, ess_next) {
            if (ieee80211_match_ess(ess, ni))
                break;
        }
        if (ess == NULL)
            continue;
        
        /*
         * Operate only on ic_des_essid if auto-join is disabled.
         * We might have a password stored for this network.
         */
        if (!ISSET(ic->ic_flags, IEEE80211_F_AUTO_JOIN)) {
            if (ic->ic_des_esslen == ni->ni_esslen &&
                memcmp(ic->ic_des_essid, ni->ni_essid,
                       ni->ni_esslen) == 0 &&
                ni->ni_esslen > 0) {
                ieee80211_set_ess(ic, ess, ni);
                return;
            }
            continue;
        }
        
        if (selni == NULL) {
            seless = ess;
            selni = ni;
            continue;
        }
        
        if (ieee80211_ess_is_better(ic, selni, ni)) {
            seless = ess;
            selni = ni;
        }
    }
    
    if (selni && seless && !(selni->ni_esslen == ic->ic_des_esslen &&
                             (memcmp(ic->ic_des_essid, selni->ni_essid,
                                     IEEE80211_NWID_LEN) == 0))) {
        if (ifp->if_flags & IFF_DEBUG) {
            XYLog("%s: best AP %s ", ifp->if_xname,
                  ether_sprintf(selni->ni_bssid));
            ieee80211_print_essid(selni->ni_essid,
                                  selni->ni_esslen);
            XYLog(" score %d\n",
                  ieee80211_ess_calculate_score(ic, selni));
            XYLog("%s: switching to network ", ifp->if_xname);
            ieee80211_print_essid(selni->ni_essid,
                                  selni->ni_esslen);
            if (seless->esslen == 0)
                XYLog(" via join any");
            XYLog("\n");
            
        }
        ieee80211_set_ess(ic, seless, selni);
    }
}

void
ieee80211_set_ess(struct ieee80211com *ic, struct ieee80211_ess *ess, 
                  struct ieee80211_node *ni)
{
    /*
     * A cached SAE PMKSA only stays valid while the ESS and its credentials
     * are unchanged; pick the flush decision before the fields are replaced.
     */
    int same_credentials =
        ic->ic_des_esslen == ess->esslen &&
        (ess->esslen == 0 ||
         memcmp(ic->ic_des_essid, ess->essid, ess->esslen) == 0) &&
        memcmp(ic->ic_psk, ess->psk, IEEE80211_PMK_LEN) == 0 &&
        (ess->sae_password_len == 0 ||
         (ess->sae_password_len == ic->ic_sae_password_len &&
          memcmp(ess->sae_password, ic->ic_sae_password,
          ess->sae_password_len) == 0)) &&
        ic->ic_sae_pw_id_len == ess->sae_pw_id_len &&
        (ess->sae_pw_id_len == 0 ||
         memcmp(ic->ic_sae_pw_id, ess->sae_pw_id,
         ess->sae_pw_id_len) == 0) &&
        (!ess->sae_pt_valid ||
         memcmp(ic->ic_sae_pt, ess->sae_pt, sizeof(ic->ic_sae_pt)) == 0);
    /*
     * The PMKSA file is keyed by the configured passphrase. Keep it across a
     * same-SSID credential refresh so entries written by the SAE exchange can
     * still be persisted; a change of SSID must drop it.
     */
    int keep_sae_password = ic->ic_sae_password_len != 0 &&
        ni != NULL && ic->ic_des_esslen == ni->ni_esslen &&
        (ni->ni_esslen == 0 ||
         memcmp(ic->ic_des_essid, ni->ni_essid,
         (size_t)ni->ni_esslen) == 0);
    /*
     * AirportItlwm/WCL configure SAE through ieee80211_sae_set_password()
     * before the ESS is selected, and their ESS records do not carry a
     * passphrase or PWE. Preserve the freshly derived PT and Password
     * Identifier across that same-SSID set_ess() call unless the ESS
     * explicitly supplies different credentials.
     */
    int same_sae_ssid = ni != NULL &&
        ic->ic_des_esslen == ni->ni_esslen &&
        (ni->ni_esslen == 0 ||
         memcmp(ic->ic_des_essid, ni->ni_essid,
         (size_t)ni->ni_esslen) == 0);
    int same_sae_password = ess->sae_password_len == 0 ||
        (ess->sae_password_len == ic->ic_sae_password_len &&
         memcmp(ess->sae_password, ic->ic_sae_password,
         ess->sae_password_len) == 0);
    int same_sae_id = ess->sae_pw_id_len == 0 ||
        (ess->sae_pw_id_len == ic->ic_sae_pw_id_len &&
         memcmp(ess->sae_pw_id, ic->ic_sae_pw_id,
         ess->sae_pw_id_len) == 0);
    int keep_sae_pt = ic->ic_sae_pt_valid != 0 && same_sae_ssid &&
        same_sae_password && same_sae_id;
    int keep_sae_id = same_sae_ssid && same_sae_password &&
        ess->sae_pw_id_len == 0;

    memset(ic->ic_des_essid, 0, IEEE80211_NWID_LEN);
    ic->ic_des_esslen = ni->ni_esslen;
    memcpy(ic->ic_des_essid, ni->ni_essid, ic->ic_des_esslen);
    
    ieee80211_disable_wep(ic);
    ieee80211_disable_rsn(ic);
    if (!keep_sae_pt)
        explicit_bzero(ic->ic_sae_pt, sizeof(ic->ic_sae_pt));
    explicit_bzero(ic->ic_sae_pwe, sizeof(ic->ic_sae_pwe));
    if (ess->sae_password_len != 0 &&
        ess->sae_password_len <= sizeof(ic->ic_sae_password)) {
        explicit_bzero(ic->ic_sae_password, sizeof(ic->ic_sae_password));
        memcpy(ic->ic_sae_password, ess->sae_password,
            ess->sae_password_len);
        ic->ic_sae_password_len = ess->sae_password_len;
    } else if (!keep_sae_password) {
        explicit_bzero(ic->ic_sae_password, sizeof(ic->ic_sae_password));
        ic->ic_sae_password_len = 0;
    }
    if (!keep_sae_id) {
        explicit_bzero(ic->ic_sae_pw_id, sizeof(ic->ic_sae_pw_id));
        ic->ic_sae_pw_id_len = 0;
    }
    ++ic->ic_sae_generation;
    ic->ic_sae_pwe_valid = 0;
    if (!keep_sae_pt)
        ic->ic_sae_pt_valid = 0;
    ic->ic_sae_defer_active = 0;
    ic->ic_xflags &= ~IEEE80211_F_SAE_PWE;
    if (!same_credentials)
        ieee80211_pmksa_flush_sae_other(ic, ess->essid, ess->esslen);
    
    if (ess->flags & IEEE80211_F_RSNON) {
        explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
        memcpy(ic->ic_psk, ess->psk, sizeof(ic->ic_psk));
        if (ess->sae_pt_valid) {
            memcpy(ic->ic_sae_pt, ess->sae_pt, sizeof(ic->ic_sae_pt));
            ic->ic_sae_pt_valid = 1;
        } else if (!keep_sae_pt) {
            ic->ic_sae_pt_valid = 0;
        }
        if (ess->sae_pw_id_len != 0) {
            memcpy(ic->ic_sae_pw_id, ess->sae_pw_id, ess->sae_pw_id_len);
            ic->ic_sae_pw_id_len = ess->sae_pw_id_len;
        } else if (!keep_sae_id) {
            ic->ic_sae_pw_id_len = 0;
        }
        
        ic->ic_rsnprotos = ess->rsnprotos;
        ic->ic_rsnakms = ess->rsnakms;
        ic->ic_rsngroupcipher = ess->rsngroupcipher;
        ic->ic_rsnciphers = ess->rsnciphers;
        ic->ic_flags |= IEEE80211_F_RSNON;
        if (ess->flags & IEEE80211_F_PSK)
            ic->ic_flags |= IEEE80211_F_PSK;
    } else if (ess->flags & IEEE80211_F_WEPON) {
        struct ieee80211_key	*k;
        int			 i;
        
        for (i = 0; i < IEEE80211_WEP_NKID; i++) {
            k = &ic->ic_nw_keys[i];
            if (k->k_cipher != IEEE80211_CIPHER_NONE)
                (*ic->ic_delete_key)(ic, NULL, k);
            memcpy(&ic->ic_nw_keys[i], &ess->nw_keys[i],
                   sizeof(struct ieee80211_key));
            (*ic->ic_set_key)(ic, NULL, k);
        }
        ic->ic_def_txkey = ess->def_txkey;
        ic->ic_flags |= IEEE80211_F_WEPON;
    }
}

void
ieee80211_deselect_ess(struct ieee80211com *ic)
{
    memset(ic->ic_des_essid, 0, IEEE80211_NWID_LEN);
    ic->ic_des_esslen = 0;
    ieee80211_disable_wep(ic);
    ieee80211_disable_rsn(ic);
}

void
ieee80211_node_attach(struct _ifnet *ifp)
{
    struct ieee80211com *ic = (struct ieee80211com *)ifp;
#ifndef IEEE80211_STA_ONLY
    int size;
#endif
    
    RB_INIT(&ic->ic_tree);
    ic->ic_node_alloc = ieee80211_node_alloc;
    ic->ic_node_free = ieee80211_node_free;
    ic->ic_node_copy = ieee80211_node_copy;
    ic->ic_node_getrssi = ieee80211_node_getrssi;
    ic->ic_node_checkrssi = ieee80211_node_checkrssi;
    ic->ic_scangen = 1;
    ic->ic_max_nnodes = ieee80211_cache_size;
    
    if (ic->ic_max_aid == 0)
        ic->ic_max_aid = IEEE80211_AID_DEF;
    else if (ic->ic_max_aid > IEEE80211_AID_MAX)
        ic->ic_max_aid = IEEE80211_AID_MAX;
#ifndef IEEE80211_STA_ONLY
    size = howmany(ic->ic_max_aid, 32) * sizeof(u_int32_t);
    ic->ic_aid_bitmap = (u_int32_t *)malloc(size, 0, 0);
    if (ic->ic_aid_bitmap == NULL) {
        /* XXX no way to recover */
        XYLog("%s: no memory for AID bitmap!\n", __FUNCTION__);
        ic->ic_max_aid = 0;
    }
    if (ic->ic_caps & (IEEE80211_C_HOSTAP | IEEE80211_C_IBSS)) {
        ic->ic_tim_len = howmany(ic->ic_max_aid, 8);
        ic->ic_tim_bitmap = (u_int8_t*)malloc(ic->ic_tim_len, 0, 0);
        if (ic->ic_tim_bitmap == NULL) {
            XYLog("%s: no memory for TIM bitmap!\n", __FUNCTION__);
            ic->ic_tim_len = 0;
        } else
            ic->ic_set_tim = ieee80211_set_tim;
        timeout_set(&ic->ic_rsn_timeout,
                    ieee80211_gtk_rekey_timeout, ic);
        timeout_set(&ic->ic_inact_timeout,
                    ieee80211_inact_timeout, ic);
        timeout_set(&ic->ic_node_cache_timeout,
                    ieee80211_node_cache_timeout, ic);
    }
#endif
    TAILQ_INIT(&ic->ic_ess);
}

struct ieee80211_node *
ieee80211_alloc_node_helper(struct ieee80211com *ic)
{
    struct ieee80211_node *ni;
    if (ic->ic_nnodes >= ic->ic_max_nnodes)
        ieee80211_clean_nodes(ic, 0);
    if (ic->ic_nnodes >= ic->ic_max_nnodes)
        return NULL;
    ni = (*ic->ic_node_alloc)(ic);
    return ni;
}

void
ieee80211_node_lateattach(struct _ifnet *ifp)
{
    struct ieee80211com *ic = (struct ieee80211com *)ifp;
    struct ieee80211_node *ni;
    
    ni = ieee80211_alloc_node_helper(ic);
    if (ni == NULL)
        panic("unable to setup inital BSS node");
    ni->ni_chan = IEEE80211_CHAN_ANYC;
    ic->ic_bss = ieee80211_ref_node(ni);
    ic->ic_txpower = IEEE80211_TXPOWER_MAX;
#ifndef IEEE80211_STA_ONLY
    mq_init(&ni->ni_savedq, IEEE80211_PS_MAX_QUEUE, IPL_NET);
#endif
}

void
ieee80211_node_detach(struct _ifnet *ifp)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = (struct ieee80211com *)ifp;
    
    if (ic->ic_bss != NULL) {
        (*ic->ic_node_free)(ic, ic->ic_bss);
        ic->ic_bss = NULL;
    }
    ieee80211_del_ess(ic, NULL, 0, 1);
    ieee80211_free_allnodes(ic, 1);
#ifndef IEEE80211_STA_ONLY
    free(ic->ic_aid_bitmap);
    free(ic->ic_tim_bitmap);
    timeout_del(&ic->ic_inact_timeout);
    timeout_free(&ic->ic_inact_timeout);
    timeout_del(&ic->ic_node_cache_timeout);
    timeout_free(&ic->ic_node_cache_timeout);
    timeout_del(&ic->ic_tkip_micfail_timeout);
    timeout_free(&ic->ic_tkip_micfail_timeout);
#endif
    timeout_del(&ic->ic_rsn_timeout);
    timeout_free(&ic->ic_rsn_timeout);
}

/*
 * AP scanning support.
 */

/*
 * Initialize the active channel set based on the set
 * of available channels and the current PHY mode.
 */
void
ieee80211_reset_scan(struct _ifnet *ifp)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = (struct ieee80211com *)ifp;
    
    memcpy(ic->ic_chan_scan, ic->ic_chan_active,
           sizeof(ic->ic_chan_active));
    /* NB: hack, setup so next_scan starts with the first channel */
    if (ic->ic_bss != NULL && ic->ic_bss->ni_chan == IEEE80211_CHAN_ANYC)
        ic->ic_bss->ni_chan = &ic->ic_channels[IEEE80211_CHAN_MAX];
}

/*
 * Increase a node's inactivity counter.
 * This counter get reset to zero if a frame is received.
 * This function is intended for station mode only.
 * See ieee80211_node_cache_timeout() for hostap mode.
 */
void
ieee80211_node_raise_inact(void *arg, struct ieee80211_node *ni)
{
    if (ni->ni_refcnt == 0 && ni->ni_inact < IEEE80211_INACT_SCAN)
        ni->ni_inact++;
}

/*
 * Begin an active scan.
 */
void
ieee80211_begin_scan(struct _ifnet *ifp)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = (struct ieee80211com *)ifp;
    
    /*
     * In all but hostap mode scanning starts off in
     * an active mode before switching to passive.
     */
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode != IEEE80211_M_HOSTAP)
#endif
    {
        ic->ic_flags |= IEEE80211_F_ASCAN;
        ic->ic_stats.is_scan_active++;
    }
#ifndef IEEE80211_STA_ONLY
    else
        ic->ic_stats.is_scan_passive++;
#endif
    if (ifp->if_flags & IFF_DEBUG)
        XYLog("%s: begin %s scan\n", ifp->if_xname,
              (ic->ic_flags & IEEE80211_F_ASCAN) ?
              "active" : "passive");
    
    
    if (ic->ic_opmode == IEEE80211_M_STA) {
        ieee80211_node_cleanup(ic, ic->ic_bss);
        ieee80211_iterate_nodes(ic, ieee80211_node_raise_inact, NULL);
    }
    
    /*
     * Reset the current mode. Setting the current mode will also
     * reset scan state.
     */
    if (IFM_MODE(ic->ic_media.ifm_cur->ifm_media) == IFM_AUTO)
        ic->ic_curmode = IEEE80211_MODE_AUTO;
    ieee80211_setmode(ic, (enum ieee80211_phymode)ic->ic_curmode);
    
    ic->ic_scan_count = 0;
    
    /* Scan the next channel. */
    ieee80211_next_scan(ifp);
}

/*
 * Switch to the next channel marked for scanning.
 */
void
ieee80211_next_scan(struct _ifnet *ifp)
{
    struct ieee80211com *ic = (struct ieee80211com *)ifp;
    struct ieee80211_channel *chan;
    
    chan = ic->ic_bss->ni_chan;
    for (;;) {
        if (++chan > &ic->ic_channels[IEEE80211_CHAN_MAX])
            chan = &ic->ic_channels[0];
        if (isset(ic->ic_chan_scan, ieee80211_chan2ieee(ic, chan))) {
            /*
             * Ignore channels marked passive-only
             * during an active scan.
             */
            if ((ic->ic_flags & IEEE80211_F_ASCAN) == 0 ||
                (chan->ic_flags & IEEE80211_CHAN_PASSIVE) == 0)
                break;
        }
        if (chan == ic->ic_bss->ni_chan) {
            ieee80211_end_scan(ifp);
            return;
        }
    }
    clrbit(ic->ic_chan_scan, ieee80211_chan2ieee(ic, chan));
    DPRINTF(("chan %d->%d\n",
             ieee80211_chan2ieee(ic, ic->ic_bss->ni_chan),
             ieee80211_chan2ieee(ic, chan)));
    ic->ic_bss->ni_chan = chan;
    ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
}

#ifndef IEEE80211_STA_ONLY
void
ieee80211_create_ibss(struct ieee80211com* ic, struct ieee80211_channel *chan)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211_node *ni;
    struct _ifnet *ifp = &ic->ic_if;
    
    ni = ic->ic_bss;
    if (ifp->if_flags & IFF_DEBUG)
        XYLog("%s: creating ibss\n", ifp->if_xname);
    ic->ic_flags |= IEEE80211_F_SIBSS;
    ni->ni_chan = chan;
    ni->ni_rates = ic->ic_sup_rates[ieee80211_chan2mode(ic, ni->ni_chan)];
    ni->ni_txrate = 0;
    IEEE80211_ADDR_COPY(ni->ni_macaddr, ic->ic_myaddr);
    IEEE80211_ADDR_COPY(ni->ni_bssid, ic->ic_myaddr);
    if (ic->ic_opmode == IEEE80211_M_IBSS) {
        if ((ic->ic_flags & IEEE80211_F_DESBSSID) != 0)
            IEEE80211_ADDR_COPY(ni->ni_bssid, ic->ic_des_bssid);
        else
            ni->ni_bssid[0] |= 0x02;	/* local bit for IBSS */
    }
    ni->ni_esslen = ic->ic_des_esslen;
    memcpy(ni->ni_essid, ic->ic_des_essid, ni->ni_esslen);
    ni->ni_rssi = 0;
    ni->ni_rstamp = 0;
    memset(ni->ni_tstamp, 0, sizeof(ni->ni_tstamp));
    ni->ni_intval = ic->ic_lintval;
    ni->ni_capinfo = IEEE80211_CAPINFO_IBSS;
    if (ic->ic_flags & IEEE80211_F_WEPON)
        ni->ni_capinfo |= IEEE80211_CAPINFO_PRIVACY;
    if (ic->ic_flags & IEEE80211_F_HTON) {
        const struct ieee80211_edca_ac_params *ac_qap;
        struct ieee80211_edca_ac_params *ac;
        int aci;
        
        /*
         * Configure HT protection. This will be updated later
         * based on the number of non-HT nodes in the node cache.
         */
        ic->ic_protmode = IEEE80211_PROT_NONE;
        ni->ni_htop1 = IEEE80211_HTPROT_NONE;
        /* Disallow Greenfield mode. None of our drivers support it. */
        ni->ni_htop1 |= IEEE80211_HTOP1_NONGF_STA;
        if (ic->ic_updateprot)
            ic->ic_updateprot(ic);
        
        /* Configure QoS EDCA parameters. */
        for (aci = 0; aci < EDCA_NUM_AC; aci++) {
            ac = &ic->ic_edca_ac[aci];
            ac_qap = &ieee80211_qap_edca_table[ic->ic_curmode][aci];
            ac->ac_acm       = ac_qap->ac_acm;
            ac->ac_aifsn     = ac_qap->ac_aifsn;
            ac->ac_ecwmin    = ac_qap->ac_ecwmin;
            ac->ac_ecwmax    = ac_qap->ac_ecwmax;
            ac->ac_txoplimit = ac_qap->ac_txoplimit;
        }
        if (ic->ic_updateedca)
            (*ic->ic_updateedca)(ic);
    }
    if (ic->ic_flags & IEEE80211_F_RSNON) {
        struct ieee80211_key *k;
        
        /* initialize 256-bit global key counter to a random value */
        arc4random_buf(ic->ic_globalcnt, EAPOL_KEY_NONCE_LEN);
        
        ni->ni_rsnprotos = ic->ic_rsnprotos;
        ni->ni_rsnakms = ic->ic_rsnakms;
        ni->ni_rsnciphers = ic->ic_rsnciphers;
        ni->ni_rsngroupcipher = ic->ic_rsngroupcipher;
        ni->ni_rsngroupmgmtcipher = ic->ic_rsngroupmgmtcipher;
        ni->ni_rsncaps = 0;
        if (ic->ic_caps & IEEE80211_C_MFP) {
            ni->ni_rsncaps |= IEEE80211_RSNCAP_MFPC;
            if (ic->ic_flags & IEEE80211_F_MFPR)
                ni->ni_rsncaps |= IEEE80211_RSNCAP_MFPR;
        }
        
        ic->ic_def_txkey = 1;
        ic->ic_flags &= ~IEEE80211_F_COUNTERM;
        k = &ic->ic_nw_keys[ic->ic_def_txkey];
        memset(k, 0, sizeof(*k));
        k->k_id = ic->ic_def_txkey;
        k->k_cipher = ni->ni_rsngroupcipher;
        k->k_flags = IEEE80211_KEY_GROUP | IEEE80211_KEY_TX;
        k->k_len = ieee80211_cipher_keylen(k->k_cipher);
        arc4random_buf(k->k_key, k->k_len);
        (*ic->ic_set_key)(ic, ni, k);	/* XXX */
        
        if (ic->ic_caps & IEEE80211_C_MFP) {
            ic->ic_igtk_kid = 4;
            k = &ic->ic_nw_keys[ic->ic_igtk_kid];
            memset(k, 0, sizeof(*k));
            k->k_id = ic->ic_igtk_kid;
            k->k_cipher = ni->ni_rsngroupmgmtcipher;
            k->k_flags = IEEE80211_KEY_IGTK | IEEE80211_KEY_TX;
            k->k_len = ieee80211_cipher_keylen(k->k_cipher);
            arc4random_buf(k->k_key, k->k_len);
            (*ic->ic_set_key)(ic, ni, k);	/* XXX */
        }
        /*
         * In HostAP mode, multicast traffic is sent using ic_bss
         * as the Tx node, so mark our node as valid so we can send
         * multicast frames using the group key we've just configured.
         */
        ni->ni_port_valid = 1;
        ni->ni_flags |= IEEE80211_NODE_TXPROT;
        
        /* schedule a GTK/IGTK rekeying after 3600s */
        timeout_add_sec(&ic->ic_rsn_timeout, 3600);
    }
    timeout_add_sec(&ic->ic_inact_timeout, IEEE80211_INACT_WAIT);
    timeout_add_sec(&ic->ic_node_cache_timeout, IEEE80211_CACHE_WAIT);
    ieee80211_new_state(ic, IEEE80211_S_RUN, -1);
}
#endif	/* IEEE80211_STA_ONLY */

#ifdef AIRPORT_WCL
/*
 * Mirror the association gates into ic_join_probe: the last evaluated
 * candidate, and the one that came closest to passing (fewest fail bits).
 */
static void
ieee80211_join_probe_note(struct ieee80211com *ic, struct ieee80211_node *ni,
                          int fail)
{
    struct ieee80211_join_probe *p = &ic->ic_join_probe;
    unsigned n, best = 32;

    p->magic = 0x4a505242; /* JPRB */
    p->last_fail = (uint32_t)fail;
    p->last_state = (uint32_t)ic->ic_state;
    p->last_flags = (uint32_t)ic->ic_flags;
    p->last_des_esslen = ic->ic_des_esslen;
    p->last_desbssid_flag = (ic->ic_flags & IEEE80211_F_DESBSSID) ? 1 : 0;
    p->last_des_bssid_set = 0;
    for (n = 0; n < IEEE80211_ADDR_LEN; n++)
        p->last_des_bssid[n] = ic->ic_des_bssid[n];
    for (n = 0; n < IEEE80211_ADDR_LEN; n++) {
        if (ic->ic_des_bssid[n] != 0)
            p->last_des_bssid_set = 1;
    }
    memset(p->last_des_essid, 0, sizeof(p->last_des_essid));
    if (ic->ic_des_esslen > 0 && ic->ic_des_esslen <= (int)sizeof(p->last_des_essid))
        memcpy(p->last_des_essid, ic->ic_des_essid, ic->ic_des_esslen);
    p->last_rssi = ni->ni_rssi;
    p->last_ni_chan = ni->ni_chan ? (uint8_t)ieee80211_chan2ieee(ic, ni->ni_chan) : 0;
    p->last_ni_esslen = ni->ni_esslen > 32 ? 32 : ni->ni_esslen;
    memset(p->last_ni_essid, 0, sizeof(p->last_ni_essid));
    if (p->last_ni_esslen)
        memcpy(p->last_ni_essid, ni->ni_essid, p->last_ni_esslen);
    memcpy(p->last_ni_bssid, ni->ni_bssid, IEEE80211_ADDR_LEN);

    best = 0;
    for (n = 0; n < 32; n++)
        if (fail & (1u << n))
            best++;
    if (p->best_fail == 0 || best < p->best_fail) {
        p->best_fail = best;
        p->last_best_fail_mask = (uint32_t)fail;
        p->best_rssi = ni->ni_rssi;
        p->best_ni_esslen = p->last_ni_esslen;
        memcpy(p->best_ni_essid, p->last_ni_essid, sizeof(p->best_ni_essid));
        memcpy(p->best_ni_bssid, ni->ni_bssid, IEEE80211_ADDR_LEN);
    }
}
#endif

int
ieee80211_match_bss(struct ieee80211com *ic, struct ieee80211_node *ni,
                    int bgscan)
{
    u_int8_t rate;
    int fail;
    
#ifdef AIRPORT_WCL
    if (!ic->ic_wcl_join_requested) {
        ic->ic_join_probe.match_calls++;
        ic->ic_join_probe.gate_join++;
        ic->ic_join_probe.last_fail = IEEE80211_NODE_ASSOCFAIL_ESSID;
        ic->ic_join_probe.last_join_requested = 0;
        ic->ic_join_probe.last_state = ic->ic_state;
        return IEEE80211_NODE_ASSOCFAIL_ESSID;
    }
    ic->ic_join_probe.match_calls++;
    ic->ic_join_probe.last_join_requested = 1;
#endif
    fail = 0;
    if ((ic->ic_flags & IEEE80211_F_BGSCAN) == 0 &&
        isclr(ic->ic_chan_active, ieee80211_chan2ieee(ic, ni->ni_chan)))
        fail |= IEEE80211_NODE_ASSOCFAIL_CHAN;
    if (ic->ic_des_chan != IEEE80211_CHAN_ANYC &&
        ni->ni_chan != ic->ic_des_chan)
        fail |= IEEE80211_NODE_ASSOCFAIL_CHAN;
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode == IEEE80211_M_IBSS) {
        if ((ni->ni_capinfo & IEEE80211_CAPINFO_IBSS) == 0)
            fail |= IEEE80211_NODE_ASSOCFAIL_IBSS;
    } else
#endif
    {
        if ((ni->ni_capinfo & IEEE80211_CAPINFO_ESS) == 0)
            fail |= IEEE80211_NODE_ASSOCFAIL_IBSS;
    }
    if (ic->ic_flags & (IEEE80211_F_WEPON | IEEE80211_F_RSNON)) {
        if ((ni->ni_capinfo & IEEE80211_CAPINFO_PRIVACY) == 0)
            fail |= IEEE80211_NODE_ASSOCFAIL_PRIVACY;
    } else {
        if (ni->ni_capinfo & IEEE80211_CAPINFO_PRIVACY)
            fail |= IEEE80211_NODE_ASSOCFAIL_PRIVACY;
    }
    
    rate = ieee80211_fix_rate(ic, ni, IEEE80211_F_DONEGO);
    if (rate & IEEE80211_RATE_BASIC)
        fail |= IEEE80211_NODE_ASSOCFAIL_BASIC_RATE;
    if (ISSET(ic->ic_flags, IEEE80211_F_AUTO_JOIN) &&
        ic->ic_des_esslen == 0)
        fail |= IEEE80211_NODE_ASSOCFAIL_ESSID;
    if (ic->ic_des_esslen != 0 &&
        (ni->ni_esslen != ic->ic_des_esslen ||
         memcmp(ni->ni_essid, ic->ic_des_essid, ic->ic_des_esslen) != 0))
        fail |= IEEE80211_NODE_ASSOCFAIL_ESSID;
    if ((ic->ic_flags & IEEE80211_F_DESBSSID) &&
        !IEEE80211_ADDR_EQ(ic->ic_des_bssid, ni->ni_bssid))
        fail |= IEEE80211_NODE_ASSOCFAIL_BSSID;
    
    if (ic->ic_flags & IEEE80211_F_RSNON) {
        /*
         * If at least one RSN IE field from the AP's RSN IE fails
         * to overlap with any value the STA supports, the STA shall
         * decline to associate with that AP.
         */
        if ((ni->ni_rsnprotos & ic->ic_rsnprotos) == 0)
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
        if ((ni->ni_rsnakms & ic->ic_rsnakms) == 0)
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
        if ((ni->ni_rsnakms & ic->ic_rsnakms &
             ~(IEEE80211_AKM_PSK | IEEE80211_AKM_SHA256_PSK)) == 0) {
            /* AP only supports PSK AKMPs */
            if (!(ic->ic_flags & IEEE80211_F_PSK))
                fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
        }
        if ((ni->ni_rsnakms & ic->ic_rsnakms &
             ~(IEEE80211_AKM_SAE | IEEE80211_AKM_SAE_EXT)) == 0 &&
            (ni->ni_rsnakms & ic->ic_rsnakms &
             (IEEE80211_AKM_SAE | IEEE80211_AKM_SAE_EXT)) != 0 &&
            ((ic->ic_caps & IEEE80211_C_MFP) == 0 ||
             !(ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC) ||
             ((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) ?
                !ic->ic_sae_pt_valid :
                (ic->ic_sae_password_len == 0 || ni->ni_chan == NULL ||
                 !ieee80211_sae_hnp_compat_allowed(0,
                    ni->ni_chan->ic_freq)))))
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;

        /*
         * SAE (AKM 8/24) is only defined with CCMP. A group or pairwise
         * TKIP/WEP offer cannot be used for this association, so decline it
         * instead of letting the cipher fall through to TKIP.
         */
        if ((ni->ni_rsnakms & ic->ic_rsnakms &
             (IEEE80211_AKM_SAE | IEEE80211_AKM_SAE_EXT)) != 0 &&
            (ni->ni_rsngroupcipher != IEEE80211_CIPHER_CCMP ||
             (ni->ni_rsnciphers & ic->ic_rsnciphers &
              IEEE80211_CIPHER_CCMP) == 0))
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
        if (ni->ni_rsngroupcipher != IEEE80211_CIPHER_WEP40 &&
            ni->ni_rsngroupcipher != IEEE80211_CIPHER_TKIP &&
            ni->ni_rsngroupcipher != IEEE80211_CIPHER_CCMP &&
            ni->ni_rsngroupcipher != IEEE80211_CIPHER_WEP104)
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
        if ((ni->ni_rsnciphers & ic->ic_rsnciphers) == 0)
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
        
        if ((ni->ni_rsnakms & ic->ic_rsnakms & IEEE80211_AKM_OWE) &&
            (!(ni->ni_rsnprotos & IEEE80211_PROTO_RSN) ||
             ni->ni_rsngroupcipher != IEEE80211_CIPHER_CCMP ||
             !(ni->ni_rsnciphers & ic->ic_rsnciphers & IEEE80211_CIPHER_CCMP) ||
             (IEEE80211_IS_CHAN_6GHZ(ni->ni_chan) &&
              (!(ic->ic_caps & IEEE80211_C_MFP) ||
               !(ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC)))))
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;

        /*
         * Management ciphers are handled by the software BIP implementation
         * (AES-CMAC as well as AES-GMAC), so only the cipher family matters.
         */
        if ((ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC) &&
            !ieee80211_is_bip_cipher(ni->ni_rsngroupmgmtcipher))
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
        
        /*
         * 6 GHz RSN associations are PMF-only (802.11ax 12.2.3). An AP there
         * that advertises RSN without MFPC cannot be used, and associating
         * would silently drop management-frame protection.
         */
        if (ni->ni_chan != NULL && IEEE80211_IS_CHAN_6GHZ(ni->ni_chan) &&
            (ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC) == 0)
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;

        /* we do not support MFP but AP requires it */
        if (!(ic->ic_caps & IEEE80211_C_MFP) &&
            (ni->ni_rsncaps & IEEE80211_RSNCAP_MFPR))
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
        
        /* we require MFP but AP does not support it */
        if ((ic->ic_caps & IEEE80211_C_MFP) &&
            (ic->ic_flags & IEEE80211_F_MFPR) &&
            !(ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC))
            fail |= IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
    }
    
    if (ic->ic_if.if_flags & IFF_DEBUG && ieee80211_debug) {
        XYLog("%s: %c %s%c %3d%c %+4d %2dM%c %4s%c %7s%c %3s%c %.*s %s\n",
              ic->ic_if.if_xname,
              fail ? '-' : '+',
              ether_sprintf(ni->ni_bssid),
              fail & IEEE80211_NODE_ASSOCFAIL_BSSID ? '!' : ' ',
              
              ieee80211_chan2ieee(ic, ni->ni_chan),
              fail & IEEE80211_NODE_ASSOCFAIL_CHAN ? '!' : ' ',
              
              ni->ni_rssi,
              
              (rate & IEEE80211_RATE_VAL) / 2,
              fail & IEEE80211_NODE_ASSOCFAIL_BASIC_RATE ? '!' : ' ',
              
              (ni->ni_capinfo & IEEE80211_CAPINFO_ESS) ? "ess" :
              (ni->ni_capinfo & IEEE80211_CAPINFO_IBSS) ? "ibss" :
              "????",
              fail & IEEE80211_NODE_ASSOCFAIL_IBSS ? '!' : ' ',
              
              (ni->ni_capinfo & IEEE80211_CAPINFO_PRIVACY) ?
              "privacy" : "no",
              fail & IEEE80211_NODE_ASSOCFAIL_PRIVACY ? '!' : ' ',
              
              (ic->ic_flags & IEEE80211_F_RSNON) ?
              "rsn" : "no",
              fail & IEEE80211_NODE_ASSOCFAIL_WPA_PROTO ? '!' : ' ',
              
              ni->ni_esslen + 1,
              ni->ni_essid,
              fail & IEEE80211_NODE_ASSOCFAIL_ESSID ? "!" : "");
    }
    
    /* We don't care about unrelated networks during background scans. */
    if (bgscan) {
        if ((fail & IEEE80211_NODE_ASSOCFAIL_ESSID) == 0)
            ni->ni_assoc_fail = fail;
    } else
        ni->ni_assoc_fail = fail;
    if ((fail & IEEE80211_NODE_ASSOCFAIL_ESSID) == 0)
        ic->ic_bss->ni_assoc_fail = ni->ni_assoc_fail;
#ifdef AIRPORT_WCL
    ieee80211_join_probe_note(ic, ni, fail);
#endif
    
    return fail;
}

struct ieee80211_node_switch_bss_arg {
    u_int8_t cur_macaddr[IEEE80211_ADDR_LEN];
    u_int8_t sel_macaddr[IEEE80211_ADDR_LEN];
};

/* Implements ni->ni_unref_cb(). */
void
ieee80211_node_switch_bss(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    struct _ifnet *ifp = &ic->ic_if;
    struct ieee80211_node_switch_bss_arg *sba = (struct ieee80211_node_switch_bss_arg *)ni->ni_unref_arg;
    struct ieee80211_node *curbs, *selbs;
    
    splassert(IPL_NET);
    
    if ((ic->ic_flags & IEEE80211_F_BGSCAN) == 0) {
        free(sba);
        return;
    }
    
    ic->ic_xflags &= ~IEEE80211_F_TX_MGMT_ONLY;
    
    selbs = ieee80211_find_node(ic, sba->sel_macaddr);
    if (selbs == NULL) {
        free(sba);
        ic->ic_flags &= ~IEEE80211_F_BGSCAN;
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        return;
    }
    
    curbs = ieee80211_find_node(ic, sba->cur_macaddr);
    if (curbs == NULL) {
        free(sba);
        ic->ic_flags &= ~IEEE80211_F_BGSCAN;
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        return;
    }
    
    if (ifp->if_flags & IFF_DEBUG) {
        XYLog("%s: roaming from %s chan %d ",
              ifp->if_xname, ether_sprintf(curbs->ni_macaddr),
              ieee80211_chan2ieee(ic, curbs->ni_chan));
        XYLog("to %s chan %d\n", ether_sprintf(selbs->ni_macaddr),
              ieee80211_chan2ieee(ic, selbs->ni_chan));
    }
    ieee80211_node_newstate(curbs, IEEE80211_STA_CACHE);
    ieee80211_node_join_bss(ic, selbs); /* frees arg and ic->ic_bss */
}

#if defined(ITLWM_BE_SUPPORT) && !defined(AIRPORT_WCL)
/*
 * WCL supplies MLD identities through its join request.  Standalone itlwm
 * has no such broker, so derive them only after the selected BSS has proven
 * that it is an EHT AP MLD.  Link zero keeps the BSD/firmware MAC; the other
 * locally administered addresses are deterministic and distinct.
 */
static void
ieee80211_prepare_mlo_join(struct ieee80211com *ic,
    struct ieee80211_node *ni)
{
    bool eligible = ic->ic_feature_mlo && ic->ic_eht_cap_valid && ni->ni_mld_valid &&
        ni->ni_mld_link_id < 16 &&
        (ni->ni_flags & (IEEE80211_NODE_HECAP | IEEE80211_NODE_EHTCAP)) ==
        (IEEE80211_NODE_HECAP | IEEE80211_NODE_EHTCAP);

    ic->ic_wcl_peer_is_mlo = false;
    memset(ic->ic_wcl_peer_mld_addr, 0, sizeof(ic->ic_wcl_peer_mld_addr));
    ieee80211_mld_clear_links(ic);
    if (!eligible)
        return;

    for (int i = 0; i < 4; i++) {
        IEEE80211_ADDR_COPY(ic->ic_wcl_local_mlo_addrs[i], ic->ic_myaddr);
        if (i != 0) {
            ic->ic_wcl_local_mlo_addrs[i][0] |= 0x02;
            ic->ic_wcl_local_mlo_addrs[i][0] &= ~0x01;
            ic->ic_wcl_local_mlo_addrs[i][5] ^= i;
        }
    }
    ic->ic_wcl_local_mlo_addrs_valid = true;
    ic->ic_wcl_peer_is_mlo = true;
    IEEE80211_ADDR_COPY(ic->ic_wcl_peer_mld_addr, ni->ni_mld_addr);
}
#endif

void
ieee80211_node_join_bss(struct ieee80211com *ic, struct ieee80211_node *selbs, int force_reauth)
{
    XYLog("%s selbs=%s mac=%s chan=%d rssi=%d protos=%d akms=%d ciphers=%d\n", __FUNCTION__, selbs->ni_essid, ether_sprintf(selbs->ni_bssid), ieee80211_chan2ieee(ic, selbs->ni_chan), selbs->ni_rssi, selbs->ni_rsnprotos, selbs->ni_rsnakms, selbs->ni_rsnciphers);
    enum ieee80211_phymode mode;
    struct ieee80211_node *ni;
    struct ieee80211_pmk *pmk;
    uint32_t assoc_fail = 0;
    int ft_pending = ic->ic_ft_roam.active != 0 &&
        ic->ic_ft_roam.state == IEEE80211_FT_ROAM_READY &&
        IEEE80211_ADDR_EQ(ic->ic_ft_roam.target, selbs->ni_macaddr);

    /*
     * A new join that is not the target of the pending FT transition
     * supersedes it.  This also covers a stale WAIT_ACTION entry if a
     * forced join arrives without an Action Response.
     */
    if (ic->ic_ft_roam.active != 0 && !ft_pending)
        ieee80211_ft_roam_clear(ic);

    /*
     * Besides the background-scan path in ieee80211_end_scan(), WCL/Apple
     * forced joins and explicit target selection also call this function
     * while the current association is still RUN.  Try the same over-the-DS
     * transition there; if the target is unsuitable or the driver lacks a
     * channel hook, fall through to the normal full join.
     */
    if (!ft_pending && ic->ic_state == IEEE80211_S_RUN &&
        ic->ic_bss != NULL && ic->ic_bss->ni_port_valid != 0 &&
        !IEEE80211_ADDR_EQ(ic->ic_bss->ni_macaddr, selbs->ni_macaddr) &&
        ieee80211_ft_roam_start(ic, ic->ic_bss, selbs) == 0)
        return;
    
    /* Reinitialize media mode and channels if needed. */
    mode = ieee80211_chan2mode(ic, selbs->ni_chan);
    if (mode != ic->ic_curmode)
        ieee80211_setmode(ic, mode);
    
    /* Keep recorded association failures for this BSS/ESS intact. */
    if (IEEE80211_ADDR_EQ(ic->ic_bss->ni_macaddr, selbs->ni_macaddr) ||
        (ic->ic_des_esslen > 0 && ic->ic_des_esslen == selbs->ni_esslen &&
         memcmp(ic->ic_des_essid, selbs->ni_essid, selbs->ni_esslen) == 0))
        assoc_fail = ic->ic_bss->ni_assoc_fail;
    
    (*ic->ic_node_copy)(ic, ic->ic_bss, selbs);
    ni = ic->ic_bss;
    ni->ni_assoc_fail |= assoc_fail;
    if (!ft_pending)
        ni->ni_flags &= ~(IEEE80211_NODE_MFP | IEEE80211_NODE_RXMGMTPROT |
            IEEE80211_NODE_TXMGMTPROT);
    ni->ni_flags &= ~IEEE80211_NODE_PMKID;
    explicit_bzero(ni->ni_pmkid, sizeof(ni->ni_pmkid));
    explicit_bzero(&ni->ni_sae, sizeof(ni->ni_sae));
    /*
     * Keep the MDID/FT capability learned from the Beacon/Probe Response:
     * choose_rsnparams() needs it to select AKM 9/25.  Only per-association
     * keys and the assoc IEs are reset here.
     */
    if (!ft_pending)
        ieee80211_ft_reset_keys(ni);
    explicit_bzero(&ni->ni_owe, sizeof(ni->ni_owe));
    ni->ni_sae.sae_state = SAE_STATE_NOTHING;

    /*
     * FT reassociation already selected AKM 9/25 and derived PMK-R1/PTK
     * during the over-the-DS exchange.  Do not run choose_rsnparams() or a
     * fresh SAE handshake again.
     */
    if (ft_pending) {
        struct ieee80211_ft_roam *roam = &ic->ic_ft_roam;
        ni->ni_rsnprotos = IEEE80211_PROTO_RSN;
        ni->ni_rsnakms = roam->akm;
        ni->ni_rsnciphers = IEEE80211_CIPHER_CCMP;
        ni->ni_rsncipher = IEEE80211_CIPHER_CCMP;
        ni->ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;
        memcpy(ni->ni_ft.ft_mdid, roam->mdid,
            IEEE80211_FT_MDID_LEN);
        ni->ni_ft.ft_mdid_valid = 1;
        ni->ni_ft.ft_capab = roam->mdie_capab;
        /*
         * PMK-R0 is an ESS-wide key hierarchy root.  The target AP becomes
         * the current AP after this reassociation, so it must inherit
         * PMK-R0/PMKR0Name from the old AP or a second FT transition from
         * this AP would have no root from which to derive PMK-R1.
         */
        memcpy(ni->ni_ft.ft_pmk_r0, roam->pmk_r0,
            IEEE80211_FT_PMK_LEN);
        memcpy(ni->ni_ft.ft_pmk_r0_name, roam->pmk_r0_name,
            IEEE80211_FT_PMK_NAME_LEN);
        ni->ni_ft.ft_pmk_r0_valid = 1;
        memcpy(ni->ni_ft.ft_pmk_r1, roam->pmk_r1,
            IEEE80211_FT_PMK_LEN);
        memcpy(ni->ni_ft.ft_pmk_r1_name, roam->pmk_r1_name,
            IEEE80211_FT_PMK_NAME_LEN);
        ni->ni_ft.ft_pmk_r1_valid = 1;
        memcpy(ni->ni_ft.ft_r1kh_id, roam->r1kh_id,
            IEEE80211_FT_R1KH_ID_LEN);
        ni->ni_ft.ft_r1kh_id_valid = 1;
        memcpy(ni->ni_ft.ft_r0kh_id, roam->r0kh_id,
            roam->r0kh_id_len);
        ni->ni_ft.ft_r0kh_id_len = roam->r0kh_id_len;
        ni->ni_ft.ft_reassoc_complete = 0;
    }
    
    ic->ic_curmode = ieee80211_chan2mode(ic, ni->ni_chan);
    
    /* Make sure we send valid rates in an association request. */
    if (ic->ic_opmode == IEEE80211_M_STA)
        ieee80211_fix_rate(ic, ni,
                           IEEE80211_F_DOSORT | IEEE80211_F_DOFRATE |
                           IEEE80211_F_DONEGO | IEEE80211_F_DODEL);
    
    if ((ic->ic_flags & IEEE80211_F_RSNON) && !ft_pending) {
        ieee80211_choose_rsnparams(ic);
        if (ni->ni_rsnakms == 0 || ni->ni_rsnciphers == 0) {
            if (ic->ic_if.if_flags & IFF_DEBUG)
                XYLog("%s: skipping %s, no mutually supported RSN suite\n",
                    ic->ic_if.if_xname, ether_sprintf(ni->ni_macaddr));
            ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
            return;
        }
    }
    else if ((ic->ic_flags & IEEE80211_F_WEPON) && !ft_pending)
        ni->ni_rsncipher = IEEE80211_CIPHER_USEGROUP;
#if defined(ITLWM_BE_SUPPORT) && !defined(AIRPORT_WCL)
    ieee80211_prepare_mlo_join(ic, ni);
#endif
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (ic->ic_wcl_peer_is_mlo) {
        const char *reason = ieee80211_mlo_unusable_reason(ic, ni);

        if (reason != NULL)
            ieee80211_mlo_downgrade(ic, reason);
    }
#endif

    if (ni->ni_rsnakms == IEEE80211_AKM_OWE &&
        ieee80211_owe_prepare(ni) != 0) {
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        return;
    }

    if (!ft_pending && ieee80211_node_allow_wpa3(ic, ni) &&
        !ic->ic_sae_defer_active && ic->ic_sae_defer_join != NULL) {
        explicit_bzero(ic->ic_sae_pwe, sizeof(ic->ic_sae_pwe));
        ic->ic_sae_pwe_valid = 0;
        ic->ic_xflags &= ~IEEE80211_F_SAE_PWE;
        if (ic->ic_sae_defer_join(ic, ni->ni_macaddr, force_reauth) == 0)
            return;
		ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        return;
    }
    
    ieee80211_node_newstate(selbs, IEEE80211_STA_BSS);
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode == IEEE80211_M_IBSS) {
        ieee80211_fix_rate(ic, ni, IEEE80211_F_DOFRATE |
                           IEEE80211_F_DONEGO | IEEE80211_F_DODEL);
        if (ni->ni_rates.rs_nrates == 0) {
            ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
            return;
        }
        ieee80211_new_state(ic, IEEE80211_S_RUN, -1);
    } else
#endif
    {
        int bgscan = ((ic->ic_flags & IEEE80211_F_BGSCAN) &&
                      ic->ic_opmode == IEEE80211_M_STA &&
                      ic->ic_state == IEEE80211_S_RUN);
        int roamscan = bgscan &&
                    (ic->ic_flags & IEEE80211_F_DISABLE_BG_AUTO_CONNECT) == 0;
        int auth_next = (ic->ic_opmode == IEEE80211_M_STA &&
                         ic->ic_state == IEEE80211_S_AUTH);
        int mgt = -1;
        
        XYLog("%s ic_state=%d\n", __FUNCTION__, ic->ic_state);
        
        timeout_del(&ic->ic_bgscan_timeout);
        ic->ic_flags &= ~IEEE80211_F_BGSCAN;

        explicit_bzero(&ni->ni_sae, sizeof(ni->ni_sae));
        ni->ni_sae.sae_state = SAE_STATE_NOTHING;
        if (!ft_pending &&
            ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
            ieee80211_ft_reset_keys(ni);
            ni->ni_flags &= ~(IEEE80211_NODE_PMKID | IEEE80211_NODE_PMK);
        }
        /*
         * A cached SAE PMKSA lets us skip a fresh commit/confirm exchange on
         * reconnect: advertise the PMKID in the association request and run
         * the 4-way handshake with the cached PMK.
         */
        if (ieee80211_is_sae_akm((enum ieee80211_akm)ni->ni_rsnakms) &&
            !ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms) &&
            (pmk = ieee80211_pmksa_find(ic, ni, NULL)) != NULL) {
            if (ic->ic_if.if_flags & IFF_DEBUG)
                XYLog("%s: reusing SAE PMKSA for %s, skipping SAE auth\n",
                    ic->ic_if.if_xname, ether_sprintf(ni->ni_macaddr));
            memcpy(ni->ni_pmk, pmk->pmk_key, IEEE80211_PMK_LEN);
            memcpy(ni->ni_pmkid, pmk->pmk_pmkid, IEEE80211_PMKID_LEN);
            ni->ni_flags |= IEEE80211_NODE_PMKID | IEEE80211_NODE_PMK;
            ni->ni_sae.sae_pmk_cached = 1;
        }
        if (!ft_pending && ieee80211_node_allow_wpa3(ic, ni)) {
            int error;
            ni->ni_sae.sae_h2e =
                (ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) ? 1 : 0;
            if (ic->ic_sae_defer_active)
                error = ic->ic_sae_pwe_valid ? 0 : -1;
            else if (ni->ni_sae_pk_excl) {
                /* SAE-PK needs Ed25519 certificate validation; refuse. */
                XYLog("%s: AP requires SAE-PK, not supported\n", __func__);
                error = -1;
            } else if (ieee80211_sae_select_auth(ic, ni, &ic->ic_sae_auth) != 0)
                error = -1;
            else if (ic->ic_sae_pw_id_len != 0 &&
                (ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) == 0)
                /* A Password Identifier is only defined for H2E. */
                error = -1;
            else if (ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E)
                error = ieee80211_sae_derive_password_elem(ic->ic_sae_pwe,
                    ic->ic_sae_pt, ic->ic_sae_auth.ownaddr, ic->ic_sae_auth.peeraddr);
#ifdef IEEE80211_SAE_HNP_COMPAT
            else
                error = ieee80211_sae_derive_password_elem_hnp(
                    ic->ic_sae_pwe, ic->ic_sae_password,
                    ic->ic_sae_password_len, ic->ic_sae_auth.ownaddr, ic->ic_sae_auth.peeraddr);
#else
            else
                error = -1;
#endif
            if (error != 0) {
                explicit_bzero(ic->ic_sae_pwe, sizeof(ic->ic_sae_pwe));
                ic->ic_sae_pwe_valid = 0;
                ic->ic_xflags &= ~IEEE80211_F_SAE_PWE;
            } else {
                ni->ni_sae.sae_auth = ic->ic_sae_auth;
                ni->ni_sae.sae_pw_id_len = (uint8_t)ic->ic_sae_pw_id_len;
                if (ic->ic_sae_pw_id_len != 0)
                    memcpy(ni->ni_sae.sae_pw_id, ic->ic_sae_pw_id,
                        ic->ic_sae_pw_id_len);
                ic->ic_sae_pwe_valid = 1;
                ic->ic_xflags |= IEEE80211_F_SAE_PWE;
            }
        } else {
            explicit_bzero(ic->ic_sae_pwe, sizeof(ic->ic_sae_pwe));
            ic->ic_sae_pwe_valid = 0;
            ic->ic_xflags &= ~IEEE80211_F_SAE_PWE;
        }
        
        if (ft_pending) {
            struct ieee80211_ft_roam *roam = &ic->ic_ft_roam;
            memcpy(ni->ni_pmk, roam->pmk_r1, IEEE80211_FT_PMK_LEN);
            memcpy(ni->ni_pmkid, roam->pmk_r1_name,
                IEEE80211_FT_PMK_NAME_LEN);
            ni->ni_flags |= IEEE80211_NODE_PMK | IEEE80211_NODE_PMKID;
            /* Skip AUTH and go straight to Reassociation. */
            mgt = -1;
        } else if (!force_reauth) {
            /*
             * After a background scan, we have now switched APs.
             * Pretend we were just de-authed, which makes
             * ieee80211_new_state() try to re-auth and thus send
             * an AUTH frame to our newly selected AP.
             */
            if (roamscan)
                mgt = IEEE80211_FC0_SUBTYPE_DEAUTH;
            /*
             * If we are trying another AP after the previous one
             * failed (state transition AUTH->AUTH), ensure that
             * ieee80211_new_state() tries to send another auth frame.
             */
            else if (auth_next)
                mgt = IEEE80211_FC0_SUBTYPE_AUTH;
        } else {
            mgt = IEEE80211_FC0_SUBTYPE_DEAUTH;
        }
        
        ieee80211_new_state(ic, IEEE80211_S_AUTH, mgt);
    }
}

struct ieee80211_node *
ieee80211_node_choose_bss(struct ieee80211com *ic, int bgscan,
                          struct ieee80211_node **curbs)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211_node *ni, *nextbs, *selbs = NULL,
    *selbs2 = NULL, *selbsHigh = NULL;
    
    ni = RB_MIN(ieee80211_tree, &ic->ic_tree);
    
    for (; ni != NULL; ni = nextbs) {
        nextbs = RB_NEXT(ieee80211_tree, &ic->ic_tree, ni);
        if (ni->ni_fails) {
            /*
             * The configuration of the access points may change
             * during my scan.  So delete the entry for the AP
             * and retry to associate if there is another beacon.
             */
            if (ni->ni_fails++ > 2)
                ieee80211_free_node(ic, ni);
            DPRINTF(("%s %s ni->ni_fails=%d\n", __FUNCTION__, ni->ni_essid, ni->ni_fails));
            continue;
        }
        
        if (curbs && ieee80211_node_cmp(ic->ic_bss, ni) == 0)
            *curbs = ni;
        
        int fail = ieee80211_match_bss(ic, ni, bgscan);
        if (fail != 0) {
            DPRINTF(("%s ieee80211_match_bss==FALSE, ssid=%s, bssid=%s, %d\n", __FUNCTION__, ni->ni_essid, ether_sprintf(ni->ni_bssid), fail));
            continue;
        }

#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
        // WCL already chose the requested BSSID; preserve that choice.
        if (ic->ic_flags & IEEE80211_F_DESBSSID)
            return ni;
#endif
        
        if (ic->ic_caps & IEEE80211_C_SCANALLBAND) {
            if (IEEE80211_IS_CHAN_2GHZ(ni->ni_chan) &&
                (selbs2 == NULL || ni->ni_rssi > selbs2->ni_rssi))
                selbs2 = ni;
            else if ((IEEE80211_IS_CHAN_5GHZ(ni->ni_chan) ||
                      IEEE80211_IS_CHAN_6GHZ(ni->ni_chan)) &&
                     (selbsHigh == NULL || ni->ni_rssi > selbsHigh->ni_rssi))
                selbsHigh = ni;
        } else if (selbs == NULL || ni->ni_rssi > selbs->ni_rssi)
            selbs = ni;
    }
    
    /*
     * Prefer a 5 or 6GHz AP if it meets the minimum RSSI threshold.
     */
    if (selbsHigh != NULL) {
        XYLog("%s high-band ssid=%s mac=%s rssi=%d\n", __FUNCTION__, selbsHigh->ni_essid, ether_sprintf(selbsHigh->ni_bssid), selbsHigh->ni_rssi);
    }
    if (selbs2 != NULL) {
        XYLog("%s 2ghz ssid=%s mac=%s rssi=%d\n", __FUNCTION__, selbs2->ni_essid, ether_sprintf(selbs2->ni_bssid), selbs2->ni_rssi);
    }
    if (selbsHigh && (*ic->ic_node_checkrssi)(ic, selbsHigh))
        selbs = selbsHigh;
    else if (selbsHigh && selbs2)
        selbs = (selbsHigh->ni_rssi >= selbs2->ni_rssi ? selbsHigh : selbs2);
    else if (selbs2)
        selbs = selbs2;
    else if (selbsHigh)
        selbs = selbsHigh;
    
#ifdef AIRPORT_WCL
    ic->ic_join_probe.choose_calls++;
    if (selbs == NULL)
        ic->ic_join_probe.choose_null++;
#endif
    return selbs;
}

/*
 * Complete a scan of potential channels.
 */
void
ieee80211_end_scan(struct _ifnet *ifp)
{
    struct ieee80211com *ic = (struct ieee80211com *)ifp;
    struct ieee80211_node *ni, *selbs = NULL, *curbs = NULL;
    int bgscan = ((ic->ic_flags & IEEE80211_F_BGSCAN) &&
                  ic->ic_opmode == IEEE80211_M_STA &&
                  ic->ic_state == IEEE80211_S_RUN);
    int roamscan = bgscan &&
                (ic->ic_flags & IEEE80211_F_DISABLE_BG_AUTO_CONNECT) == 0;
#ifdef AIRPORT_WCL
    /* "best" is per scan round. */
    ic->ic_join_probe.end_scans++;
    ic->ic_join_probe.best_fail = 0;
    ic->ic_join_probe.last_best_fail_mask = 0;
    ic->ic_join_probe.last_state = (uint32_t)ic->ic_state;
    ic->ic_join_probe.last_flags = (uint32_t)ic->ic_flags;
    ic->ic_join_probe.last_des_esslen = ic->ic_des_esslen;
#endif
    
    if (ic->ic_event_handler)
        (*ic->ic_event_handler)(ic, IEEE80211_EVT_SCAN_DONE, NULL);
    
    if (ifp->if_flags & IFF_DEBUG)
        XYLog("%s: end %s scan\n", ifp->if_xname,
              bgscan ? (roamscan ? "roam" : "background") :
              ((ic->ic_flags & IEEE80211_F_ASCAN) ?
               "active" : "passive"));
    
    if (ic->ic_scan_count)
        ic->ic_flags &= ~IEEE80211_F_ASCAN;
    
    if (ic->ic_opmode == IEEE80211_M_STA)
        ieee80211_clean_inactive_nodes(ic, IEEE80211_INACT_SCAN);
    
    ni = RB_MIN(ieee80211_tree, &ic->ic_tree);
    
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode == IEEE80211_M_HOSTAP) {
        /* XXX off stack? */
        u_char occupied[howmany(IEEE80211_CHAN_MAX, NBBY)];
        int i, fail;
        
        /*
         * The passive scan to look for existing AP's completed,
         * select a channel to camp on.  Identify the channels
         * that already have one or more AP's and try to locate
         * an unoccupied one.  If that fails, pick a random
         * channel from the active set.
         */
        memset(occupied, 0, sizeof(occupied));
        RB_FOREACH(ni, ieee80211_tree, &ic->ic_tree)
        setbit(occupied, ieee80211_chan2ieee(ic, ni->ni_chan));
        for (i = 0; i < IEEE80211_CHAN_MAX; i++)
            if (isset(ic->ic_chan_active, i) && isclr(occupied, i))
                break;
        if (i == IEEE80211_CHAN_MAX) {
            fail = arc4random() & 3;	/* random 0-3 */
            for (i = 0; i < IEEE80211_CHAN_MAX; i++)
                if (isset(ic->ic_chan_active, i) && fail-- == 0)
                    break;
        }
        ieee80211_create_ibss(ic, &ic->ic_channels[i]);
        return;
    }
#endif
    if (ni == NULL) {
        DPRINTF(("no scan candidate\n"));
    notfound:
#ifdef AIRPORT_WCL
        ic->ic_join_probe.notfound++;
#endif
        
#ifndef IEEE80211_STA_ONLY
        if (ic->ic_opmode == IEEE80211_M_IBSS &&
            (ic->ic_flags & IEEE80211_F_IBSSON) &&
            ic->ic_des_esslen != 0) {
            ieee80211_create_ibss(ic, ic->ic_ibss_chan);
            return;
        }
#endif
        if (ic->ic_state != IEEE80211_S_RUN) {
            /*
             * Reset the list of channels to scan and scan the next mode
             * if nothing has been found.
             * If the device scans all bands in one fell swoop, return
             * current scan results to userspace regardless of mode.
             * This will loop forever until an access point is found.
             */
            ieee80211_reset_scan(ifp);
            if (ieee80211_next_mode(ifp) == IEEE80211_MODE_AUTO ||
                (ic->ic_caps & IEEE80211_C_SCANALLBAND))
                ic->ic_scan_count++;
            
            ieee80211_next_scan(ifp);
        }
        return;
    }
    
    /* Possibly switch which ssid we are associated with */
    if (!bgscan && ic->ic_opmode == IEEE80211_M_STA)
        ieee80211_switch_ess(ic);
    
    selbs = ieee80211_node_choose_bss(ic, bgscan, &curbs);
    if (bgscan) {
        struct ieee80211_node_switch_bss_arg *arg;
        
        ic->ic_flags &= ~IEEE80211_F_DISABLE_BG_AUTO_CONNECT;
        if (!roamscan) {
            ic->ic_flags &= ~IEEE80211_F_BGSCAN;
            return;
        }
        
        /* AP disappeared? Should not happen. */
        if (selbs == NULL || curbs == NULL) {
            ic->ic_flags &= ~IEEE80211_F_BGSCAN;
            XYLog("%s %d AP disappeared? Should not happen.\n", __FUNCTION__, __LINE__);
            goto notfound;
        }
        
        /*
         * After a background scan we might end up choosing the
         * same AP again. Do not change ic->ic_bss in this case,
         * and make background scans less frequent.
         */
        if (selbs == curbs) {
            if (ic->ic_bgscan_fail < IEEE80211_BGSCAN_FAIL_MAX)
                ic->ic_bgscan_fail++;
            ic->ic_flags &= ~IEEE80211_F_BGSCAN;
            /*
              * HT is negotiated during association so we must use
              * ic_bss to check HT. The nodes tree was re-populated
              * during background scan and therefore selbs and curbs
              * may not carry HT information.
              */
             ni = ic->ic_bss;
             if (ni->ni_flags & IEEE80211_NODE_HE)
                 ieee80211_setmode(ic, IEEE80211_MODE_11AX);
             else if (ni->ni_flags & IEEE80211_NODE_VHT)
                ieee80211_setmode(ic, IEEE80211_MODE_11AC);
             else if (ni->ni_flags & IEEE80211_NODE_HT)
                 ieee80211_setmode(ic, IEEE80211_MODE_11N);
             else
                 ieee80211_setmode(ic,
                     ieee80211_chan2mode(ic, ni->ni_chan));
            return;
        }
        
        ic->ic_bgscan_fail = 0;

        /*
         * If both the current and selected AP belong to the same FT
         * mobility domain, try an over-the-DS FT transition before tearing
         * down the current association.  FT Action must complete while the
         * old AP is still our serving AP.
         */
        if (ieee80211_ft_roam_start(ic, curbs, selbs) == 0) {
            XYLog("%s: FT roaming to  %s  without deauth\n",
                __FUNCTION__, ether_sprintf(selbs->ni_macaddr));
            return;
        }

        /*
         * We are going to switch APs. Stop A-MPDU Tx and
         * queue a de-auth frame addressed to our current AP.
         */
        ieee80211_stop_ampdu_tx(ic, ic->ic_bss,
                                IEEE80211_FC0_SUBTYPE_DEAUTH);
        arg = (struct ieee80211_node_switch_bss_arg *)malloc(sizeof(*arg), 0, 0);
        if (arg == NULL) {
            ic->ic_flags &= ~IEEE80211_F_BGSCAN;
            return;
        }
        if (IEEE80211_SEND_MGMT(ic, ic->ic_bss,
                                IEEE80211_FC0_SUBTYPE_DEAUTH,
                                IEEE80211_REASON_AUTH_LEAVE) != 0) {
            ic->ic_flags &= ~IEEE80211_F_BGSCAN;
            free(arg);
            return;
        }
        
        /* Prevent dispatch of additional data frames to hardware. */
        ic->ic_xflags |= IEEE80211_F_TX_MGMT_ONLY;
        
        /*
         * Install a callback which will switch us to the new AP once
         * all dispatched frames have been processed by hardware.
         */
        IEEE80211_ADDR_COPY(arg->cur_macaddr, curbs->ni_macaddr);
        IEEE80211_ADDR_COPY(arg->sel_macaddr, selbs->ni_macaddr);
        ic->ic_bss->ni_unref_arg = arg;
        ic->ic_bss->ni_unref_arg_size = sizeof(*arg);
        ic->ic_bss->ni_unref_cb = ieee80211_node_switch_bss;
        /* F_BGSCAN flag gets cleared in ieee80211_node_join_bss(). */
        return;
    } else if (selbs == NULL)
        goto notfound;
    
#ifdef AIRPORT_WCL
    ic->ic_join_probe.joined++;
#endif
    ieee80211_node_join_bss(ic, selbs);
}

/*
 * Autoselect the best RSN parameters (protocol, AKMP, pairwise cipher...)
 * that are supported by both peers (STA mode only).
 */
void
ieee80211_choose_rsnparams(struct ieee80211com *ic)
{
    struct ieee80211_node *ni = ic->ic_bss;
    struct ieee80211_pmk *pmk;
    
    /* filter out unsupported protocol versions */
    ni->ni_rsnprotos &= ic->ic_rsnprotos;
    /* prefer RSN (aka WPA2) over WPA */
    if (ni->ni_rsnprotos & IEEE80211_PROTO_RSN)
        ni->ni_rsnprotos = IEEE80211_PROTO_RSN;
    else
        ni->ni_rsnprotos = IEEE80211_PROTO_WPA;
    
    /* filter out unsupported AKMPs */
    ni->ni_rsnakms &= ic->ic_rsnakms;
    /*
     * The 192-bit SHA-384 suites need a 48-byte PMK, SHA-384 PRF and
     * CCMP-256/GCMP-256 data path.  FT-SAE/FT-SAE-EXT are handled by the
     * 802.11r key hierarchy below; only the unsupported 192-bit suites are
     * dropped here so an AP offering only those fails with a precise log
     * instead of being silently downgraded to a different AKM.
     */
    {
        u_int unsupported = ni->ni_rsnakms &
            (IEEE80211_AKM_SUITE_B_192 | IEEE80211_AKM_SHA384_PSK);
        if (unsupported != 0)
            XYLog("%s: AP offers unsupported AKM mask 0x%x, ignoring\n",
                __func__, unsupported);
        ni->ni_rsnakms &= ~unsupported;
    }
    if (ni->ni_rsnakms == 0) {
        XYLog("%s: no implemented AKM left for this AP\n", __func__);
        return;
    }
    /*
     * Remember whether the AP advertised FT-SAE before filtering.  If the
     * local configuration asked for FT-SAE and the AP offered it but the
     * selection conditions below cannot be met, fail the join explicitly
     * instead of silently dropping to plain SAE or WPA2-PSK.
     */
    const int ft_offered = (ni->ni_rsnakms &
        (IEEE80211_AKM_FT_SAE | IEEE80211_AKM_FT_SAE_EXT)) != 0;
    const int ft_configured = (ic->ic_rsnakms &
        (IEEE80211_AKM_FT_SAE | IEEE80211_AKM_FT_SAE_EXT)) != 0;
    uint32_t ft_intersect;
    if ((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) == 0 &&
        (ni->ni_chan == NULL ||
         !ieee80211_sae_hnp_compat_allowed(0, ni->ni_chan->ic_freq)))
        ni->ni_rsnakms &= ~(IEEE80211_AKM_SAE | IEEE80211_AKM_SAE_EXT |
            IEEE80211_AKM_FT_SAE | IEEE80211_AKM_FT_SAE_EXT);
    /* SAE-EXT-KDF (24) and FT-SAE-EXT-KDF (25) are H2E-only. */
    if ((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) == 0)
        ni->ni_rsnakms &= ~(IEEE80211_AKM_SAE_EXT |
            IEEE80211_AKM_FT_SAE_EXT);
    ft_intersect = ni->ni_rsnakms & ic->ic_rsnakms &
        (IEEE80211_AKM_FT_SAE | IEEE80211_AKM_FT_SAE_EXT);
    /*
     * FT-SAE requires a mobility domain and key-holder identities.  Prefer
     * the FT suite when the AP advertised an MDIE and both sides negotiated
     * MFP.  FT-SAE (9) is selected over FT-SAE-EXT (25) when both are offered.
     */
    if (ft_configured && ft_intersect != 0 &&
        ni->ni_ft.ft_mdid_valid &&
        (((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) && ic->ic_sae_pt_valid) ||
         ((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) == 0 &&
          ic->ic_sae_password_len != 0 && ni->ni_chan != NULL &&
          ieee80211_sae_hnp_compat_allowed(0, ni->ni_chan->ic_freq))) &&
        (ic->ic_caps & IEEE80211_C_MFP) &&
        (ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC)) {
        if (ft_intersect & IEEE80211_AKM_FT_SAE)
            ni->ni_rsnakms = IEEE80211_AKM_FT_SAE;
        else
            ni->ni_rsnakms = IEEE80211_AKM_FT_SAE_EXT;
        XYLog("%s: FT-SAE selected AKM %d (MDID %02x%02x)\n", __func__,
            ni->ni_rsnakms == IEEE80211_AKM_FT_SAE ? 9 : 25,
            ni->ni_ft.ft_mdid[0], ni->ni_ft.ft_mdid[1]);
    } else if (ft_offered && ft_configured) {
        XYLog("%s: FT-SAE offered but unusable (no MDIE/MFP/H2E/HnP), "
            "refusing downgrade\n", __func__);
        return;
    } else if ((((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) &&
          ic->ic_sae_pt_valid) ||
         ((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) == 0 &&
          ic->ic_sae_password_len != 0 && ni->ni_chan != NULL &&
          ieee80211_sae_hnp_compat_allowed(0, ni->ni_chan->ic_freq))) &&
        (ni->ni_rsnakms & (IEEE80211_AKM_SAE | IEEE80211_AKM_SAE_EXT)) &&
        (ic->ic_caps & IEEE80211_C_MFP) &&
        (ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC)) {
        /*
         * Both SAE suites run the same dragonfly exchange. Prefer AKM 8 and
         * fall back to SAE-EXT-KDF (24) only when the AP did not offer 8.
         */
        if (ni->ni_rsnakms & IEEE80211_AKM_SAE)
            ni->ni_rsnakms = IEEE80211_AKM_SAE;
        else
            ni->ni_rsnakms = IEEE80211_AKM_SAE_EXT;
    } else if (ni->ni_rsnakms & IEEE80211_AKM_OWE) {
        ni->ni_rsnakms = IEEE80211_AKM_OWE;
    } else if ((ic->ic_flags & IEEE80211_F_PSK) && (ni->ni_rsnakms &
                                             (IEEE80211_AKM_PSK | IEEE80211_AKM_SHA256_PSK))) {
        /* AP supports PSK AKMP and a PSK is configured */
        if ((ni->ni_rsnakms & IEEE80211_AKM_SHA256_PSK) && (ic->ic_caps & IEEE80211_C_MFP))
            ni->ni_rsnakms = IEEE80211_AKM_SHA256_PSK;
        else if (ni->ni_rsnakms & IEEE80211_AKM_PSK)
            ni->ni_rsnakms = IEEE80211_AKM_PSK;
        else
            ni->ni_rsnakms = IEEE80211_AKM_SHA256_PSK;
    } else {
        /*
         * FT-SAE was offered but could not be selected (missing MDIE, MFP or
         * a usable SAE credential).  Never fall through to 802.1X/PSK here.
         */
        if (ni->ni_rsnakms &
            (IEEE80211_AKM_FT_SAE | IEEE80211_AKM_FT_SAE_EXT)) {
            XYLog("%s: FT-SAE unusable (no MDIE/MFP/credential)\n", __func__);
            return;
        }
        if (ni->ni_rsnakms & IEEE80211_AKM_SHA256_8021X)
            ni->ni_rsnakms = IEEE80211_AKM_SHA256_8021X;
        else
            ni->ni_rsnakms = IEEE80211_AKM_8021X;
        /* check if we have a cached PMK for this AP */
        if (ni->ni_rsnprotos == IEEE80211_PROTO_RSN &&
            (pmk = ieee80211_pmksa_find(ic, ni, NULL)) != NULL) {
            memcpy(ni->ni_pmkid, pmk->pmk_pmkid,
                   IEEE80211_PMKID_LEN);
            ni->ni_flags |= IEEE80211_NODE_PMKID;
        }
    }
    
    /* filter out unsupported pairwise ciphers */
    ni->ni_rsnciphers &= ic->ic_rsnciphers;
    /*
     * CCMP-256/GCMP-256/GCMP-128 belong to WPA3-Enterprise 192-bit; this driver
     * implements only CCMP-128, TKIP and WEP for data frames. Remove them
     * before the preference logic below can mistake a 256-bit-only AP for
     * "no cipher offered" and fall through to TKIP.
     */
    {
        u_int unsupported = ni->ni_rsnciphers &
            (IEEE80211_CIPHER_CCMP_256 | IEEE80211_CIPHER_GCMP_256 |
             IEEE80211_CIPHER_GCMP_128);
        if (unsupported != 0)
            XYLog("%s: AP offers unsupported pairwise cipher mask 0x%x\n",
                __func__, unsupported);
        ni->ni_rsnciphers &= ~unsupported;
    }
    if (ni->ni_rsnciphers == 0) {
        XYLog("%s: no implemented pairwise cipher left for this AP\n",
            __func__);
        return;
    }
    /* prefer CCMP over TKIP */
    if (ni->ni_rsnciphers & IEEE80211_CIPHER_CCMP)
        ni->ni_rsnciphers = IEEE80211_CIPHER_CCMP;
    else
        ni->ni_rsnciphers = IEEE80211_CIPHER_TKIP;
    ni->ni_rsncipher = (enum ieee80211_cipher)ni->ni_rsnciphers;
    /*
     * SAE is only defined with CCMP; a TKIP pairwise fallback must not
     * survive the selection above.
     */
    if (ieee80211_is_sae_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
        ni->ni_rsnciphers = IEEE80211_CIPHER_CCMP;
        ni->ni_rsncipher = IEEE80211_CIPHER_CCMP;
    }
    
    /* use MFP if we both support it */
    if ((ic->ic_caps & IEEE80211_C_MFP) &&
        (ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC))
        ni->ni_flags |= IEEE80211_NODE_MFP;
}

int
ieee80211_node_allow_wpa3(struct ieee80211com *ic,
    const struct ieee80211_node *ni)
{
    if ((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) == 0 &&
        (ni->ni_chan == NULL ||
         !ieee80211_sae_hnp_compat_allowed(0, ni->ni_chan->ic_freq)))
        return 0;
    if ((ic->ic_flags & IEEE80211_F_RSNON) == 0 ||
        (ni->ni_rsnprotos & IEEE80211_PROTO_RSN) == 0 ||
        ((ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) ?
            !ic->ic_sae_pt_valid : ic->ic_sae_password_len == 0) ||
        (ic->ic_caps & IEEE80211_C_MFP) == 0 ||
        (ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC) == 0 ||
        !ieee80211_is_sae_akm((enum ieee80211_akm)ni->ni_rsnakms))
        return 0;

    return 1;
}

int
ieee80211_get_rate(struct ieee80211com *ic)
{
    u_int8_t (*rates)[IEEE80211_RATE_MAXSIZE];
    int rate;
    
    rates = &ic->ic_bss->ni_rates.rs_rates;
    
    if (ic->ic_fixed_rate != -1)
        rate = (*rates)[ic->ic_fixed_rate];
    else if (ic->ic_state == IEEE80211_S_RUN)
        rate = (*rates)[ic->ic_bss->ni_txrate];
    else
        rate = 0;
    
    return rate & IEEE80211_RATE_VAL;
}

struct ieee80211_node *
ieee80211_node_alloc(struct ieee80211com *ic)
{
    return (struct ieee80211_node *)malloc(sizeof(struct ieee80211_node), 0, 0);
}

void
ieee80211_node_cleanup(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    if (ni == NULL) {
        return;
    }
    if (ni->ni_rsnie != NULL) {
        free(ni->ni_rsnie);
        ni->ni_rsnie = NULL;
    }
    if (ni->ni_rsnie_tlv != NULL && ni->ni_rsnie_tlv_len > 0) {
        free(ni->ni_rsnie_tlv);
        ni->ni_rsnie_tlv = NULL;
        ni->ni_rsnie_tlv_len = 0;
    }
    explicit_bzero(&ni->ni_sae, sizeof(ni->ni_sae));
    explicit_bzero(&ni->ni_owe, sizeof(ni->ni_owe));
    ni->ni_rsnxecaps = 0;
    ni->ni_sae_pk_excl = 0;
    explicit_bzero(ni->ni_rsnxe, sizeof(ni->ni_rsnxe));
    ni->ni_rsnxe_len = 0;
    ieee80211_ba_del(ni);
    ieee80211_ba_free(ni);
    if (ni->ni_unref_arg != NULL) {
        free(ni->ni_unref_arg);
        ni->ni_unref_arg = NULL;
        ni->ni_unref_arg_size = 0;
    }
    
#ifndef IEEE80211_STA_ONLY
    mq_purge(&ni->ni_savedq);
#endif
}

void
ieee80211_node_free(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    ieee80211_node_cleanup(ic, ni);
    free(ni);
}

void
ieee80211_node_copy(struct ieee80211com *ic,
                    struct ieee80211_node *dst, const struct ieee80211_node *src)
{
    ieee80211_node_cleanup(ic, dst);
    *dst = *src;
    dst->ni_rsnie = NULL;
    if (src->ni_rsnie != NULL)
        ieee80211_save_ie(src->ni_rsnie, &dst->ni_rsnie);
    dst->ni_rsnie_tlv = NULL;
    dst->ni_rsnie_tlv_len = 0;
    if (src->ni_rsnie_tlv != NULL) {
        ieee80211_save_ie_tlv(src->ni_rsnie_tlv, &dst->ni_rsnie_tlv, &dst->ni_rsnie_tlv_len, src->ni_rsnie_tlv_len);
    }
    ieee80211_node_set_timeouts(dst);
#ifndef IEEE80211_STA_ONLY
    mq_init(&dst->ni_savedq, IEEE80211_PS_MAX_QUEUE, IPL_NET);
#endif
}

u_int8_t
ieee80211_node_getrssi(struct ieee80211com *ic,
                       const struct ieee80211_node *ni)
{
    return ni->ni_rssi;
}

int
ieee80211_node_checkrssi(struct ieee80211com *ic,
                         const struct ieee80211_node *ni)
{
    uint8_t thres;
    
    if (ni->ni_chan == IEEE80211_CHAN_ANYC)
        return 0;
    
    if (ic->ic_max_rssi) {
        thres = (IEEE80211_IS_CHAN_2GHZ(ni->ni_chan)) ?
        IEEE80211_RSSI_THRES_RATIO_2GHZ :
        IEEE80211_RSSI_THRES_RATIO_5GHZ;
        return ((ni->ni_rssi * 100) / ic->ic_max_rssi >= thres);
    }
    
    thres = (IEEE80211_IS_CHAN_2GHZ(ni->ni_chan)) ?
    IEEE80211_RSSI_THRES_2GHZ :
    IEEE80211_RSSI_THRES_5GHZ;
    return (ni->ni_rssi >= (u_int8_t)thres);
}

void
ieee80211_node_set_timeouts(struct ieee80211_node *ni)
{
    int i;
    
    memset(ni->ni_addba_req_to, 0, sizeof(ni->ni_addba_req_to) * nitems(ni->ni_addba_req_to));
#ifndef IEEE80211_STA_ONLY
    timeout_set(&ni->ni_eapol_to, ieee80211_eapol_timeout, ni);
    timeout_set(&ni->ni_sa_query_to, ieee80211_sa_query_timeout, ni);
#endif
    timeout_set(&ni->ni_addba_req_to[EDCA_AC_BE],
                ieee80211_node_addba_request_ac_be_to, ni);
    timeout_set(&ni->ni_addba_req_to[EDCA_AC_BK],
                ieee80211_node_addba_request_ac_bk_to, ni);
    timeout_set(&ni->ni_addba_req_to[EDCA_AC_VI],
                ieee80211_node_addba_request_ac_vi_to, ni);
    timeout_set(&ni->ni_addba_req_to[EDCA_AC_VO],
                ieee80211_node_addba_request_ac_vo_to, ni);
    for (i = 0; i < nitems(ni->ni_addba_req_intval); i++)
        ni->ni_addba_req_intval[i] = 1;
}

void
ieee80211_setup_node(struct ieee80211com *ic,
                     struct ieee80211_node *ni, const u_int8_t *macaddr)
{
    int i, s;
    
    DPRINTF(("%s %s\n", __FUNCTION__, ether_sprintf((u_int8_t *)macaddr)));
    IEEE80211_ADDR_COPY(ni->ni_macaddr, macaddr);
    ieee80211_node_newstate(ni, IEEE80211_STA_CACHE);
    
    ni->ni_ic = ic;	/* back-pointer */
    /* Initialize cached last sequence numbers with invalid values. */
    ni->ni_rxseq = 0xffffU;
    for (i=0; i < IEEE80211_NUM_TID; ++i)
        ni->ni_qos_rxseqs[i] = 0xffffU;
#ifndef IEEE80211_STA_ONLY
    mq_init(&ni->ni_savedq, IEEE80211_PS_MAX_QUEUE, IPL_NET);
#endif
    ieee80211_node_set_timeouts(ni);
    
    s = splnet();
    RB_INSERT(ieee80211_tree, &ic->ic_tree, ni);
    ic->ic_nnodes++;
    splx(s);
}

struct ieee80211_node *
ieee80211_alloc_node(struct ieee80211com *ic, const u_int8_t *macaddr)
{
    struct ieee80211_node *ni = ieee80211_alloc_node_helper(ic);
    if (ni != NULL)
        ieee80211_setup_node(ic, ni, macaddr);
    else
        ic->ic_stats.is_rx_nodealloc++;
    return ni;
}

struct ieee80211_node *
ieee80211_dup_bss(struct ieee80211com *ic, const u_int8_t *macaddr)
{
    XYLog("%s %d\n", __FUNCTION__, __LINE__);
    struct ieee80211_node *ni = ieee80211_alloc_node_helper(ic);
    if (ni != NULL) {
        ieee80211_setup_node(ic, ni, macaddr);
        /*
         * Inherit from ic_bss.
         */
        IEEE80211_ADDR_COPY(ni->ni_bssid, ic->ic_bss->ni_bssid);
        ni->ni_chan = ic->ic_bss->ni_chan;
    } else
        ic->ic_stats.is_rx_nodealloc++;
    return ni;
}

struct ieee80211_node *
ieee80211_find_node(struct ieee80211com *ic, const u_int8_t *macaddr)
{
    struct ieee80211_node *ni;
    int cmp;
    
    /* similar to RBT_FIND except we compare keys, not nodes */
    ni = RB_ROOT(&ic->ic_tree);
    while (ni != NULL) {
        cmp = memcmp(macaddr, ni->ni_macaddr, IEEE80211_ADDR_LEN);
        if (cmp < 0)
            ni = RB_LEFT(ni, ni_node);
        else if (cmp > 0)
            ni = RB_RIGHT(ni, ni_node);
        else
            break;
    }
    return ni;
}

/*
 * Return a reference to the appropriate node for sending
 * a data frame.  This handles node discovery in adhoc networks.
 *
 * Drivers will call this, so increase the reference count before
 * returning the node.
 */
struct ieee80211_node *
ieee80211_find_txnode(struct ieee80211com *ic, const u_int8_t *macaddr)
{
#ifndef IEEE80211_STA_ONLY
    struct ieee80211_node *ni;
    int s;
#endif
    
    /*
     * The destination address should be in the node table
     * unless we are operating in station mode or this is a
     * multicast/broadcast frame.
     */
    if (ic->ic_opmode == IEEE80211_M_STA || IEEE80211_IS_MULTICAST(macaddr))
        return ieee80211_ref_node(ic->ic_bss);
    
#ifndef IEEE80211_STA_ONLY
    s = splnet();
    ni = ieee80211_find_node(ic, macaddr);
    splx(s);
    if (ni == NULL) {
        if (ic->ic_opmode != IEEE80211_M_IBSS &&
            ic->ic_opmode != IEEE80211_M_AHDEMO)
            return NULL;
        
        /*
         * Fake up a node; this handles node discovery in
         * adhoc mode.  Note that for the driver's benefit
         * we we treat this like an association so the driver
         * has an opportunity to setup its private state.
         *
         * XXX need better way to handle this; issue probe
         *     request so we can deduce rate set, etc.
         */
        if ((ni = ieee80211_dup_bss(ic, macaddr)) == NULL)
            return NULL;
        /* XXX no rate negotiation; just dup */
        ni->ni_rates = ic->ic_bss->ni_rates;
        ni->ni_txrate = 0;
        if (ic->ic_newassoc)
            (*ic->ic_newassoc)(ic, ni, 1);
    }
    return ieee80211_ref_node(ni);
#else
    return NULL;	/* can't get there */
#endif	/* IEEE80211_STA_ONLY */
}

/*
 * It is usually desirable to process a Rx packet using its sender's
 * node-record instead of the BSS record.
 *
 * - AP mode: keep a node-record for every authenticated/associated
 *   station *in the BSS*. For future use, we also track neighboring
 *   APs, since they might belong to the same ESS.  APs in the same
 *   ESS may bridge packets to each other, forming a Wireless
 *   Distribution System (WDS).
 *
 * - IBSS mode: keep a node-record for every station *in the BSS*.
 *   Also track neighboring stations by their beacons/probe responses.
 *
 * - monitor mode: keep a node-record for every sender, regardless
 *   of BSS.
 *
 * - STA mode: the only available node-record is the BSS record,
 *   ic->ic_bss.
 *
 * Of all the 802.11 Control packets, only the node-records for
 * RTS packets node-record can be looked up.
 *
 * Return non-zero if the packet's node-record is kept, zero
 * otherwise.
 */
static __inline int
ieee80211_needs_rxnode(struct ieee80211com *ic,
                       const struct ieee80211_frame *wh, const u_int8_t **bssid)
{
    int monitor, rc = 0;
    
    monitor = (ic->ic_opmode == IEEE80211_M_MONITOR);
    
    *bssid = NULL;
    
    switch (wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) {
        case IEEE80211_FC0_TYPE_CTL:
            if (!monitor)
                break;
            return (wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK) ==
            IEEE80211_FC0_SUBTYPE_RTS;
        case IEEE80211_FC0_TYPE_MGT:
            *bssid = wh->i_addr3;
            switch (wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK) {
                case IEEE80211_FC0_SUBTYPE_BEACON:
                case IEEE80211_FC0_SUBTYPE_PROBE_RESP:
                    break;
                default:
#ifndef IEEE80211_STA_ONLY
                    if (ic->ic_opmode == IEEE80211_M_STA)
                        break;
                    rc = IEEE80211_ADDR_EQ(*bssid, ic->ic_bss->ni_bssid) ||
                    IEEE80211_ADDR_EQ(*bssid, etherbroadcastaddr);
#endif
                    break;
            }
            break;
        case IEEE80211_FC0_TYPE_DATA:
            switch (wh->i_fc[1] & IEEE80211_FC1_DIR_MASK) {
                case IEEE80211_FC1_DIR_NODS:
                    *bssid = wh->i_addr3;
#ifndef IEEE80211_STA_ONLY
                    if (ic->ic_opmode == IEEE80211_M_IBSS ||
                        ic->ic_opmode == IEEE80211_M_AHDEMO)
                        rc = IEEE80211_ADDR_EQ(*bssid,
                                               ic->ic_bss->ni_bssid);
#endif
                    break;
                case IEEE80211_FC1_DIR_TODS:
                    *bssid = wh->i_addr1;
#ifndef IEEE80211_STA_ONLY
                    if (ic->ic_opmode == IEEE80211_M_HOSTAP)
                        rc = IEEE80211_ADDR_EQ(*bssid,
                                               ic->ic_bss->ni_bssid);
#endif
                    break;
                case IEEE80211_FC1_DIR_FROMDS:
                case IEEE80211_FC1_DIR_DSTODS:
                    *bssid = wh->i_addr2;
#ifndef IEEE80211_STA_ONLY
                    rc = (ic->ic_opmode == IEEE80211_M_HOSTAP);
#endif
                    break;
            }
            break;
    }
    return monitor || rc;
}

/* 
 * Drivers call this, so increase the reference count before returning
 * the node.
 */
struct ieee80211_node *
ieee80211_find_rxnode(struct ieee80211com *ic,
                      const struct ieee80211_frame *wh)
{
    static const u_int8_t zero[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    struct ieee80211_node *ni;
    const u_int8_t *bssid;
    int s;
    
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (ic->ic_opmode == IEEE80211_M_STA &&
        ((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_DATA ||
         (wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_MGT)) {
        s = splnet();
        for (int i = 1; i < ic->ic_mld_link_count; i++) {
            struct ieee80211_mld_link_info *link = &ic->ic_mld_links[i];
            if (!link->assoc_accepted || link->ni == NULL ||
                !IEEE80211_ADDR_EQ(wh->i_addr2, link->ni->ni_bssid))
                continue;
            ni = ieee80211_ref_node(link->ni);
            splx(s);
            return ni;
        }
        splx(s);
    }
#endif

    if (!ieee80211_needs_rxnode(ic, wh, &bssid))
        return ieee80211_ref_node(ic->ic_bss);
    
    s = splnet();
    ni = ieee80211_find_node(ic, wh->i_addr2);
    splx(s);
    
    if (ni != NULL)
        return ieee80211_ref_node(ni);
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode == IEEE80211_M_HOSTAP)
        return ieee80211_ref_node(ic->ic_bss);
#endif
    /* XXX see remarks in ieee80211_find_txnode */
    /* XXX no rate negotiation; just dup */
    if ((ni = ieee80211_dup_bss(ic, wh->i_addr2)) == NULL)
        return ieee80211_ref_node(ic->ic_bss);
    
    IEEE80211_ADDR_COPY(ni->ni_bssid, (bssid != NULL) ? bssid : zero);
    
    ni->ni_rates = ic->ic_bss->ni_rates;
    ni->ni_txrate = 0;
    if (ic->ic_newassoc)
        (*ic->ic_newassoc)(ic, ni, 1);
    
    DPRINTF(("faked-up node %p for %s\n", ni,
             ether_sprintf((u_int8_t *)wh->i_addr2)));
    
    return ieee80211_ref_node(ni);
}

void
ieee80211_ba_del(struct ieee80211_node *ni)
{
    int tid;
    
    for (tid = 0; tid < nitems(ni->ni_rx_ba); tid++) {
        struct ieee80211_rx_ba *ba = &ni->ni_rx_ba[tid];
        if (ba->ba_state != IEEE80211_BA_INIT) {
            if (timeout_pending(&ba->ba_to))
                timeout_del(&ba->ba_to);
            if (timeout_pending(&ba->ba_gap_to))
                timeout_del(&ba->ba_gap_to);
            ba->ba_state = IEEE80211_BA_INIT;
        }
    }
    
    for (tid = 0; tid < nitems(ni->ni_tx_ba); tid++) {
        struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
        if (ba->ba_state != IEEE80211_BA_INIT) {
            if (timeout_pending(&ba->ba_to))
                timeout_del(&ba->ba_to);
            ba->ba_state = IEEE80211_BA_INIT;
        }
    }
    
    timeout_del(&ni->ni_addba_req_to[EDCA_AC_BE]);
    timeout_del(&ni->ni_addba_req_to[EDCA_AC_BK]);
    timeout_del(&ni->ni_addba_req_to[EDCA_AC_VI]);
    timeout_del(&ni->ni_addba_req_to[EDCA_AC_VO]);
}

void ieee80211_ba_free(struct ieee80211_node *ni)
{
    int tid;
    
    for (tid = 0; tid < nitems(ni->ni_rx_ba); tid++) {
        struct ieee80211_rx_ba *ba = &ni->ni_rx_ba[tid];
        timeout_free(&ba->ba_to);
        timeout_free(&ba->ba_gap_to);
    }
    
    for (tid = 0; tid < nitems(ni->ni_tx_ba); tid++) {
        struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
        timeout_free(&ba->ba_to);
    }
    
    timeout_free(&ni->ni_addba_req_to[EDCA_AC_BE]);
    timeout_free(&ni->ni_addba_req_to[EDCA_AC_BK]);
    timeout_free(&ni->ni_addba_req_to[EDCA_AC_VI]);
    timeout_free(&ni->ni_addba_req_to[EDCA_AC_VO]);
}

void
ieee80211_free_node(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    DPRINTF(("%s %s %s\n", __FUNCTION__, ni->ni_essid, ether_sprintf(ni->ni_bssid)));
    if (ni == ic->ic_bss)
        panic("freeing bss node");
    
    splassert(IPL_NET);
    
    DPRINTF(("%s, %s\n", __FUNCTION__, ether_sprintf(ni->ni_macaddr)));
#ifndef IEEE80211_STA_ONLY
    timeout_del(&ni->ni_eapol_to);
    timeout_free(&ni->ni_eapol_to);
    timeout_del(&ni->ni_sa_query_to);
    timeout_free(&ni->ni_sa_query_to);
    IEEE80211_AID_CLR(ni->ni_associd, ic->ic_aid_bitmap);
#endif
    ieee80211_ba_del(ni);
    ieee80211_ba_free(ni);
    explicit_bzero(&ni->ni_sae, sizeof(ni->ni_sae));
    explicit_bzero(&ni->ni_owe, sizeof(ni->ni_owe));
    RB_REMOVE(ieee80211_tree, &ic->ic_tree, ni);
    ic->ic_nnodes--;
#ifndef IEEE80211_STA_ONLY
    if (mq_purge(&ni->ni_savedq) > 0) {
        if (ic->ic_set_tim != NULL)
            (*ic->ic_set_tim)(ic, ni->ni_associd, 0);
    }
#endif
    (*ic->ic_node_free)(ic, ni);
    /* TBD indicate to drivers that a new node can be allocated */
}

void
ieee80211_release_node(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    int s;
    
    DPRINTF(("%s refcnt %u\n", ether_sprintf(ni->ni_macaddr),
             ni->ni_refcnt));
    s = splnet();
    if (ieee80211_node_decref(ni) == 0) {
        if (ni->ni_unref_cb) {
            (*ni->ni_unref_cb)(ic, ni);
            ni->ni_unref_cb = NULL;
            /* Freed by callback if necessary: */
            ni->ni_unref_arg = NULL;
            ni->ni_unref_arg_size = 0;
        }
        if (ni->ni_state == IEEE80211_STA_COLLECT)
            ieee80211_free_node(ic, ni);
    }
    splx(s);
}

void
ieee80211_free_allnodes(struct ieee80211com *ic, int clear_ic_bss)
{
    struct ieee80211_node *ni, *next_ni;
    int s;
    
    DPRINTF(("freeing all nodes\n"));
    s = splnet();
    for (ni = RB_MIN(ieee80211_tree, &ic->ic_tree);
         ni != NULL; ni = next_ni) {
        next_ni = RB_NEXT(ieee80211_tree, &ic->ic_tree, ni);
        if (!clear_ic_bss && ic->ic_bss != NULL) {
            if (memcmp(ic->ic_bss->ni_bssid, ni->ni_bssid, IEEE80211_ADDR_LEN) == 0
                && strncmp((const char *)ic->ic_bss->ni_essid, (const char *)ni->ni_essid, IEEE80211_NWID_LEN) == 0) {
                continue;
            }
        }
        ieee80211_free_node(ic, ni);
    }
    splx(s);
    
    if (clear_ic_bss && ic->ic_bss != NULL)
        ieee80211_node_cleanup(ic, ic->ic_bss);
}

void
ieee80211_clean_cached(struct ieee80211com *ic)
{
    struct ieee80211_node *ni, *next_ni;
    int s;
    
    s = splnet();
    for (ni = RB_MIN(ieee80211_tree, &ic->ic_tree);
         ni != NULL; ni = next_ni) {
        next_ni = RB_NEXT(ieee80211_tree, &ic->ic_tree, ni);
        if (ni->ni_state == IEEE80211_STA_CACHE)
            ieee80211_free_node(ic, ni);
    }
    splx(s);
}

void
ieee80211_clean_sta_bss_node(struct ieee80211com *ic)
{
    struct ieee80211_node *ni, *next_ni;
    int s;
    
    s = splnet();
    if (ic->ic_bss == NULL)
        return;

    for (ni = RB_MIN(ieee80211_tree, &ic->ic_tree);
         ni != NULL; ni = next_ni) {
        next_ni = RB_NEXT(ieee80211_tree, &ic->ic_tree, ni);
        if (ni->ni_state == IEEE80211_STA_BSS) {
            if (memcmp(ic->ic_bss->ni_bssid, ni->ni_bssid, IEEE80211_ADDR_LEN) != 0)
                ieee80211_node_newstate(ni, IEEE80211_STA_CACHE);
        }
    }
    splx(s);
}
/*
 * Timeout inactive nodes.
 *
 * If called because of a cache timeout, which happens only in hostap and ibss
 * modes, clean all inactive cached or authenticated nodes but don't de-auth
 * any associated nodes. Also update HT protection settings.
 *
 * Else, this function is called because a new node must be allocated but the
 * node cache is full. In this case, return as soon as a free slot was made
 * available. If acting as hostap, clean cached nodes regardless of their
 * recent activity and also allow de-authing of authenticated nodes older
 * than one cache wait interval, and de-authing of inactive associated nodes.
 */
void
ieee80211_clean_nodes(struct ieee80211com *ic, int cache_timeout)
{
    struct ieee80211_node *ni, *next_ni;
    u_int gen = ic->ic_scangen++;		/* NB: ok 'cuz single-threaded*/
    int s;
#ifndef IEEE80211_STA_ONLY
    int nnodes = 0, nonht = 0, nonhtassoc = 0;
    struct _ifnet *ifp = &ic->ic_if;
    enum ieee80211_htprot htprot = IEEE80211_HTPROT_NONE;
    enum ieee80211_protmode protmode = IEEE80211_PROT_NONE;
#endif
    
    s = splnet();
    for (ni = RB_MIN(ieee80211_tree, &ic->ic_tree);
         ni != NULL; ni = next_ni) {
        next_ni = RB_NEXT(ieee80211_tree, &ic->ic_tree, ni);
        if (!cache_timeout && ic->ic_nnodes < ic->ic_max_nnodes)
            break;
        if (ni->ni_scangen == gen)	/* previously handled */
            continue;
#ifndef IEEE80211_STA_ONLY
        nnodes++;
        if ((ic->ic_flags & IEEE80211_F_HTON) && cache_timeout) {
            /*
             * Check if node supports 802.11n.
             * Only require HT capabilities IE for this check.
             * Nodes might never reveal their supported MCS to us
             * unless they go through a full association sequence.
             * ieee80211_node_supports_ht() could misclassify them.
             */
            if ((ni->ni_flags & IEEE80211_NODE_HTCAP) == 0) {
                nonht++;
                if (ni->ni_state == IEEE80211_STA_ASSOC)
                    nonhtassoc++;
            }
        }
#endif
        ni->ni_scangen = gen;
        if (ni->ni_refcnt > 0)
            continue;
#ifndef IEEE80211_STA_ONLY
        if ((ic->ic_opmode == IEEE80211_M_HOSTAP ||
             ic->ic_opmode == IEEE80211_M_IBSS) &&
            ic->ic_state == IEEE80211_S_RUN) {
            if (cache_timeout) {
                if (ni->ni_state != IEEE80211_STA_COLLECT &&
                    (ni->ni_state == IEEE80211_STA_ASSOC ||
                     ni->ni_inact < IEEE80211_INACT_MAX))
                    continue;
            } else {
                if (ic->ic_opmode == IEEE80211_M_HOSTAP &&
                    ((ni->ni_state == IEEE80211_STA_ASSOC &&
                      ni->ni_inact < IEEE80211_INACT_MAX) ||
                     (ni->ni_state == IEEE80211_STA_AUTH &&
                      ni->ni_inact == 0)))
                    continue;
                
                if (ic->ic_opmode == IEEE80211_M_IBSS &&
                    ni->ni_state != IEEE80211_STA_COLLECT &&
                    ni->ni_state != IEEE80211_STA_CACHE &&
                    ni->ni_inact < IEEE80211_INACT_MAX)
                    continue;
            }
        }
        if (ifp->if_flags & IFF_DEBUG)
            XYLog("%s, %s: station %s purged from node cache\n", __FUNCTION__,
                  ifp->if_xname, ether_sprintf(ni->ni_macaddr));
#endif
        /*
         * If we're hostap and the node is authenticated, send
         * a deauthentication frame. The node will be freed when
         * the driver calls ieee80211_release_node().
         */
#ifndef IEEE80211_STA_ONLY
        nnodes--;
        if ((ic->ic_flags & IEEE80211_F_HTON) && cache_timeout) {
            if ((ni->ni_flags & IEEE80211_NODE_HTCAP) == 0) {
                nonht--;
                if (ni->ni_state == IEEE80211_STA_ASSOC)
                    nonhtassoc--;
            }
        }
        if (ic->ic_opmode == IEEE80211_M_HOSTAP &&
            ni->ni_state >= IEEE80211_STA_AUTH &&
            ni->ni_state != IEEE80211_STA_COLLECT) {
            IEEE80211_SEND_MGMT(ic, ni,
                                IEEE80211_FC0_SUBTYPE_DEAUTH,
                                IEEE80211_REASON_AUTH_EXPIRE);
            ieee80211_node_leave(ic, ni);
        } else
#endif
            ieee80211_free_node(ic, ni);
        ic->ic_stats.is_node_timeout++;
    }
    
#ifndef IEEE80211_STA_ONLY
    if ((ic->ic_flags & IEEE80211_F_HTON) && cache_timeout) {
        uint16_t htop1 = ic->ic_bss->ni_htop1;
        
        /* Update HT protection settings. */
        if (nonht) {
            protmode = IEEE80211_PROT_CTSONLY;
            if (nonhtassoc)
                htprot = IEEE80211_HTPROT_NONHT_MIXED;
            else
                htprot = IEEE80211_HTPROT_NONMEMBER;
        }
        if ((htop1 & IEEE80211_HTOP1_PROT_MASK) != htprot) {
            htop1 &= ~IEEE80211_HTOP1_PROT_MASK;
            htop1 |= htprot;
            ic->ic_bss->ni_htop1 = htop1;
            ic->ic_protmode = protmode;
            if (ic->ic_updateprot)
                ic->ic_updateprot(ic);
        }
    }
    
    /*
     * During a cache timeout we iterate over all nodes.
     * Check for node leaks by comparing the actual number of cached
     * nodes with the ic_nnodes count, which is maintained while adding
     * and removing nodes from the cache.
     */
    if ((ifp->if_flags & IFF_DEBUG) && cache_timeout &&
        nnodes != ic->ic_nnodes)
        XYLog("%s: number of cached nodes is %d, expected %d,"
              "possible nodes leak\n", ifp->if_xname, nnodes,
              ic->ic_nnodes);
#endif
    splx(s);
}

void
ieee80211_clean_inactive_nodes(struct ieee80211com *ic, int inact_max)
{
    DPRINTF(("%s\n", __FUNCTION__));
    struct ieee80211_node *ni, *next_ni;
    u_int gen = ic->ic_scangen++;	/* NB: ok 'cuz single-threaded*/
    int s;
    
    s = splnet();
    for (ni = RB_MIN(ieee80211_tree, &ic->ic_tree);
         ni != NULL; ni = next_ni) {
        next_ni = RB_NEXT(ieee80211_tree, &ic->ic_tree, ni);
        if (ni->ni_scangen == gen)	/* previously handled */
            continue;
        ni->ni_scangen = gen;
        if (ni->ni_refcnt > 0 || ni->ni_inact < inact_max)
            continue;
        ieee80211_free_node(ic, ni);
        ic->ic_stats.is_node_timeout++;
    }
    
    splx(s);
}

void
ieee80211_iterate_nodes(struct ieee80211com *ic, ieee80211_iter_func *f,
                        void *arg)
{
    struct ieee80211_node *ni;
    int s;
    
    s = splnet();
    RB_FOREACH(ni, ieee80211_tree, &ic->ic_tree)
    (*f)(arg, ni);
    splx(s);
}

/* MLD link discovery and node selection helpers. Compiled on every target so
 * the shared call sites resolve; they only operate on actual MLD devices. */
struct ieee80211_mld_discovery {
	struct ieee80211com *ic;
	struct ieee80211_node *primary;
	uint8_t count;
};

static void
ieee80211_mld_discovery_iter(void *arg, struct ieee80211_node *ni)
{
	struct ieee80211_mld_discovery *discovery =
	    (struct ieee80211_mld_discovery *)arg;
	struct ieee80211_node *primary = discovery->primary;
	struct ieee80211_mld_link_info *link;
	uint8_t i, j;

	/*
	 * A link is usable as in wpa_supplicant's wpa_bss_get_usable_links():
	 * same AP MLD and MLD/EML capabilities, and an RSNE with MFP that
	 * offers the AKM and pairwise cipher chosen for the association link.
	 * The links of an AP MLD may advertise different AKM sets, e.g. a
	 * 6 GHz link without PSK. Group ciphers must match because the group
	 * keys of every link are installed with the association link's cipher.
	 */
	if (discovery->count >= IEEE80211_MLD_MAX_LINKS || ni == primary ||
	    !ni->ni_mld_valid || ni->ni_mld_link_id >= 16 || ni->ni_chan == NULL ||
	    (ni->ni_flags & (IEEE80211_NODE_HECAP | IEEE80211_NODE_EHTCAP)) !=
	        (IEEE80211_NODE_HECAP | IEEE80211_NODE_EHTCAP) ||
	    memcmp(ni->ni_mld_addr, primary->ni_mld_addr,
	        IEEE80211_ADDR_LEN) != 0 ||
	    (ni->ni_mld_capa_ops & ~IEEE80211_MLD_CAP_OP_RESERVED) !=
	        (primary->ni_mld_capa_ops & ~IEEE80211_MLD_CAP_OP_RESERVED) ||
	    (ni->ni_mld_eml_capa & ~IEEE80211_EML_CAP_RESERVED) !=
	        (primary->ni_mld_eml_capa & ~IEEE80211_EML_CAP_RESERVED) ||
	    ni->ni_esslen != primary->ni_esslen ||
	    memcmp(ni->ni_essid, primary->ni_essid, ni->ni_esslen) != 0 ||
	    ni->ni_rsnprotos != primary->ni_rsnprotos ||
	    !(ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC) ||
	    !(ni->ni_supported_rsnakms & primary->ni_rsnakms) ||
	    !(ni->ni_rsnciphers & primary->ni_rsncipher) ||
	    ni->ni_rsngroupcipher != primary->ni_rsngroupcipher ||
	    ni->ni_rsngroupmgmtcipher != primary->ni_rsngroupmgmtcipher)
		return;


	for (i = 0; i < discovery->count; i++) {
		link = &discovery->ic->ic_mld_links[i];
		if (link->ap_link_id == ni->ni_mld_link_id ||
		    IEEE80211_ADDR_EQ(link->ni->ni_bssid, ni->ni_bssid))
			return;
	}

	link = &discovery->ic->ic_mld_links[discovery->count++];
	link->ni = ieee80211_ref_node(ni);
	link->ap_link_id = ni->ni_mld_link_id;

	for (i = discovery->count - 1; i > 1; i--) {
		struct ieee80211_mld_link_info *prev =
			&discovery->ic->ic_mld_links[i - 1];
		if (prev->ap_link_id < link->ap_link_id)
			break;
		struct ieee80211_mld_link_info tmp = *prev;
		*prev = *link;
		*link = tmp;
		link = prev;
	}
	for (j = 1; j < discovery->count; j++) {
		struct ieee80211_mld_link_info *ordered =
			&discovery->ic->ic_mld_links[j];
		ordered->local_link_id = j;
		IEEE80211_ADDR_COPY(ordered->local_addr,
		    discovery->ic->ic_wcl_local_mlo_addrs[j]);
	}
}

void
ieee80211_mld_clear_links(struct ieee80211com *ic)
{
	uint8_t i;

    ieee80211_ttlm_reset(ic);
    ieee80211_mld_clear_groupkeys(ic);
	for (i = 1; i < ic->ic_mld_link_count; i++) {
		if (ic->ic_mld_links[i].ni != NULL)
			ieee80211_release_node(ic, ic->ic_mld_links[i].ni);
	}
	memset(ic->ic_mld_links, 0, sizeof(ic->ic_mld_links));
	ic->ic_mld_link_count = 0;
	ic->ic_wcl_active_mld_link = 0;
	ic->ic_mld_emlsr_peer_supported = false;
}

struct ieee80211_node *
ieee80211_mld_primary_node(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	uint8_t i;

	if (ic->ic_opmode != IEEE80211_M_STA || ni == ic->ic_bss)
		return ni;
	for (i = 1; i < ic->ic_mld_link_count; i++)
		if (ic->ic_mld_links[i].assoc_accepted &&
		    ic->ic_mld_links[i].ni == ni)
			return ic->ic_bss;
	return ni;
}

/*
 * The node of the link the station is using, which is what is reported to the
 * host: its BSSID, channel and signal. Slot 0 is ic_bss.
 */
struct ieee80211_node *
ieee80211_mld_active_node(struct ieee80211com *ic)
{
	uint8_t slot = ic->ic_wcl_active_mld_link;

	if (slot > 0 && slot < ic->ic_mld_link_count &&
	    ic->ic_mld_links[slot].assoc_accepted &&
	    ic->ic_mld_links[slot].ni != NULL)
		return ic->ic_mld_links[slot].ni;
	return ic->ic_bss;
}

#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
/*
 * Why this association cannot be an MLO one, or NULL when it can. Multi-link
 * association needs an AKM whose keys are derived from the MLD addresses; the
 * ones implemented here are SAE and OWE. wpa_supplicant likewise drops the
 * PSK family from the AKMs it will use on a multi-link AP
 * (wpa_bss_validate_rsne_ml()).
 */
const char *
ieee80211_mlo_unusable_reason(struct ieee80211com *ic,
	struct ieee80211_node *ni)
{
	if (!ieee80211_is_sae_akm((enum ieee80211_akm)ni->ni_rsnakms) &&
	    ni->ni_rsnakms != IEEE80211_AKM_OWE)
		return "the AKM is not SAE or OWE";
	if (!ic->ic_wcl_local_mlo_addrs_valid || !ic->ic_eht_cap_valid)
		return "no local MLD addresses or EHT capabilities";
	if (!ni->ni_mld_valid)
		return "the BSS advertises no Basic Multi-Link element";
	if (!IEEE80211_ADDR_EQ(ni->ni_mld_addr, ic->ic_wcl_peer_mld_addr))
		return "the MLD address differs from the one WCL reported";
	if (ni->ni_rsnakms == IEEE80211_AKM_SAE &&
	    !(ni->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E))
		return "SAE without hash-to-element";
	return NULL;
}

/*
 * Give up multi-link operation for this join and associate on one link. The
 * MLD identity is never accepted unverified: the association restarts without
 * MLD addresses, so SAE and the four-way handshake use the link addresses as
 * they do for a station that is not multi-link.
 */
void
ieee80211_mlo_downgrade(struct ieee80211com *ic, const char *reason)
{
	XYLog("%s: %s, continuing on a single link\n", __func__, reason);
	ic->ic_wcl_peer_is_mlo = false;
	memset(ic->ic_wcl_peer_mld_addr, 0, sizeof(ic->ic_wcl_peer_mld_addr));
	ieee80211_mld_clear_links(ic);
}
#endif

int
ieee80211_mld_discover_links(struct ieee80211com *ic,

	struct ieee80211_node *primary)
{
	struct ieee80211_mld_discovery discovery;
	struct ieee80211_mld_link_info *link;

	ieee80211_mld_clear_links(ic);
	if (!ic->ic_wcl_peer_is_mlo || !ic->ic_wcl_local_mlo_addrs_valid ||
	    !primary->ni_mld_valid || primary->ni_mld_link_id >= 16 ||
	    (primary->ni_flags & (IEEE80211_NODE_HECAP | IEEE80211_NODE_EHTCAP)) !=
	        (IEEE80211_NODE_HECAP | IEEE80211_NODE_EHTCAP))
		return 0;

	link = &ic->ic_mld_links[0];
	link->ni = primary;
	link->local_link_id = 0;
	link->ap_link_id = primary->ni_mld_link_id;
	IEEE80211_ADDR_COPY(link->local_addr, ic->ic_wcl_local_mlo_addrs[0]);

	discovery.ic = ic;
	discovery.primary = primary;
	discovery.count = 1;
	ieee80211_iterate_nodes(ic, ieee80211_mld_discovery_iter, &discovery);
	ic->ic_mld_link_count = discovery.count;
	return discovery.count;
}


/*
 * Install received HT caps information in the node's state block.
 */
void
ieee80211_setup_htcaps(struct ieee80211_node *ni, const uint8_t *data,
                       uint8_t len)
{
    uint16_t rxrate;
    
    if (len != 26)
        return;
    
    ni->ni_htcaps = (data[0] | (data[1] << 8));
    ni->ni_htcaps &= le16toh(ni->ni_ic->ic_htcaps |
                             ~(IEEE80211_HTCAP_CBW20_40 |
                               IEEE80211_HTCAP_SGI40 |
                               IEEE80211_HTCAP_SGI20 |
                               IEEE80211_HTCAP_GF |
                               IEEE80211_HTCAP_LDPC |
                               IEEE80211_HTCAP_DSSSCCK40));
    if (!(ni->ni_ic->ic_htcaps & IEEE80211_HTCAP_TXSTBC))
        ni->ni_htcaps &= ~IEEE80211_HTCAP_RXSTBC_MASK;
    if (!(ni->ni_ic->ic_htcaps & IEEE80211_HTCAP_RXSTBC_MASK))
        ni->ni_htcaps &= ~IEEE80211_HTCAP_TXSTBC;
    
    ni->ni_ampdu_param = data[2];
    
    memcpy(ni->ni_rxmcs, &data[3], sizeof(ni->ni_rxmcs));
    /* clear reserved bits */
    clrbit(ni->ni_rxmcs, 77);
    clrbit(ni->ni_rxmcs, 78);
    clrbit(ni->ni_rxmcs, 79);
    
    /* Max MCS Rx rate in 1Mb/s units (0 means "not specified"). */
    rxrate = ((data[13] | (data[14]) << 8) & IEEE80211_MCS_RX_RATE_HIGH);
    if (rxrate < 1024)
        ni->ni_max_rxrate = rxrate;
    
    ni->ni_tx_mcs_set = data[15];
    ni->ni_htxcaps = (data[19] | (data[20] << 8));
    ni->ni_txbfcaps = (data[21] | (data[22] << 8) | (data[23] << 16) |
                       (data[24] << 24));
    ni->ni_aselcaps = data[25];
    
    ni->ni_flags |= IEEE80211_NODE_HTCAP;
}

#ifndef IEEE80211_STA_ONLY
/* 
 * Handle nodes switching from 11n into legacy modes.
 */
void
ieee80211_clear_htcaps(struct ieee80211_node *ni)
{
    ni->ni_htcaps = 0;
    ni->ni_ampdu_param = 0;
    memset(ni->ni_rxmcs, 0, sizeof(ni->ni_rxmcs));
    ni->ni_max_rxrate = 0;
    ni->ni_tx_mcs_set = 0;
    ni->ni_htxcaps = 0;
    ni->ni_txbfcaps = 0;
    ni->ni_aselcaps = 0;
    
    ni->ni_flags &= ~(IEEE80211_NODE_HT | IEEE80211_NODE_HT_SGI20 |
                      IEEE80211_NODE_HT_SGI40 | IEEE80211_NODE_HTCAP);
    
}
#endif

/*
 * Install received HT op information in the node's state block.
 */
int
ieee80211_setup_htop(struct ieee80211_node *ni, const uint8_t *data,
                     uint8_t len, int isprobe)
{
    if (len != 22)
        return 0;
    
    ni->ni_primary_chan = data[0]; /* XXX corresponds to ni_chan */
    
    ni->ni_htop0 = data[1];
    ni->ni_htop1 = (data[2] | (data[3] << 8));
    ni->ni_htop2 = (data[3] | (data[4] << 8));
    
    /*
     * According to 802.11-2012 Table 8-130 the Basic MCS set is
     * only "present in Beacon, Probe Response, Mesh Peering Open
     * and Mesh Peering Confirm frames. Otherwise reserved."
     */
    if (isprobe)
        memcpy(ni->ni_basic_mcs, &data[6], sizeof(ni->ni_basic_mcs));
    
    return 1;
}

/*
 * Parse an 802.11ac VHT operation IE.
 */
void
ieee80211_setup_vhtopmode(struct ieee80211_node *ni, const uint8_t *ie)
{
    /* vht operation */
    struct ieee80211_ie_vht_operation *op = (struct ieee80211_ie_vht_operation *)ie;
    ni->ni_vht_chanwidth = op->chan_width;
    ni->ni_vht_chan1 = op->center_freq_seg1_idx;
    ni->ni_vht_chan2 = op->center_freq_seg2_idx;
    ni->ni_vht_basicmcs = op->basic_mcs_set;

    DPRINTF(("%s: chan1=%d, chan2=%d, chanwidth=%d, basicmcs=0x%04x\n",
        __func__,
        ni->ni_vht_chan1,
        ni->ni_vht_chan2,
        ni->ni_vht_chanwidth,
        ni->ni_vht_basicmcs));
}

/*
 * Parse an 802.11ac VHT capability IE.
 */
void
ieee80211_setup_vhtcaps(struct ieee80211com *ic, struct ieee80211_node *ni, const uint8_t *ie)
{
    uint32_t val, val1, val2;
    int i;
    uint16_t rx_mcs_map;
    uint16_t rx_highest;
    uint16_t tx_mcs_map;
    uint16_t tx_highest;
    
    uint32_t own_vhtcap = ic->ic_vhtcaps;
    uint32_t new_vhtcap = 0, peer_vhtcap;
    /* vht capability */
    peer_vhtcap = le32dec(ie + 2);
    /* suppmcs */
    rx_mcs_map = le16dec(ie + 6);
    rx_highest = le16dec(ie + 8);
    tx_mcs_map = le16dec(ie + 10);
    tx_highest = le16dec(ie + 12);
    
#define    MS(_v, _f)    (((_v) & _f) >> _f##_S)
#define    SM(_v, _f)    (((_v) << _f##_S) & _f)
    
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_MAX_MPDU_MASK);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_MAX_MPDU_MASK);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_MAX_MPDU_MASK);
    
    /* Supported Channel Width */
    val1 = MS(own_vhtcap,
              IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_MASK);
    val2 = MS(peer_vhtcap,
              IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_MASK);
    if ((val2 == 2) &&
        ((own_vhtcap & IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_160_80P80MHZ) == 0))
        val2 = 1;
    if ((val2 == 1) &&
        ((own_vhtcap & IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_160MHZ) == 0))
        val2 = 0;
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_MASK);
    
    /* RX LDPC */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_RXLDPC);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_RXLDPC);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_RXLDPC);
    
    /* Short-GI 80 */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_SHORT_GI_80);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_SHORT_GI_80);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_SHORT_GI_80);
    
    /* Short-GI 160 */
    val2 = val1 = MS(own_vhtcap, IEEE80211_VHTCAP_SHORT_GI_160);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_SHORT_GI_160);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_SHORT_GI_160);
    
    /*
     * STBC is slightly more complicated.
     *
     * In non-STA mode, we just announce our capabilities and that
     * is that.
     *
     * In STA mode, we should calculate our capabilities based on
     * local capabilities /and/ what the remote says. So:
     *
     * + Only TX STBC if we support it and the remote supports RX STBC;
     * + Only announce RX STBC if we support it and the remote supports
     *   TX STBC;
     * + RX STBC should be the minimum of local and remote RX STBC;
     */
    
    /* TX STBC */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_TXSTBC);
    /* STA mode - enable it only if node RXSTBC is non-zero */
    val2 = !! MS(peer_vhtcap, IEEE80211_VHTCAP_RXSTBC_MASK);
    val = MIN(val1, val2);
    /* XXX For now, use the 11n config flag */
    if ((ic->ic_htcaps & IEEE80211_HTCAP_TXSTBC) == 0)
        val = 0;
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_TXSTBC);
    
    /* RX STBC1..4 */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_RXSTBC_MASK);
    /* STA mode - enable it only if node TXSTBC is non-zero */
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_TXSTBC);
    val = MIN(val1, val2);
    /* XXX For now, use the 11n config flag */
    if ((ic->ic_htcaps & IEEE80211_HTCAP_RXSTBC_MASK) == 0)
        val = 0;
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_RXSTBC_MASK);
    
    /*
     * Finally - if RXSTBC is 0, then don't enable TXSTBC.
     * Strictly speaking a device can TXSTBC and not RXSTBC, but
     * it would be silly.
     */
    if (val == 0)
        new_vhtcap &= ~IEEE80211_VHTCAP_TXSTBC;
    
    /*
     * Some of these fields require other fields to exist.
     * So before using it, the parent field needs to be checked
     * otherwise the overridden value may be wrong.
     *
     * For example, if SU beamformee is set to 0, then BF STS
     * needs to be 0.
     */
    
    /* SU Beamformer capable */
    val1 = MS(own_vhtcap,
              IEEE80211_VHTCAP_SU_BEAMFORMER_CAPABLE);
    val2 = MS(peer_vhtcap,
              IEEE80211_VHTCAP_SU_BEAMFORMER_CAPABLE);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_SU_BEAMFORMER_CAPABLE);
    
    /* SU Beamformee capable */
    val1 = MS(own_vhtcap,
              IEEE80211_VHTCAP_SU_BEAMFORMEE_CAPABLE);
    val2 = MS(peer_vhtcap,
              IEEE80211_VHTCAP_SU_BEAMFORMEE_CAPABLE);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_SU_BEAMFORMEE_CAPABLE);
    
    /* Beamformee STS capability - only if SU beamformee capable */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_BEAMFORMEE_STS_MASK);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_BEAMFORMEE_STS_MASK);
    val = MIN(val1, val2);
    if ((new_vhtcap & IEEE80211_VHTCAP_SU_BEAMFORMEE_CAPABLE) == 0)
        val = 0;
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_BEAMFORMEE_STS_MASK);
    
    /* Sounding dimensions - only if SU beamformer capable */
    val1 = MS(own_vhtcap,
              IEEE80211_VHTCAP_SOUNDING_DIMENSIONS_MASK);
    val2 = MS(peer_vhtcap,
              IEEE80211_VHTCAP_SOUNDING_DIMENSIONS_MASK);
    val = MIN(val1, val2);
    if ((new_vhtcap & IEEE80211_VHTCAP_SU_BEAMFORMER_CAPABLE) == 0)
        val = 0;
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_SOUNDING_DIMENSIONS_MASK);
    
    /*
     * MU Beamformer capable - only if SU BFF capable, MU BFF capable
     * and STA (not AP)
     */
    val1 = MS(own_vhtcap,
              IEEE80211_VHTCAP_MU_BEAMFORMER_CAPABLE);
    val2 = MS(peer_vhtcap,
              IEEE80211_VHTCAP_MU_BEAMFORMER_CAPABLE);
    val = MIN(val1, val2);
    if ((new_vhtcap & IEEE80211_VHTCAP_SU_BEAMFORMER_CAPABLE) == 0)
        val = 0;
    /* Only enable for STA mode */
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_SU_BEAMFORMER_CAPABLE);
    
    /*
     * MU Beamformee capable - only if SU BFE capable, MU BFE capable
     * and AP (not STA)
     */
    /* Only enable for AP mode */
    val = 0;
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_SU_BEAMFORMEE_CAPABLE);
    
    /* VHT TXOP PS */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_VHT_TXOP_PS);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_VHT_TXOP_PS);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_VHT_TXOP_PS);
    
    /* HTC_VHT */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_HTC_VHT);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_HTC_VHT);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_HTC_VHT);
    
    /* A-MPDU length max */
    val1 = MS(own_vhtcap,
              IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK);
    val2 = MS(peer_vhtcap,
              IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK);
    val = MIN(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK);
    
    /*
     * Link adaptation is only valid if HTC-VHT capable is 1.
     * Otherwise, always set it to 0.
     */
    val1 = MS(own_vhtcap,
              IEEE80211_VHTCAP_VHT_LINK_ADAPTATION_VHT_MASK);
    val2 = MS(peer_vhtcap,
              IEEE80211_VHTCAP_VHT_LINK_ADAPTATION_VHT_MASK);
    val = MIN(val1, val2);
    if ((new_vhtcap & IEEE80211_VHTCAP_HTC_VHT) == 0)
        val = 0;
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_VHT_LINK_ADAPTATION_VHT_MASK);
    
    /*
     * The following two options are 0 if the pattern may change, 1 if it
     * does not change.  So, downgrade to the higher value.
     */
    
    /* RX antenna pattern */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_RX_ANTENNA_PATTERN);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_RX_ANTENNA_PATTERN);
    val = MAX(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_RX_ANTENNA_PATTERN);
    
    /* TX antenna pattern */
    val1 = MS(own_vhtcap, IEEE80211_VHTCAP_TX_ANTENNA_PATTERN);
    val2 = MS(peer_vhtcap, IEEE80211_VHTCAP_TX_ANTENNA_PATTERN);
    val = MAX(val1, val2);
    new_vhtcap |= SM(val, IEEE80211_VHTCAP_TX_ANTENNA_PATTERN);
    
    /* copy EXT_NSS_BW Support value or remove the capability */
    if (ic->ic_caps & IEEE80211_C_SUPPORTS_VHT_EXT_NSS_BW) {
        new_vhtcap |= IEEE80211_VHTCAP_EXT_NSS_BW_MASK;
    } else {
        tx_highest &= ~htole16(IEEE80211_VHT_EXT_NSS_BW_CAPABLE);
    }
    
#undef SM
#undef MS
    ni->ni_vhtcaps = new_vhtcap;
    
    /*
     * MCS set - again, we announce what we want to use
     * based on configuration, device capabilities and
     * already-learnt vhtcap/vhtinfo IE information.
     */

    /* MCS set - start with whatever the device supports */
    for (i = 0; i < 8; i++) {
        uint16_t own_rx, own_tx, peer_rx, peer_tx;
        
        own_rx = le16toh(ic->ic_vht_rx_mcs_map);
        own_rx = (own_rx >> i * 2) & IEEE80211_VHT_MCS_NOT_SUPPORTED;

        own_tx = le16toh(ic->ic_vht_tx_mcs_map);
        own_tx = (own_tx >> i * 2) & IEEE80211_VHT_MCS_NOT_SUPPORTED;

        peer_rx = le16toh(rx_mcs_map);
        peer_rx = (peer_rx >> i * 2) & IEEE80211_VHT_MCS_NOT_SUPPORTED;

        peer_tx = le16toh(tx_mcs_map);
        peer_tx = (peer_tx >> i * 2) & IEEE80211_VHT_MCS_NOT_SUPPORTED;

        if (peer_tx != IEEE80211_VHT_MCS_NOT_SUPPORTED) {
            if (own_rx == IEEE80211_VHT_MCS_NOT_SUPPORTED)
                peer_tx = IEEE80211_VHT_MCS_NOT_SUPPORTED;
            else if (own_rx < peer_tx)
                peer_tx = own_rx;
        }

        if (peer_rx != IEEE80211_VHT_MCS_NOT_SUPPORTED) {
            if (own_tx == IEEE80211_VHT_MCS_NOT_SUPPORTED)
                peer_rx = IEEE80211_VHT_MCS_NOT_SUPPORTED;
            else if (own_tx < peer_rx)
                peer_rx = own_tx;
        }

        rx_mcs_map &=
            ~cpu_to_le16(IEEE80211_VHT_MCS_NOT_SUPPORTED << i * 2);
        rx_mcs_map |= cpu_to_le16(peer_rx << i * 2);

        tx_mcs_map &=
            ~cpu_to_le16(IEEE80211_VHT_MCS_NOT_SUPPORTED << i * 2);
        tx_mcs_map |= cpu_to_le16(peer_tx << i * 2);
    }
    ni->ni_vht_mcsinfo.rx_mcs_map = rx_mcs_map;
    ni->ni_vht_mcsinfo.tx_mcs_map = tx_mcs_map;
    ni->ni_vht_mcsinfo.tx_highest = tx_highest;
    ni->ni_vht_mcsinfo.rx_highest = rx_highest;
    
    ni->ni_flags |= IEEE80211_NODE_VHTCAP;
}

#ifndef IEEE80211_STA_ONLY
/*
 * Handle nodes switching from 11ac into legacy modes.
 */
void
ieee80211_clear_vhtcaps(struct ieee80211_node *ni)
{
    ni->ni_vhtcaps = 0;
    memset(&ni->ni_vht_mcsinfo, 0, sizeof(ni->ni_vht_mcsinfo));
    
    ni->ni_flags &= ~(IEEE80211_NODE_VHT | IEEE80211_NODE_VHT_SGI80 |
                      IEEE80211_NODE_VHT_SGI160 | IEEE80211_NODE_VHTCAP);
    
}
#endif

int
ieee80211_setup_hecaps(struct ieee80211_node *ni, const uint8_t *data,
    uint8_t len)
{
    ni->ni_flags &= ~IEEE80211_NODE_HECAP;
    memset(&ni->ni_he_cap_elem, 0, sizeof(ni->ni_he_cap_elem));
    memset(&ni->ni_he_mcs_nss_supp, 0xff, sizeof(ni->ni_he_mcs_nss_supp));
    memset(ni->ni_ppe_thres, 0, sizeof(ni->ni_ppe_thres));
    if (len < sizeof(ni->ni_he_cap_elem))
        return 0;
    const struct ieee80211_he_cap_elem *cap =
        (const struct ieee80211_he_cap_elem *)data;
    unsigned mcs_size = ieee80211_he_mcs_nss_size(cap);
    unsigned fixed = sizeof(*cap) + mcs_size;
    if (len < fixed)
        return 0;
    unsigned ppe_size = 0;
    if (cap->phy_cap_info[6] & IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT) {
        if (len == fixed)
            return 0;
        ppe_size = ieee80211_he_ppe_size(data[fixed], cap->phy_cap_info);
        if (ppe_size > sizeof(ni->ni_ppe_thres) || len < fixed + ppe_size)
            return 0;
    }
    memcpy(&ni->ni_he_cap_elem, cap, sizeof(*cap));
    const uint8_t *mcs = data + sizeof(*cap);
    memcpy(&ni->ni_he_mcs_nss_supp.rx_mcs_80, mcs, 4);
    mcs += 4;
    if (cap->phy_cap_info[0] & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G) {
        memcpy(&ni->ni_he_mcs_nss_supp.rx_mcs_160, mcs, 4);
        mcs += 4;
    }
    if (cap->phy_cap_info[0] & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_80PLUS80_MHZ_IN_5G)
        memcpy(&ni->ni_he_mcs_nss_supp.rx_mcs_80p80, mcs, 4);
    memcpy(ni->ni_ppe_thres, data + fixed, ppe_size);
    ni->ni_flags |= IEEE80211_NODE_HECAP;
    return 1;
}

int
ieee80211_setup_heop(struct ieee80211_node *ni, const uint8_t *data, uint8_t len)
{
    ni->ni_flags &= ~IEEE80211_NODE_HEOP;
    ni->ni_he_oper_params = 0;
    ni->ni_he_oper_nss_set = 0xffff;
    memset(ni->ni_he_optional, 0, sizeof(ni->ni_he_optional));
    if (len < sizeof(struct ieee80211_he_operation))
        return 0;
    /* The size helper includes the extension ID; len excludes it. */
    unsigned size = ieee80211_he_oper_size(data) - 1;
    if (len < size)
        return 0;
    const struct ieee80211_he_operation *op =
        (const struct ieee80211_he_operation *)data;
    ni->ni_he_oper_params = le32toh(op->he_oper_params);
    ni->ni_he_oper_nss_set = le16toh(op->he_mcs_nss_set);
    memcpy(ni->ni_he_optional, op->optional, size - sizeof(*op));
    ni->ni_flags |= IEEE80211_NODE_HEOP;
    return 1;
}

int
ieee80211_setup_he_6ghz_capa(struct ieee80211_node *ni, const uint8_t *ie,
    size_t len)
{
    if (ie == NULL && ni->ni_ic != NULL && ni == ni->ni_ic->ic_bss &&
        ni->ni_ic->ic_state == IEEE80211_S_RUN)
        return (ni->ni_flags & IEEE80211_NODE_HE6CAP) != 0;
    ni->ni_flags &= ~IEEE80211_NODE_HE6CAP;
    ni->ni_he_6ghz_capa = 0;
    if (ie == NULL || len != 5 || ie[0] != IEEE80211_ELEMID_EXTENSION ||
        ie[1] != 3 || ie[2] != IEEE80211_ELEMID_EXT_HE_6GHZ_CAPA)
        return 0;
    ni->ni_he_6ghz_capa = LE_READ_2(ie + 3);
    ni->ni_flags |= IEEE80211_NODE_HE6CAP;
    return 1;
}

/*
 * Install received rate set information in the node's state block.
 */
int
ieee80211_setup_rates(struct ieee80211com *ic, struct ieee80211_node *ni,
                      const u_int8_t *rates, const u_int8_t *xrates, int flags)
{
    struct ieee80211_rateset *rs = &ni->ni_rates;
    
    memset(rs, 0, sizeof(*rs));
    rs->rs_nrates = rates[1];
    memcpy(rs->rs_rates, rates + 2, rs->rs_nrates);
    if (xrates != NULL) {
        u_int8_t nxrates;
        /*
         * Tack on 11g extended supported rate element.
         */
        nxrates = xrates[1];
        if (rs->rs_nrates + nxrates > IEEE80211_RATE_MAXSIZE) {
            nxrates = IEEE80211_RATE_MAXSIZE - rs->rs_nrates;
            DPRINTF(("extended rate set too large; "
                     "only using %u of %u rates\n",
                     nxrates, xrates[1]));
            ic->ic_stats.is_rx_rstoobig++;
        }
        memcpy(rs->rs_rates + rs->rs_nrates, xrates+2, nxrates);
        rs->rs_nrates += nxrates;
    }
    return ieee80211_fix_rate(ic, ni, flags);
}

void
ieee80211_node_trigger_addba_req(struct ieee80211_node *ni, int tid)
{
    if (ni->ni_tx_ba[tid].ba_state == IEEE80211_BA_INIT &&
        !timeout_pending(&ni->ni_addba_req_to[tid])) {
        timeout_add_sec(&ni->ni_addba_req_to[tid],
                        ni->ni_addba_req_intval[tid]);
    }
}

void
ieee80211_node_addba_request(struct ieee80211_node *ni, int tid)
{
    struct ieee80211com *ic = ni->ni_ic;
    uint16_t ssn = ni->ni_qos_txseqs[tid];
    
    ieee80211_addba_request(ic, ni, ssn, tid);
}

void
ieee80211_node_addba_request_ac_be_to(void *arg)
{
    struct ieee80211_node *ni = (struct ieee80211_node *)arg;
    ieee80211_node_addba_request(ni, EDCA_AC_BE);
}

void
ieee80211_node_addba_request_ac_bk_to(void *arg)
{
    struct ieee80211_node *ni = (struct ieee80211_node *)arg;
    ieee80211_node_addba_request(ni, EDCA_AC_BK);
}

void
ieee80211_node_addba_request_ac_vi_to(void *arg)
{
    struct ieee80211_node *ni = (struct ieee80211_node *)arg;
    ieee80211_node_addba_request(ni, EDCA_AC_VI);
}

void
ieee80211_node_addba_request_ac_vo_to(void *arg)
{
    struct ieee80211_node *ni = (struct ieee80211_node *)arg;
    ieee80211_node_addba_request(ni, EDCA_AC_VO);
}

#ifndef IEEE80211_STA_ONLY
/*
 * Check if the specified node supports ERP.
 */
int
ieee80211_iserp_sta(const struct ieee80211_node *ni)
{
    static const u_int8_t rates[] = { 2, 4, 11, 22, 12, 24, 48 };
    const struct ieee80211_rateset *rs = &ni->ni_rates;
    int i, j;
    
    /*
     * A STA supports ERP operation if it includes all the Clause 19
     * mandatory rates in its supported rate set.
     */
    for (i = 0; i < nitems(rates); i++) {
        for (j = 0; j < rs->rs_nrates; j++) {
            if ((rs->rs_rates[j] & IEEE80211_RATE_VAL) == rates[i])
                break;
        }
        if (j == rs->rs_nrates)
            return 0;
    }
    return 1;
}

/*
 * This function is called to notify the 802.1X PACP machine that a new
 * 802.1X port is enabled and must be authenticated. For 802.11, a port
 * becomes enabled whenever a STA successfully completes Open System
 * authentication with an AP.
 */
void
ieee80211_needs_auth(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    /*
     * XXX this could be done via the route socket of via a dedicated
     * EAP socket or another kernel->userland notification mechanism.
     * The notification should include the MAC address (ni_macaddr).
     */
}

/*
 * Handle an HT STA joining an HT network.
 */
void
ieee80211_node_join_ht(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    /* Update HT protection setting. */
    if ((ni->ni_flags & IEEE80211_NODE_HT) == 0) {
        uint16_t htop1 = ic->ic_bss->ni_htop1;
        htop1 &= ~IEEE80211_HTOP1_PROT_MASK;
        htop1 |= IEEE80211_HTPROT_NONHT_MIXED;
        ic->ic_bss->ni_htop1 = htop1;
        if (ic->ic_updateprot)
            ic->ic_updateprot(ic);
    }
}

/*
 * Handle a station joining an RSN network.
 */
void
ieee80211_node_join_rsn(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    DPRINTF(("station %s associated using proto %d akm 0x%x "
             "cipher 0x%x groupcipher 0x%x\n", ether_sprintf(ni->ni_macaddr),
             ni->ni_rsnprotos, ni->ni_rsnakms, ni->ni_rsnciphers,
             ni->ni_rsngroupcipher));
    
    ni->ni_rsn_state = RSNA_AUTHENTICATION;
    
    ni->ni_key_count = 0;
    ni->ni_port_valid = 0;
    ni->ni_flags &= ~IEEE80211_NODE_TXRXPROT;
    ni->ni_flags &= ~IEEE80211_NODE_RSN_NEW_PTK;
    ni->ni_replaycnt = -1;	/* XXX */
    ni->ni_rsn_retries = 0;
    ni->ni_rsncipher = (enum ieee80211_cipher)ni->ni_rsnciphers;
    
    ni->ni_rsn_state = RSNA_AUTHENTICATION_2;
    
    /* generate a new authenticator nonce (ANonce) */
    arc4random_buf(ni->ni_nonce, EAPOL_KEY_NONCE_LEN);
    
    if (!ieee80211_is_8021x_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
        memcpy(ni->ni_pmk, ic->ic_psk, IEEE80211_PMK_LEN);
        ni->ni_flags |= IEEE80211_NODE_PMK;
        (void)ieee80211_send_4way_msg1(ic, ni);
    } else if (ni->ni_flags & IEEE80211_NODE_PMK) {
        /* skip 802.1X auth if a cached PMK was found */
        (void)ieee80211_send_4way_msg1(ic, ni);
    } else {
        /* no cached PMK found, needs full 802.1X auth */
        ieee80211_needs_auth(ic, ni);
    }
}

void
ieee80211_count_longslotsta(void *arg, struct ieee80211_node *ni)
{
    int *longslotsta = (int *)arg;
    
    if (ni->ni_associd == 0 || ni->ni_state == IEEE80211_STA_COLLECT)
        return;
    
    if (!(ni->ni_capinfo & IEEE80211_CAPINFO_SHORT_SLOTTIME))
        (*longslotsta)++;
}

void
ieee80211_count_nonerpsta(void *arg, struct ieee80211_node *ni)
{
    int *nonerpsta = (int *)arg;
    
    if (ni->ni_associd == 0 || ni->ni_state == IEEE80211_STA_COLLECT)
        return;
    
    if (!ieee80211_iserp_sta(ni))
        (*nonerpsta)++;
}

void
ieee80211_count_pssta(void *arg, struct ieee80211_node *ni)
{
    int *pssta = (int *)arg;
    
    if (ni->ni_associd == 0 || ni->ni_state == IEEE80211_STA_COLLECT)
        return;
    
    if (ni->ni_pwrsave == IEEE80211_PS_DOZE)
        (*pssta)++;
}

void
ieee80211_count_rekeysta(void *arg, struct ieee80211_node *ni)
{
    int *rekeysta = (int *)arg;
    
    if (ni->ni_associd == 0 || ni->ni_state == IEEE80211_STA_COLLECT)
        return;
    
    if (ni->ni_flags & IEEE80211_NODE_REKEY)
        (*rekeysta)++;
}

/*
 * Handle a station joining an 11g network.
 */
void
ieee80211_node_join_11g(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    int longslotsta = 0, nonerpsta = 0;
    
    if (!(ni->ni_capinfo & IEEE80211_CAPINFO_SHORT_SLOTTIME)) {
        /*
         * Joining STA doesn't support short slot time.  We must
         * disable the use of short slot time for all other associated
         * STAs and give the driver a chance to reconfigure the
         * hardware.
         */
        ieee80211_iterate_nodes(ic,
                                ieee80211_count_longslotsta, &longslotsta);
        if (longslotsta == 1) {
            if (ic->ic_caps & IEEE80211_C_SHSLOT)
                ieee80211_set_shortslottime(ic, 0);
        }
        DPRINTF(("[%s] station needs long slot time, count %d\n",
                 ether_sprintf(ni->ni_macaddr), longslotsta));
    }
    
    if (!ieee80211_iserp_sta(ni)) {
        /*
         * Joining STA is non-ERP.
         */
        ieee80211_iterate_nodes(ic,
                                ieee80211_count_nonerpsta, &nonerpsta);
        DPRINTF(("[%s] station is non-ERP, %d non-ERP "
                 "stations associated\n", ether_sprintf(ni->ni_macaddr),
                 nonerpsta));
        /* must enable the use of protection */
        if (ic->ic_protmode != IEEE80211_PROT_NONE) {
            DPRINTF(("enable use of protection\n"));
            ic->ic_flags |= IEEE80211_F_USEPROT;
        }
        
        if (!(ni->ni_capinfo & IEEE80211_CAPINFO_SHORT_PREAMBLE))
            ic->ic_flags &= ~IEEE80211_F_SHPREAMBLE;
    } else
        ni->ni_flags |= IEEE80211_NODE_ERP;
}

void
ieee80211_node_join(struct ieee80211com *ic, struct ieee80211_node *ni,
                    int resp)
{
    int newassoc = (ni->ni_state != IEEE80211_STA_ASSOC);
    
    if (ni->ni_associd == 0) {
        u_int16_t aid;
        
        /*
         * It would be clever to search the bitmap
         * more efficiently, but this will do for now.
         */
        for (aid = 1; aid < ic->ic_max_aid; aid++) {
            if (!IEEE80211_AID_ISSET(aid,
                                     ic->ic_aid_bitmap))
                break;
        }
        if (aid >= ic->ic_max_aid) {
            IEEE80211_SEND_MGMT(ic, ni, resp,
                                IEEE80211_REASON_ASSOC_TOOMANY);
            ieee80211_node_leave(ic, ni);
            return;
        }
        ni->ni_associd = aid | 0xc000;
        IEEE80211_AID_SET(ni->ni_associd, ic->ic_aid_bitmap);
        if (ic->ic_curmode == IEEE80211_MODE_11G ||
            (ic->ic_curmode == IEEE80211_MODE_11N &&
             IEEE80211_IS_CHAN_2GHZ(ic->ic_bss->ni_chan)))
            ieee80211_node_join_11g(ic, ni);
    }
    
    DPRINTF(("station %s %s associated at aid %d\n",
             ether_sprintf(ni->ni_macaddr), newassoc ? "newly" : "already",
             ni->ni_associd & ~0xc000));
    
    ieee80211_ht_negotiate(ic, ni);
    if (ic->ic_flags & IEEE80211_F_HTON)
        ieee80211_node_join_ht(ic, ni);
    
    /* give driver a chance to setup state like ni_txrate */
    if (ic->ic_newassoc)
        (*ic->ic_newassoc)(ic, ni, newassoc);
    IEEE80211_SEND_MGMT(ic, ni, resp, IEEE80211_STATUS_SUCCESS);
    ieee80211_node_newstate(ni, IEEE80211_STA_ASSOC);
    
    if (!(ic->ic_flags & IEEE80211_F_RSNON)) {
        ni->ni_port_valid = 1;
        ni->ni_rsncipher = IEEE80211_CIPHER_USEGROUP;
    } else
        ieee80211_node_join_rsn(ic, ni);
    
#if NBRIDGE > 0
    /*
     * If the parent interface is a bridge port, learn
     * the node's address dynamically on this interface.
     */
    if (ic->ic_if.if_bridgeidx != 0)
        bridge_update(&ic->ic_if,
                      (struct ether_addr *)ni->ni_macaddr, 0);
#endif
}

/*
 * Handle a VHT STA leaving a VHT network.
 */
void
ieee80211_node_leave_vht(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    ieee80211_clear_vhtcaps(ni);
}

/*
 * Handle an HT STA leaving an HT network.
 */
void
ieee80211_node_leave_ht(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    struct ieee80211_rx_ba *ba;
    u_int8_t tid;
    int i;
    
    /* free all Block Ack records */
    ieee80211_ba_del(ni);
    ieee80211_ba_free(ni);
    for (tid = 0; tid < IEEE80211_NUM_TID; tid++) {
        ba = &ni->ni_rx_ba[tid];
        if (ba->ba_buf != NULL) {
            for (i = 0; i < IEEE80211_RX_BA_MAX_WINSZ; i++)
                mbuf_freem(ba->ba_buf[i].m);
            free(ba->ba_buf);
            ba->ba_buf = NULL;
        }
    }
    
    ieee80211_clear_htcaps(ni);
}

/*
 * Handle a station leaving an RSN network.
 */
void
ieee80211_node_leave_rsn(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    int rekeysta = 0;
    
    ni->ni_rsn_state = RSNA_DISCONNECTED;
    
    ni->ni_rsn_state = RSNA_INITIALIZE;
    if (ni->ni_flags & IEEE80211_NODE_REKEY) {
        ni->ni_flags &= ~IEEE80211_NODE_REKEY;
        ieee80211_iterate_nodes(ic,
                                ieee80211_count_rekeysta, &rekeysta);
        if (rekeysta == 0)
            ieee80211_setkeysdone(ic);
    }
    ni->ni_flags &= ~IEEE80211_NODE_PMK;
    ni->ni_rsn_gstate = RSNA_IDLE;
    ni->ni_flags &= ~IEEE80211_NODE_PMKID;
    ni->ni_flags &= ~(IEEE80211_NODE_MFP | IEEE80211_NODE_RXMGMTPROT |
        IEEE80211_NODE_TXMGMTPROT);
    explicit_bzero(ni->ni_pmkid, sizeof(ni->ni_pmkid));
    ni->ni_rsnxecaps = 0;
    ni->ni_sae_pk_excl = 0;
    explicit_bzero(ni->ni_rsnxe, sizeof(ni->ni_rsnxe));
    ni->ni_rsnxe_len = 0;
    explicit_bzero(&ni->ni_sae, sizeof(ni->ni_sae));
    explicit_bzero(&ni->ni_owe, sizeof(ni->ni_owe));
    if (ni == ic->ic_bss) {
        explicit_bzero(ic->ic_sae_pwe, sizeof(ic->ic_sae_pwe));
        ic->ic_sae_pwe_valid = 0;
        ic->ic_xflags &= ~IEEE80211_F_SAE_PWE;
    }
    
    timeout_del(&ni->ni_eapol_to);
    timeout_del(&ni->ni_sa_query_to);
    
    ni->ni_rsn_retries = 0;
    ni->ni_flags &= ~IEEE80211_NODE_TXRXPROT;
    ni->ni_port_valid = 0;
    (*ic->ic_delete_key)(ic, ni, &ni->ni_pairwise_key);
}

/*
 * Handle a station leaving an 11g network.
 */
void
ieee80211_node_leave_11g(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    int longslotsta = 0, nonerpsta = 0;
    
    if (!(ni->ni_capinfo & IEEE80211_CAPINFO_SHORT_SLOTTIME)) {
        /* leaving STA did not support short slot time */
        ieee80211_iterate_nodes(ic,
                                ieee80211_count_longslotsta, &longslotsta);
        if (longslotsta == 1) {
            /*
             * All associated STAs now support short slot time, so
             * enable this feature and give the driver a chance to
             * reconfigure the hardware. Notice that IBSS always
             * use a long slot time.
             */
            if ((ic->ic_caps & IEEE80211_C_SHSLOT) &&
                ic->ic_opmode != IEEE80211_M_IBSS)
                ieee80211_set_shortslottime(ic, 1);
        }
        DPRINTF(("[%s] long slot time station leaves, count %d\n",
                 ether_sprintf(ni->ni_macaddr), longslotsta));
    }
    
    if (!(ni->ni_flags & IEEE80211_NODE_ERP)) {
        /* leaving STA was non-ERP */
        ieee80211_iterate_nodes(ic,
                                ieee80211_count_nonerpsta, &nonerpsta);
        if (nonerpsta == 1) {
            /*
             * All associated STAs are now ERP capable, disable use
             * of protection and re-enable short preamble support.
             */
            ic->ic_flags &= ~IEEE80211_F_USEPROT;
            if (ic->ic_caps & IEEE80211_C_SHPREAMBLE)
                ic->ic_flags |= IEEE80211_F_SHPREAMBLE;
        }
        DPRINTF(("[%s] non-ERP station leaves, count %d\n",
                 ether_sprintf(ni->ni_macaddr), nonerpsta));
    }
}

/*
 * Handle bookkeeping for station deauthentication/disassociation
 * when operating as an ap.
 */
void
ieee80211_node_leave(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    if (ic->ic_opmode != IEEE80211_M_HOSTAP)
        panic("not in ap mode, mode %u", ic->ic_opmode);
    
    if (ni->ni_state == IEEE80211_STA_COLLECT)
        return;
    /*
     * If node wasn't previously associated all we need to do is
     * reclaim the reference.
     */
    if (ni->ni_associd == 0) {
        ieee80211_node_newstate(ni, IEEE80211_STA_COLLECT);
        return;
    }
    
    if (ni->ni_pwrsave == IEEE80211_PS_DOZE)
        ni->ni_pwrsave = IEEE80211_PS_AWAKE;
    
    if (mq_purge(&ni->ni_savedq) > 0) {
        if (ic->ic_set_tim != NULL)
            (*ic->ic_set_tim)(ic, ni->ni_associd, 0);
    }
    
    if (ic->ic_flags & IEEE80211_F_RSNON)
        ieee80211_node_leave_rsn(ic, ni);
    
    if (ic->ic_curmode == IEEE80211_MODE_11G ||
        (ic->ic_curmode == IEEE80211_MODE_11N &&
         IEEE80211_IS_CHAN_2GHZ(ic->ic_bss->ni_chan)))
        ieee80211_node_leave_11g(ic, ni);
    
    if (ni->ni_flags & IEEE80211_NODE_HT)
        ieee80211_node_leave_ht(ic, ni);
    
    if (ni->ni_flags & IEEE80211_NODE_VHT)
        ieee80211_node_leave_vht(ic, ni);

    if (ic->ic_node_leave != NULL)
        (*ic->ic_node_leave)(ic, ni);
    
    ieee80211_node_newstate(ni, IEEE80211_STA_COLLECT);
    
#if NBRIDGE > 0
    /*
     * If the parent interface is a bridge port, delete
     * any dynamically learned address for this node.
     */
    if (ic->ic_if.if_bridgeidx != 0)
        bridge_update(&ic->ic_if,
                      (struct ether_addr *)ni->ni_macaddr, 1);
#endif
}

static int
ieee80211_do_slow_print(struct ieee80211com *ic, int *did_print)
{
    static const struct timeval merge_print_intvl = {
        .tv_sec = 1, .tv_usec = 0
    };
    if ((ic->ic_if.if_flags & IFF_LINK0) == 0)
        return 0;
    if (!*did_print && (ic->ic_if.if_flags & IFF_DEBUG) == 0 &&
        !ratecheck(&ic->ic_last_merge_print, &merge_print_intvl))
        return 0;
    
    *did_print = 1;
    return 1;
}

/* ieee80211_ibss_merge helps merge 802.11 ad hoc networks.  The
 * convention, set by the Wireless Ethernet Compatibility Alliance
 * (WECA), is that an 802.11 station will change its BSSID to match
 * the "oldest" 802.11 ad hoc network, on the same channel, that
 * has the station's desired SSID.  The "oldest" 802.11 network
 * sends beacons with the greatest TSF timestamp.
 *
 * Return ENETRESET if the BSSID changed, 0 otherwise.
 *
 * XXX Perhaps we should compensate for the time that elapses
 * between the MAC receiving the beacon and the host processing it
 * in ieee80211_ibss_merge.
 */
int
ieee80211_ibss_merge(struct ieee80211com *ic, struct ieee80211_node *ni,
                     u_int64_t local_tsft)
{
    u_int64_t beacon_tsft;
    int did_print = 0, sign;
    union {
        u_int64_t	word;
        u_int8_t	tstamp[8];
    } u;
    
    /* ensure alignment */
    (void)memcpy(&u, &ni->ni_tstamp[0], sizeof(u));
    beacon_tsft = letoh64(u.word);
    
    /* we are faster, let the other guy catch up */
    if (beacon_tsft < local_tsft)
        sign = -1;
    else
        sign = 1;
    
    if (IEEE80211_ADDR_EQ(ni->ni_bssid, ic->ic_bss->ni_bssid)) {
        if (!ieee80211_do_slow_print(ic, &did_print))
            return 0;
        XYLog("%s: tsft offset %s%llu\n", ic->ic_if.if_xname,
              (sign < 0) ? "-" : "",
              (sign < 0)
              ? (local_tsft - beacon_tsft)
              : (beacon_tsft - local_tsft));
        return 0;
    }
    
    if (sign < 0)
        return 0;
    
    if (ieee80211_match_bss(ic, ni, 0) != 0)
        return 0;
    
    if (ieee80211_do_slow_print(ic, &did_print)) {
        XYLog("%s: ieee80211_ibss_merge: bssid mismatch %s\n",
              ic->ic_if.if_xname, ether_sprintf(ni->ni_bssid));
        XYLog("%s: my tsft %llu beacon tsft %llu\n",
              ic->ic_if.if_xname, local_tsft, beacon_tsft);
        XYLog("%s: sync TSF with %s\n",
              ic->ic_if.if_xname, ether_sprintf(ni->ni_macaddr));
    }
    
    ic->ic_flags &= ~IEEE80211_F_SIBSS;
    
    /* negotiate rates with new IBSS */
    ieee80211_fix_rate(ic, ni, IEEE80211_F_DOFRATE |
                       IEEE80211_F_DONEGO | IEEE80211_F_DODEL);
    if (ni->ni_rates.rs_nrates == 0) {
        if (ieee80211_do_slow_print(ic, &did_print)) {
            XYLog("%s: rates mismatch, BSSID %s\n",
                  ic->ic_if.if_xname, ether_sprintf(ni->ni_bssid));
        }
        return 0;
    }
    
    if (ieee80211_do_slow_print(ic, &did_print)) {
        XYLog("%s: sync BSSID %s -> ",
              ic->ic_if.if_xname, ether_sprintf(ic->ic_bss->ni_bssid));
        XYLog("%s ", ether_sprintf(ni->ni_bssid));
        XYLog("(from %s)\n", ether_sprintf(ni->ni_macaddr));
    }
    
    ieee80211_node_newstate(ni, IEEE80211_STA_BSS);
    (*ic->ic_node_copy)(ic, ic->ic_bss, ni);
    
    return ENETRESET;
}

void
ieee80211_set_tim(struct ieee80211com *ic, int aid, int set)
{
    if (set)
        setbit(ic->ic_tim_bitmap, aid & ~0xc000);
    else
        clrbit(ic->ic_tim_bitmap, aid & ~0xc000);
}

/*
 * This function shall be called by drivers immediately after every DTIM.
 * Transmit all group addressed MSDUs buffered at the AP.
 */
void
ieee80211_notify_dtim(struct ieee80211com *ic)
{
    /* NB: group addressed MSDUs are buffered in ic_bss */
    struct ieee80211_node *ni = ic->ic_bss;
    struct _ifnet *ifp = &ic->ic_if;
    struct ieee80211_frame *wh;
    mbuf_t m;
    
    _KASSERT(ic->ic_opmode == IEEE80211_M_HOSTAP);
    
    while ((m = mq_dequeue(&ni->ni_savedq)) != NULL) {
        if (!mq_empty(&ni->ni_savedq)) {
            /* more queued frames, set the more data bit */
            wh = mtod(m, struct ieee80211_frame *);
            wh->i_fc[1] |= IEEE80211_FC1_MORE_DATA;
        }
        mq_enqueue(&ic->ic_pwrsaveq, m);
        (*ifp->if_start)(ifp);
    }
    /* XXX assumes everything has been sent */
    ic->ic_tim_mcast_pending = 0;
}
#endif	/* IEEE80211_STA_ONLY */

/*
 * Compare nodes in the tree by lladdr
 */
int
ieee80211_node_cmp(const struct ieee80211_node *b1,
                   const struct ieee80211_node *b2)
{
    return (memcmp(b1->ni_macaddr, b2->ni_macaddr, IEEE80211_ADDR_LEN));
}

/*
 * Compare nodes in the tree by essid
 */
int
ieee80211_ess_cmp(const struct ieee80211_ess_rbt *b1,
                  const struct ieee80211_ess_rbt *b2)
{
    return (memcmp(b1->essid, b2->essid, IEEE80211_NWID_LEN));
}

/*
 * Generate red-black tree function logic
 */
RB_GENERATE(ieee80211_tree, ieee80211_node, ni_node, ieee80211_node_cmp);
RB_GENERATE(ieee80211_ess_tree, ieee80211_ess_rbt, ess_rbt, ieee80211_ess_cmp);
