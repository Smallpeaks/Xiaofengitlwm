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
/*	$OpenBSD: ieee80211_proto.c,v 1.95 2019/09/02 12:54:21 stsp Exp $	*/
/*	$NetBSD: ieee80211_proto.c,v 1.8 2004/04/30 23:58:20 dyoung Exp $	*/

/*-
 * Copyright (c) 2001 Atsushi Onoe
 * Copyright (c) 2002, 2003 Sam Leffler, Errno Consulting
 * Copyright (c) 2008, 2009 Damien Bergamini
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

/*
 * IEEE 802.11 protocol support.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/kernel.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/sysctl.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/if_llc.h>
#include <net/route.h>

#include <netinet/in.h>
#include <netinet/if_ether.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_priv.h>

const char * const ieee80211_mgt_subtype_name[] = {
	"assoc_req",	"assoc_resp",	"reassoc_req",	"reassoc_resp",
	"probe_req",	"probe_resp",	"reserved#6",	"reserved#7",
	"beacon",	"atim",		"disassoc",	"auth",
	"deauth",	"action",	"action_noack",	"reserved#15"
};
const char * const ieee80211_state_name[IEEE80211_S_MAX] = {
	"INIT",		/* IEEE80211_S_INIT */
	"SCAN",		/* IEEE80211_S_SCAN */
	"AUTH",		/* IEEE80211_S_AUTH */
	"ASSOC",	/* IEEE80211_S_ASSOC */
	"RUN"		/* IEEE80211_S_RUN */
};
const char * const ieee80211_phymode_name[] = {
	"auto",		/* IEEE80211_MODE_AUTO */
	"11a",		/* IEEE80211_MODE_11A */
	"11b",		/* IEEE80211_MODE_11B */
	"11g",		/* IEEE80211_MODE_11G */
	"11n",		/* IEEE80211_MODE_11N */
    "11ac",     /* IEEE80211_MODE_11AC */
    "11ax",     /* IEEE80211_MODE_11AX */
};

void ieee80211_set_beacon_miss_threshold(struct ieee80211com *);
int ieee80211_newstate(struct ieee80211com *, enum ieee80211_state, int);

void
ieee80211_proto_attach(struct _ifnet *ifp)
{
	struct ieee80211com *ic = (struct ieee80211com *)ifp;

	mq_init(&ic->ic_mgtq, IFQ_MAXLEN, IPL_NET);
	mq_init(&ic->ic_pwrsaveq, IFQ_MAXLEN, IPL_NET);

	ifp->if_hdrlen = sizeof(struct ieee80211_frame);

	ic->ic_rtsthreshold = IEEE80211_RTS_MAX;
	ic->ic_fragthreshold = 2346;		/* XXX not used yet */
	ic->ic_fixed_rate = -1;			/* no fixed rate */
	ic->ic_fixed_mcs = -1;			/* no fixed mcs */
	ic->ic_protmode = IEEE80211_PROT_CTSONLY;

	/* protocol state change handler */
	ic->ic_newstate = ieee80211_newstate;

	/* initialize management frame handlers */
	ic->ic_recv_mgmt = ieee80211_recv_mgmt;
	ic->ic_send_mgmt = ieee80211_send_mgmt;
}

void
ieee80211_proto_detach(struct _ifnet *ifp)
{
    XYLog("%s\n", __FUNCTION__);
	struct ieee80211com *ic = (struct ieee80211com *)ifp;

#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    ieee80211_ttlm_reset(ic);
#endif
	mq_purge(&ic->ic_mgtq);
	mq_purge(&ic->ic_pwrsaveq);
}

void
ieee80211_print_essid(const u_int8_t *essid, int len)
{
	XYLog("%.*s\n", len, (const char *)essid);
}

#ifdef IEEE80211_DEBUG
void
ieee80211_dump_pkt(const u_int8_t *buf, int len, int rate, int rssi)
{
	struct ieee80211_frame *wh;
	int i;

	wh = (struct ieee80211_frame *)buf;
	switch (wh->i_fc[1] & IEEE80211_FC1_DIR_MASK) {
	case IEEE80211_FC1_DIR_NODS:
		XYLog("NODS %s", ether_sprintf(wh->i_addr2));
		XYLog("->%s", ether_sprintf(wh->i_addr1));
		XYLog("(%s)", ether_sprintf(wh->i_addr3));
		break;
	case IEEE80211_FC1_DIR_TODS:
		XYLog("TODS %s", ether_sprintf(wh->i_addr2));
		XYLog("->%s", ether_sprintf(wh->i_addr3));
		XYLog("(%s)", ether_sprintf(wh->i_addr1));
		break;
	case IEEE80211_FC1_DIR_FROMDS:
		XYLog("FRDS %s", ether_sprintf(wh->i_addr3));
		XYLog("->%s", ether_sprintf(wh->i_addr1));
		XYLog("(%s)", ether_sprintf(wh->i_addr2));
		break;
	case IEEE80211_FC1_DIR_DSTODS:
		XYLog("DSDS %s", ether_sprintf((u_int8_t *)&wh[1]));
		XYLog("->%s", ether_sprintf(wh->i_addr3));
		XYLog("(%s", ether_sprintf(wh->i_addr2));
		XYLog("->%s)", ether_sprintf(wh->i_addr1));
		break;
	}
	switch (wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) {
	case IEEE80211_FC0_TYPE_DATA:
		XYLog(" data");
		break;
	case IEEE80211_FC0_TYPE_MGT:
		XYLog(" %s", ieee80211_mgt_subtype_name[
		    (wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK)
		    >> IEEE80211_FC0_SUBTYPE_SHIFT]);
		break;
	default:
		XYLog(" type#%d", wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK);
		break;
	}
	if (wh->i_fc[1] & IEEE80211_FC1_WEP)
		XYLog(" WEP");
	if (rate >= 0)
		XYLog(" %d%sM", rate / 2, (rate & 1) ? ".5" : "");
	if (rssi >= 0)
		XYLog(" +%d", rssi);
	XYLog("\n");
	if (len > 0) {
		for (i = 0; i < len; i++) {
			if ((i & 1) == 0)
				XYLog(" ");
			XYLog("%02x", buf[i]);
		}
		XYLog("\n");
	}
}
#endif

int
ieee80211_fix_rate(struct ieee80211com *ic, struct ieee80211_node *ni,
    int flags)
{
#define	RV(v)	((v) & IEEE80211_RATE_VAL)
	int i, j, ignore, error;
	int okrate, badrate, fixedrate;
	const struct ieee80211_rateset *srs;
	struct ieee80211_rateset *nrs;
	u_int8_t r;

	/*
	 * If the fixed rate check was requested but no fixed rate has been
	 * defined then just remove the check.
	 */
	if ((flags & IEEE80211_F_DOFRATE) && ic->ic_fixed_rate == -1)
		flags &= ~IEEE80211_F_DOFRATE;

	error = 0;
	okrate = badrate = fixedrate = 0;
	srs = &ic->ic_sup_rates[ieee80211_chan2mode(ic, ni->ni_chan)];
	nrs = &ni->ni_rates;
	for (i = 0; i < nrs->rs_nrates; ) {
		ignore = 0;
		if (flags & IEEE80211_F_DOSORT) {
			/*
			 * Sort rates.
			 */
			for (j = i + 1; j < nrs->rs_nrates; j++) {
				if (RV(nrs->rs_rates[i]) >
				    RV(nrs->rs_rates[j])) {
					r = nrs->rs_rates[i];
					nrs->rs_rates[i] = nrs->rs_rates[j];
					nrs->rs_rates[j] = r;
				}
			}
		}
		r = nrs->rs_rates[i] & IEEE80211_RATE_VAL;
		badrate = r;
		if (flags & IEEE80211_F_DOFRATE) {
			/*
			 * Check fixed rate is included.
			 */
			if (r == RV(srs->rs_rates[ic->ic_fixed_rate]))
				fixedrate = r;
		}
		if (flags & IEEE80211_F_DONEGO) {
			/*
			 * Check against supported rates.
			 */
			for (j = 0; j < srs->rs_nrates; j++) {
				if (r == RV(srs->rs_rates[j])) {
					/*
					 * Overwrite with the supported rate
					 * value so any basic rate bit is set.
					 * This insures that response we send
					 * to stations have the necessary basic
					 * rate bit set.
					 */
					nrs->rs_rates[i] = srs->rs_rates[j];
					break;
				}
			}
			if (j == srs->rs_nrates) {
				/*
				 * A rate in the node's rate set is not
				 * supported.  If this is a basic rate and we
				 * are operating as an AP then this is an error.
				 * Otherwise we just discard/ignore the rate.
				 * Note that this is important for 11b stations
				 * when they want to associate with an 11g AP.
				 */
#ifndef IEEE80211_STA_ONLY
				if (ic->ic_opmode == IEEE80211_M_HOSTAP &&
				    (nrs->rs_rates[i] & IEEE80211_RATE_BASIC))
					error++;
#endif
				ignore++;
			}
		}
		if (flags & IEEE80211_F_DODEL) {
			/*
			 * Delete unacceptable rates.
			 */
			if (ignore) {
				nrs->rs_nrates--;
				for (j = i; j < nrs->rs_nrates; j++)
					nrs->rs_rates[j] = nrs->rs_rates[j + 1];
				nrs->rs_rates[j] = 0;
				continue;
			}
		}
		if (!ignore)
			okrate = nrs->rs_rates[i];
		i++;
	}
	if (okrate == 0 || error != 0 ||
	    ((flags & IEEE80211_F_DOFRATE) && fixedrate == 0))
		return badrate | IEEE80211_RATE_BASIC;
	else
		return RV(okrate);
#undef RV
}

/*
 * Reset 11g-related state.
 */
void
ieee80211_reset_erp(struct ieee80211com *ic)
{
	ic->ic_flags &= ~IEEE80211_F_USEPROT;

	ieee80211_set_shortslottime(ic,
	    ic->ic_curmode == IEEE80211_MODE_11A ||
	    (ic->ic_curmode == IEEE80211_MODE_11N &&
	    IEEE80211_IS_CHAN_5GHZ(ic->ic_ibss_chan))
#ifndef IEEE80211_STA_ONLY
	    ||
	    ((ic->ic_curmode == IEEE80211_MODE_11G ||
	    (ic->ic_curmode == IEEE80211_MODE_11N &&
	    IEEE80211_IS_CHAN_2GHZ(ic->ic_ibss_chan))) &&
	     ic->ic_opmode == IEEE80211_M_HOSTAP &&
	     (ic->ic_caps & IEEE80211_C_SHSLOT))
#endif
	);

	if (ic->ic_curmode == IEEE80211_MODE_11A ||
	    (ic->ic_curmode == IEEE80211_MODE_11N &&
	    IEEE80211_IS_CHAN_5GHZ(ic->ic_ibss_chan)) ||
	    (ic->ic_caps & IEEE80211_C_SHPREAMBLE))
		ic->ic_flags |= IEEE80211_F_SHPREAMBLE;
	else
		ic->ic_flags &= ~IEEE80211_F_SHPREAMBLE;
}

/*
 * Set the short slot time state and notify the driver.
 */
void
ieee80211_set_shortslottime(struct ieee80211com *ic, int on)
{
	if (on)
		ic->ic_flags |= IEEE80211_F_SHSLOT;
	else
		ic->ic_flags &= ~IEEE80211_F_SHSLOT;

	/* notify the driver */
	if (ic->ic_updateslot != NULL)
		ic->ic_updateslot(ic);
}

/*
 * This function is called by the 802.1X PACP machine (via an ioctl) when
 * the transmit key machine (4-Way Handshake for 802.11) should run.
 */
int
ieee80211_keyrun(struct ieee80211com *ic, u_int8_t *macaddr)
{
    XYLog("%s\n", __FUNCTION__);
	struct ieee80211_node *ni = ic->ic_bss;
#ifndef IEEE80211_STA_ONLY
	struct ieee80211_pmk *pmk;
#endif

	/* STA must be associated or AP must be ready */
	if (ic->ic_state != IEEE80211_S_RUN ||
	    !(ic->ic_flags & IEEE80211_F_RSNON))
		return ENETDOWN;

	ni->ni_rsn_supp_state = RSNA_SUPP_PTKSTART;
#ifndef IEEE80211_STA_ONLY
	if (ic->ic_opmode == IEEE80211_M_STA)
#endif
		return 0;	/* supplicant only, do nothing */

#ifndef IEEE80211_STA_ONLY
	/* find the STA with which we must start the key exchange */
	if ((ni = ieee80211_find_node(ic, macaddr)) == NULL) {
		DPRINTF(("no node found for %s\n", ether_sprintf(macaddr)));
		return EINVAL;
	}
	/* check that the STA is in the correct state */
	if (ni->ni_state != IEEE80211_STA_ASSOC ||
	    ni->ni_rsn_state != RSNA_AUTHENTICATION_2) {
		DPRINTF(("unexpected in state %d\n", ni->ni_rsn_state));
		return EINVAL;
	}
	ni->ni_rsn_state = RSNA_INITPMK;

	/* make sure a PMK is available for this STA, otherwise deauth it */
	if ((pmk = ieee80211_pmksa_find(ic, ni, NULL)) == NULL) {
		DPRINTF(("no PMK available for %s\n", ether_sprintf(macaddr)));
		IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH,
		    IEEE80211_REASON_AUTH_LEAVE);
		ieee80211_node_leave(ic, ni);
		return EINVAL;
	}
	memcpy(ni->ni_pmk, pmk->pmk_key, IEEE80211_PMK_LEN);
	memcpy(ni->ni_pmkid, pmk->pmk_pmkid, IEEE80211_PMKID_LEN);
	ni->ni_flags |= IEEE80211_NODE_PMK;

	/* initiate key exchange (4-Way Handshake) with STA */
	return ieee80211_send_4way_msg1(ic, ni);
#endif	/* IEEE80211_STA_ONLY */
}

#ifndef IEEE80211_STA_ONLY
/*
 * Initiate a group key handshake with a node.
 */
static void
ieee80211_node_gtk_rekey(void *arg, struct ieee80211_node *ni)
{
	struct ieee80211com *ic = (struct ieee80211com *)arg;

	if (ni->ni_state != IEEE80211_STA_ASSOC ||
	    ni->ni_rsn_gstate != RSNA_IDLE)
		return;

	/* initiate a group key handshake with STA */
	ni->ni_flags |= IEEE80211_NODE_REKEY;
	if (ieee80211_send_group_msg1(ic, ni) != 0)
		ni->ni_flags &= ~IEEE80211_NODE_REKEY;
}

/*
 * This function is called in HostAP mode when the group key needs to be
 * changed.
 */
void
ieee80211_setkeys(struct ieee80211com *ic)
{
	struct ieee80211_key *k;
	u_int8_t kid;
    int rekeysta = 0;

	/* Swap(GM, GN) */
	kid = (ic->ic_def_txkey == 1) ? 2 : 1;
	k = &ic->ic_nw_keys[kid];
	memset(k, 0, sizeof(*k));
	k->k_id = kid;
	k->k_cipher = ic->ic_bss->ni_rsngroupcipher;
	k->k_flags = IEEE80211_KEY_GROUP | IEEE80211_KEY_TX;
	k->k_len = ieee80211_cipher_keylen(k->k_cipher);
	arc4random_buf(k->k_key, k->k_len);

	if (ic->ic_caps & IEEE80211_C_MFP) {
		/* Swap(GM_igtk, GN_igtk) */
		kid = (ic->ic_igtk_kid == 4) ? 5 : 4;
		k = &ic->ic_nw_keys[kid];
		memset(k, 0, sizeof(*k));
		k->k_id = kid;
		k->k_cipher = ic->ic_bss->ni_rsngroupmgmtcipher;
		k->k_flags = IEEE80211_KEY_IGTK | IEEE80211_KEY_TX;
		k->k_len = ieee80211_cipher_keylen(k->k_cipher);
		arc4random_buf(k->k_key, k->k_len);
	}

	ieee80211_iterate_nodes(ic, ieee80211_node_gtk_rekey, ic);
    ieee80211_iterate_nodes(ic, ieee80211_count_rekeysta, &rekeysta);
    if (rekeysta == 0)
        ieee80211_setkeysdone(ic);
}

/*
 * The group key handshake has been completed with all associated stations.
 */
void
ieee80211_setkeysdone(struct ieee80211com *ic)
{
	u_int8_t kid;

	/* install GTK */
	kid = (ic->ic_def_txkey == 1) ? 2 : 1;
    switch ((*ic->ic_set_key)(ic, ic->ic_bss, &ic->ic_nw_keys[kid])) {
        case 0:
        case EBUSY:
            ic->ic_def_txkey = kid;
            break;
        default:
            break;
    }

	if (ic->ic_caps & IEEE80211_C_MFP) {
		/* install IGTK */
		kid = (ic->ic_igtk_kid == 4) ? 5 : 4;
        switch ((*ic->ic_set_key)(ic, ic->ic_bss, &ic->ic_nw_keys[kid])) {
            case 0:
            case EBUSY:
                ic->ic_igtk_kid = kid;
                break;
            default:
                break;
        }
	}
}

/*
 * Group key lifetime has expired, update it.
 */
void
ieee80211_gtk_rekey_timeout(void *arg)
{
	struct ieee80211com *ic = (struct ieee80211com *)arg;
	int s;

	s = splnet();
	ieee80211_setkeys(ic);
	splx(s);

	/* re-schedule a GTK rekeying after 3600s */
	timeout_add_sec(&ic->ic_rsn_timeout, 3600);
}

void
ieee80211_sa_query_timeout(void *arg)
{
	struct ieee80211_node *ni = (struct ieee80211_node *)arg;
	struct ieee80211com *ic = ni->ni_ic;
	int s;

	s = splnet();
	if (++ni->ni_sa_query_count >= 3) {
		ni->ni_flags &= ~IEEE80211_NODE_SA_QUERY;
		ni->ni_flags |= IEEE80211_NODE_SA_QUERY_FAILED;
	} else	/* retry SA Query Request */
		ieee80211_sa_query_request(ic, ni);
	splx(s);
}

/*
 * Request that a SA Query Request frame be sent to a specified peer STA
 * to which the STA is associated.
 */
void
ieee80211_sa_query_request(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	/* MLME-SAQuery.request */

	if (!(ni->ni_flags & IEEE80211_NODE_SA_QUERY)) {
		ni->ni_flags |= IEEE80211_NODE_SA_QUERY;
		ni->ni_flags &= ~IEEE80211_NODE_SA_QUERY_FAILED;
		ni->ni_sa_query_count = 0;
	}
	/* generate new Transaction Identifier */
	ni->ni_sa_query_trid++;

	/* send SA Query Request */
	IEEE80211_SEND_ACTION(ic, ni, IEEE80211_CATEG_SA_QUERY,
	    IEEE80211_ACTION_SA_QUERY_REQ, 0);
	timeout_add_msec(&ni->ni_sa_query_to, 10);
}
#endif	/* IEEE80211_STA_ONLY */

void
ieee80211_ht_negotiate_chw(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    int ht_param;

    if (!ni || !ni->ni_chan)
        return;
    
    ni->ni_chw = IEEE80211_CHAN_WIDTH_20;
    ni->ni_chan->ic_center_freq1 = ni->ni_chan->ic_freq;

    if (((ic->ic_htcaps & IEEE80211_HTCAP_40INTOLERANT) || (ni->ni_htcaps & IEEE80211_HTCAP_40INTOLERANT) || (ic->ic_userflags & IEEE80211_F_NOHT40))
        && IEEE80211_IS_CHAN_2GHZ(ni->ni_chan)) {
        ni->ni_chw = IEEE80211_CHAN_WIDTH_20;
    } else if ((ni->ni_htcaps & IEEE80211_HTCAP_CBW20_40) && IEEE80211_IS_CHAN_HT40(ni->ni_chan) && (ic->ic_htcaps & IEEE80211_HTCAP_CBW20_40)) {
        ht_param = ni->ni_htop0 & IEEE80211_HTOP0_SCO_MASK;
        if ((ht_param == IEEE80211_HTOP0_SCO_SCA) ||
            (ht_param == IEEE80211_HTOP0_SCO_SCB))
            ni->ni_chw = IEEE80211_CHAN_WIDTH_40;
    }
    
    if (ni->ni_chw == IEEE80211_CHAN_WIDTH_40) {
        if ((ni->ni_htop0 & IEEE80211_HTOP0_SCO_MASK) == IEEE80211_HTOP0_SCO_SCA)
            ni->ni_chan->ic_center_freq1 = ni->ni_chan->ic_freq + 10;
        else
            ni->ni_chan->ic_center_freq1 = ni->ni_chan->ic_freq - 10;
    }
}

void
ieee80211_ht_negotiate(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	int i;

	ni->ni_flags &= ~(IEEE80211_NODE_HT | IEEE80211_NODE_HT_SGI20 |
	    IEEE80211_NODE_HT_SGI40);
    ni->ni_chw = IEEE80211_CHAN_WIDTH_20;
    ni->ni_chan->ic_center_freq1 = ni->ni_chan->ic_freq;

	/* Check if we support HT. */
	if ((ic->ic_modecaps & (1 << IEEE80211_MODE_11N)) == 0)
		return;

	/* Check if HT support has been explicitly disabled. */
	if ((ic->ic_flags & IEEE80211_F_HTON) == 0)
		return;

	/*
	 * Check if the peer supports HT.
	 * Require at least one of the mandatory MCS.
	 * MCS 0-7 are mandatory but some APs have particular MCS disabled.
	 */
	if (!ieee80211_node_supports_ht(ni)) {
		ic->ic_stats.is_ht_nego_no_mandatory_mcs++;
		return;
	}

	if (ic->ic_opmode == IEEE80211_M_STA) {
		/* We must support the AP's basic MCS set. */
		for (i = 0; i < IEEE80211_HT_NUM_MCS; i++) {
			if (isset(ni->ni_basic_mcs, i) &&
			    !isset(ic->ic_sup_mcs, i)) {
				ic->ic_stats.is_ht_nego_no_basic_mcs++;
				return;
			}
		}
	}

	/*
	 * Don't allow group cipher (includes WEP) or TKIP
	 * for pairwise encryption (see 802.11-2012 11.1.6).
	 */
	if (ic->ic_flags & IEEE80211_F_WEPON) {
		ic->ic_stats.is_ht_nego_bad_crypto++;
		return;
	}
	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
	    (ni->ni_rsnciphers & IEEE80211_CIPHER_USEGROUP ||
	    ni->ni_rsnciphers & IEEE80211_CIPHER_TKIP)) {
		ic->ic_stats.is_ht_nego_bad_crypto++;
		return;
	}

	ni->ni_flags |= IEEE80211_NODE_HT;
    
    if (ieee80211_node_supports_ht_sgi20(ni))
        ni->ni_flags |= IEEE80211_NODE_HT_SGI20;
    
    ieee80211_ht_negotiate_chw(ic, ni);
    
    if (ni->ni_chw == IEEE80211_CHAN_WIDTH_40 && ieee80211_node_supports_ht_sgi40(ni))
        ni->ni_flags |= IEEE80211_NODE_HT_SGI40;
    
    XYLog("%s chan_width=%s\n", __FUNCTION__, ieee80211_chan_width_name[ni->ni_chw]);
}

/*
 * Some APs (seen on MikroTik) advertise a 160MHz block such as channels
 * 52-80, which is not a valid 802.11 channel. The firmware asserts
 * when told to tune it. Like cfg80211_chandef_usable(), require the control
 * channel to be on the 20MHz raster of the block and every 20MHz subchannel
 * to be one we support with the VHT80/VHT160 permission for this width.
 */
static int
ieee80211_vht_chandef_usable(struct ieee80211com *ic,
    struct ieee80211_channel *c, int center, int width)
{
    int ctrl = c->ic_freq;
    int freq;
    u_int chan;
    uint32_t perm;

    if (width == 160)
        perm = IEEE80211_CHAN_VHT160;
    else if (width == 80)
        perm = IEEE80211_CHAN_VHT80;
    else
        return 0;

    if (center == 0 || ctrl <= center - width / 2 ||
        ctrl >= center + width / 2 ||
        (ctrl - (center - width / 2) - 10) % 20 != 0)
        return 0;

    for (freq = center - width / 2 + 10; freq < center + width / 2;
         freq += 20) {
        chan = ieee80211_mhz2ieee(freq, c->ic_flags);
        if (chan == 0 || chan > IEEE80211_CHAN_MAX ||
            ic->ic_channels[chan].ic_freq != freq ||
            (ic->ic_channels[chan].ic_flags & perm) == 0)
            return 0;
    }
    return 1;
}

/*
 * Check an HT40 definition: the control channel must allow HT40 towards the
 * secondary channel, and the secondary channel must be one we support.
 */
static int
ieee80211_ht40_chandef_usable(struct ieee80211com *ic,
    struct ieee80211_channel *c, int center)
{
    int ctrl = c->ic_freq;
    int sec;
    u_int chan;

    if (center == ctrl + 10) {
        if (!IEEE80211_IS_CHAN_HT40U(c))
            return 0;
        sec = ctrl + 20;
    } else if (center == ctrl - 10) {
        if (!IEEE80211_IS_CHAN_HT40D(c))
            return 0;
        sec = ctrl - 20;
    } else
        return 0;

    chan = ieee80211_mhz2ieee(sec, c->ic_flags);
    if (chan == 0 || chan > IEEE80211_CHAN_MAX ||
        ic->ic_channels[chan].ic_flags == 0 ||
        ic->ic_channels[chan].ic_freq != sec)
        return 0;
    return 1;
}

void
ieee80211_vht_negotiate(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    uint8_t ext_nss_bw_supp, supp_chwidth;
    uint16_t cf0, cf1;
    int ccfs0, ccfs1, ccfs2;
    int ccf0, ccf1;
    bool support_80_80 = false;
    bool support_160 = false;
    
    ni->ni_flags &= ~(IEEE80211_NODE_VHT | IEEE80211_NODE_VHT_SGI80 |
                      IEEE80211_NODE_VHT_SGI160);
    /* Check if we support VHT. */
    if ((ic->ic_modecaps & (1 << IEEE80211_MODE_11AC)) == 0)
        return;

    if (ic->ic_userflags & IEEE80211_F_NOVHT)
        return;

    /* Check if VHT support has been explicitly disabled. */
    if ((ic->ic_flags & IEEE80211_F_VHTON) == 0)
        return;
    
    if (!IEEE80211_IS_CHAN_5GHZ(ni->ni_chan))
        return;
    
    if (!ieee80211_node_supports_vht(ni)) {
        ic->ic_stats.is_vht_nego_no_mandatory_mcs++;
        return;
    }
    
    /*
     * Don't allow group cipher (includes WEP) or TKIP
     * for pairwise encryption (see 802.11-2012 11.1.6).
     */
    if (ic->ic_flags & IEEE80211_F_WEPON) {
        ic->ic_stats.is_vht_nego_bad_crypto++;
        return;
    }
    if ((ic->ic_flags & IEEE80211_F_RSNON) &&
        (ni->ni_rsnciphers & IEEE80211_CIPHER_USEGROUP ||
        ni->ni_rsnciphers & IEEE80211_CIPHER_TKIP)) {
        ic->ic_stats.is_vht_nego_bad_crypto++;
        return;
    }
    
    support_160 = (ni->ni_vhtcaps & (IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_MASK |
                  IEEE80211_VHTCAP_EXT_NSS_BW_MASK));
    support_80_80 = ((ni->ni_vhtcaps &
             IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_160_80P80MHZ) ||
            (ni->ni_vhtcaps & IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_160MHZ &&
             ni->ni_vhtcaps & IEEE80211_VHTCAP_EXT_NSS_BW_MASK) ||
            ((ni->ni_vhtcaps & IEEE80211_VHTCAP_EXT_NSS_BW_MASK) >>
                    IEEE80211_VHTCAP_EXT_NSS_BW_SHIFT > 1));
    
    ext_nss_bw_supp = u32_get_bits(ni->ni_vhtcaps,
                      IEEE80211_VHTCAP_EXT_NSS_BW_MASK);
    supp_chwidth = u32_get_bits(ni->ni_vhtcaps,
                       IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_MASK);
    
    ccfs0 = ni->ni_vht_chan1;
    ccfs1 = ni->ni_vht_chan2;
    ccfs2 = (le16toh(ni->ni_htop1) &
                IEEE80211_HT_OP_MODE_CCFS2_MASK)
            >> IEEE80211_HT_OP_MODE_CCFS2_SHIFT;
    
    ccf0 = ccfs0;
    
    if ((ic->ic_caps & IEEE80211_C_SUPPORTS_VHT_EXT_NSS_BW) == 0)
        ext_nss_bw_supp = 0;
    
    /*
     * Cf. IEEE 802.11 Table 9-250
     *
     * We really just consider that because it's inefficient to connect
     * at a higher bandwidth than we'll actually be able to use.
     */
    switch ((supp_chwidth << 4) | ext_nss_bw_supp) {
    default:
    case 0x00:
        ccf1 = 0;
        support_160 = false;
        support_80_80 = false;
        break;
    case 0x01:
        support_80_80 = false;
    case 0x02:
    case 0x03:
        ccf1 = ccfs2;
        break;
    case 0x10:
        ccf1 = ccfs1;
        break;
    case 0x11:
    case 0x12:
        if (!ccfs1)
            ccf1 = ccfs2;
        else
            ccf1 = ccfs1;
        break;
    case 0x13:
    case 0x20:
    case 0x23:
        ccf1 = ccfs1;
        break;
    }
    
    cf0 = ieee80211_ieee2mhz(ccf0, ni->ni_chan->ic_flags);
    cf1 = ieee80211_ieee2mhz(ccf1, ni->ni_chan->ic_flags);
    
    switch (ni->ni_vht_chanwidth) {
        case IEEE80211_VHT_CHANWIDTH_80P80MHZ:
            ni->ni_chw = IEEE80211_CHAN_WIDTH_80P80;
            ni->ni_chan->ic_center_freq1 = cf0;
            ni->ni_chan->ic_center_freq2 = cf1;
            break;
        case IEEE80211_VHT_CHANWIDTH_160MHZ:
            ni->ni_chw = IEEE80211_CHAN_WIDTH_160;
            ni->ni_chan->ic_center_freq1 = cf0;
            break;
        case IEEE80211_VHT_CHANWIDTH_80MHZ:
            ni->ni_chw = IEEE80211_CHAN_WIDTH_80;
            ni->ni_chan->ic_center_freq1 = cf0;
            /* If needed, adjust based on the newer interop workaround. */
            if (ccf1) {
                unsigned int diff = abs(ccf1 - ccf0);
                if ((diff == 8) && support_160) {
                    ni->ni_chw = IEEE80211_CHAN_WIDTH_160;
                    ni->ni_chan->ic_center_freq1 = cf1;
                } else if ((diff > 8) && support_80_80) {
                    ni->ni_chw = IEEE80211_CHAN_WIDTH_80P80;
                    ni->ni_chan->ic_center_freq2 = cf1;
                }
            }
            break;
        case IEEE80211_VHT_CHANWIDTH_USE_HT:
            /* Use HT negotiate information */
            break;
            
        default:
            return;
    }
    
    if (ni->ni_chw == IEEE80211_CHAN_WIDTH_160 &&
        !ieee80211_vht_chandef_usable(ic, ni->ni_chan,
        ni->ni_chan->ic_center_freq1, 160)) {
        XYLog("%s unusable 160MHz center=%d ctrl=%d, trying 80MHz\n",
              __FUNCTION__, ni->ni_chan->ic_center_freq1, ni->ni_chan->ic_freq);
        /* Fall back to the 80MHz half that holds the control channel. */
        ni->ni_chw = IEEE80211_CHAN_WIDTH_80;
        if (ni->ni_chan->ic_freq < ni->ni_chan->ic_center_freq1)
            ni->ni_chan->ic_center_freq1 -= 40;
        else
            ni->ni_chan->ic_center_freq1 += 40;
    }
    if (ni->ni_chw == IEEE80211_CHAN_WIDTH_80 &&
        !ieee80211_vht_chandef_usable(ic, ni->ni_chan,
        ni->ni_chan->ic_center_freq1, 80)) {
        XYLog("%s unusable 80MHz center=%d ctrl=%d, using HT width\n",
              __FUNCTION__, ni->ni_chan->ic_center_freq1, ni->ni_chan->ic_freq);
        ieee80211_ht_negotiate_chw(ic, ni);
        if (ni->ni_chw == IEEE80211_CHAN_WIDTH_40 &&
            !ieee80211_ht40_chandef_usable(ic, ni->ni_chan,
            ni->ni_chan->ic_center_freq1)) {
            XYLog("%s unusable 40MHz center=%d ctrl=%d, using 20MHz\n",
                  __FUNCTION__, ni->ni_chan->ic_center_freq1,
                  ni->ni_chan->ic_freq);
            ni->ni_chw = IEEE80211_CHAN_WIDTH_20;
            ni->ni_chan->ic_center_freq1 = ni->ni_chan->ic_freq;
        }
    }

    ni->ni_flags |= IEEE80211_NODE_VHT;
    
    if (ieee80211_node_supports_vht_sgi80(ni))
        ni->ni_flags |= IEEE80211_NODE_VHT_SGI80;
    if (ieee80211_node_supports_vht_sgi160(ni))
        ni->ni_flags |= IEEE80211_NODE_VHT_SGI160;
    
    XYLog("%s chan_width=%s support_160=%d support_80_80=%d\n", __FUNCTION__, ieee80211_chan_width_name[ni->ni_chw], support_160, support_80_80);
}

int
ieee80211_he_supported(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    if ((ni->ni_chan->ic_reg_flags & IEEE80211_CHAN_NO_HE) ||
        !(ic->ic_modecaps & (1 << IEEE80211_MODE_11AX)) ||
        !(ic->ic_flags & IEEE80211_F_HEON) ||
        (ic->ic_userflags & IEEE80211_F_NOVHT) ||
        (ni->ni_flags & (IEEE80211_NODE_HECAP | IEEE80211_NODE_HEOP)) !=
            (IEEE80211_NODE_HECAP | IEEE80211_NODE_HEOP))
        return 0;
    if ((ni->ni_he_oper_params & IEEE80211_HE_OPERATION_TWT_REQUIRED) ||
        (ni->ni_chan != NULL && IEEE80211_IS_CHAN_6GHZ(ni->ni_chan) &&
         !(ni->ni_flags & IEEE80211_NODE_HE6CAP)))
        return 0;
    uint16_t tx = ieee80211_he_mcs_intersection(
        le16toh(ic->ic_he_mcs_nss_supp.tx_mcs_80),
        le16toh(ni->ni_he_mcs_nss_supp.rx_mcs_80));
    uint16_t rx = ieee80211_he_mcs_intersection(
        le16toh(ic->ic_he_mcs_nss_supp.rx_mcs_80),
        le16toh(ni->ni_he_mcs_nss_supp.tx_mcs_80));
    if ((tx & 3) == 3 || (rx & 3) == 3)
        return 0;
    if ((ic->ic_flags & IEEE80211_F_WEPON) ||
        ((ic->ic_flags & IEEE80211_F_RSNON) &&
         (ni->ni_rsnciphers & (IEEE80211_CIPHER_USEGROUP | IEEE80211_CIPHER_TKIP))))
        return 0;
    /* Both directions must meet the AP's Basic HE-MCS/NSS set. */
    for (unsigned i = 0; i < 8; i++) {
        unsigned basic = (ni->ni_he_oper_nss_set >> (2 * i)) & 3;
        unsigned t = (tx >> (2 * i)) & 3, r = (rx >> (2 * i)) & 3;
        if (basic != 3 && (t == 3 || r == 3 || t < basic || r < basic ||
            (basic == 2 && !(ni->ni_he_cap_elem.phy_cap_info[1] & IEEE80211_HE_PHY_CAP1_LDPC_CODING_IN_PAYLOAD))))
            return 0;
    }
    return 1;
}

void
ieee80211_he_negotiate(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    static const uint8_t widths[] = { IEEE80211_CHAN_WIDTH_20,
        IEEE80211_CHAN_WIDTH_40, IEEE80211_CHAN_WIDTH_80,
        IEEE80211_CHAN_WIDTH_160 };
    uint16_t center = ni->ni_chan->ic_center_freq1;
    unsigned width = 0;
    int primary = ni->ni_chan->ic_freq;
    uint8_t local_widths = ic->ic_he_cap_elem.phy_cap_info[0] &
        ni->ni_he_cap_elem.phy_cap_info[0];
    uint8_t restrictions = ni->ni_chan->ic_reg_flags;

    ni->ni_flags &= ~IEEE80211_NODE_HE;
    ni->ni_he_txrate_kbps = 0;
    ni->ni_he_tx_nss = 0;
    if (!ni->ni_he_requested || !ieee80211_he_supported(ic, ni) ||
        (!IEEE80211_IS_CHAN_6GHZ(ni->ni_chan) &&
         !(ni->ni_flags & IEEE80211_NODE_HT)) ||
        !(ni->ni_flags & IEEE80211_NODE_QOS)) {
        XYLog("HE rejected: requested=%u flags=%08x modecaps=%08x local=%08x user=%08x reg=%02x op=%08x basic=%04x peer80=%04x/%04x local80=%04x/%04x\n",
            ni->ni_he_requested, ni->ni_flags, ic->ic_modecaps, ic->ic_flags,
            ic->ic_userflags, restrictions, ni->ni_he_oper_params,
            ni->ni_he_oper_nss_set,
            le16toh(ni->ni_he_mcs_nss_supp.rx_mcs_80),
            le16toh(ni->ni_he_mcs_nss_supp.tx_mcs_80),
            le16toh(ic->ic_he_mcs_nss_supp.rx_mcs_80),
            le16toh(ic->ic_he_mcs_nss_supp.tx_mcs_80));
        return;
    }
    if (IEEE80211_IS_CHAN_6GHZ(ni->ni_chan)) {
        const uint8_t *optional = ni->ni_he_optional;
        const struct ieee80211_he_6ghz_oper *op;
        if (!(ni->ni_he_oper_params & IEEE80211_HE_OPERATION_6GHZ_OP_INFO))
            return;
        if (ni->ni_he_oper_params & IEEE80211_HE_OPERATION_VHT_OPER_INFO)
            optional += 3;
        if (ni->ni_he_oper_params & IEEE80211_HE_OPERATION_CO_HOSTED_BSS)
            optional++;
        op = (const struct ieee80211_he_6ghz_oper *)optional;
        if (op->primary != ieee80211_chan2number(ic, ni->ni_chan))
            return;
        width = op->control & IEEE80211_HE_6GHZ_OPER_CTRL_CHANWIDTH;
        uint8_t center_channel = op->ccfs0;
        if (width == 3) {
            if (op->ccfs1 && abs(int(op->ccfs1) - int(op->ccfs0)) == 8)
                center_channel = op->ccfs1;
            else
                width = 2; /* Use the primary 80 MHz segment of 80+80. */
        }
        center = ieee80211_ieee2mhz(center_channel, IEEE80211_CHAN_6GHZ);
    } else {
        for (unsigned i = 0; i < nitems(widths); i++)
            if (ni->ni_chw == widths[i])
                width = i;
    }
    unsigned original_width = width;
    int distance = abs(primary - int(center));
    if ((width == 0 && center != primary) ||
        (width != 0 && (distance < 10 || distance > int((20U << width) / 2 - 10) ||
                       (distance - 10) % 20))) {
        if (IEEE80211_IS_CHAN_6GHZ(ni->ni_chan))
            return;
        width = original_width = 0;
        center = primary;
    }
    while (width) {
        bool allowed = false;
        if (width == 1)
            allowed = !(restrictions & IEEE80211_CHAN_NO_40MHZ) &&
                (local_widths & (IEEE80211_IS_CHAN_2GHZ(ni->ni_chan) ?
                 IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_IN_2G :
                 IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G));
        if (width == 2)
            allowed = !IEEE80211_IS_CHAN_2GHZ(ni->ni_chan) &&
                !(restrictions & IEEE80211_CHAN_NO_80MHZ) &&
                (local_widths & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G);
        if (width == 3) {
            uint16_t tx160 = ieee80211_he_mcs_intersection(
                le16toh(ic->ic_he_mcs_nss_supp.tx_mcs_160),
                le16toh(ni->ni_he_mcs_nss_supp.rx_mcs_160));
            uint16_t rx160 = ieee80211_he_mcs_intersection(
                le16toh(ic->ic_he_mcs_nss_supp.rx_mcs_160),
                le16toh(ni->ni_he_mcs_nss_supp.tx_mcs_160));
            allowed = !IEEE80211_IS_CHAN_2GHZ(ni->ni_chan) &&
                !(restrictions & IEEE80211_CHAN_NO_160MHZ) &&
                (local_widths & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G) &&
                (tx160 & 3) != 3 && (rx160 & 3) != 3;
        }
        if (allowed)
            break;
        width--;
    }
    if (width < original_width) {
        int low = center - (20U << original_width) / 2 + 10;
        unsigned index = (primary - low) / 20;
        center = low + (index >> width) * (20U << width) + (20U << width) / 2 - 10;
    }
    ni->ni_chw = widths[width];
    ni->ni_chan->ic_center_freq1 = center;
    ni->ni_chan->ic_center_freq2 = 0;
    ni->ni_flags |= IEEE80211_NODE_HE;
    XYLog("HE negotiated: width=%s center1=%u color=%u\n",
        ieee80211_chan_width_name[ni->ni_chw], center,
        (ni->ni_he_oper_params >> 24) & 0x3f);
}

static bool
ieee80211_eht_puncturing_valid(unsigned width, uint16_t puncture,
    unsigned primary_index)
{
    static const uint16_t valid80[] = {0x8, 0x4, 0x2, 0x1};
    static const uint16_t valid160[] = {
        0x80, 0x40, 0x20, 0x10, 0x8, 0x4, 0x2, 0x1,
        0xc0, 0x30, 0xc, 0x3
    };
    static const uint16_t valid320[] = {
        0xc000, 0x3000, 0xc00, 0x300, 0xc0, 0x30, 0xc, 0x3,
        0xf000, 0xf00, 0xf0, 0xf, 0xfc00, 0xf300, 0xf0c0, 0xf030,
        0xf00c, 0xf003, 0xc00f, 0x300f, 0xc0f, 0x30f, 0xcf, 0x3f
    };
    const uint16_t *valid;
    size_t valid_count, i;
    unsigned n20;

    if (width > 4)
        return false;
    n20 = 1U << width;
    if (primary_index >= n20 ||
        (puncture & ~((1U << n20) - 1)))
        return false;
    if (width < 2 || puncture == 0)
        return puncture == 0;
    if (puncture & (1U << primary_index))
        return false;
    switch (width) {
    case 2:
        valid = valid80;
        valid_count = nitems(valid80);
        break;
    case 3:
        valid = valid160;
        valid_count = nitems(valid160);
        break;
    default:
        valid = valid320;
        valid_count = nitems(valid320);
        break;
    }
    for (i = 0; i < valid_count; i++)
        if (valid[i] == puncture)
            return true;
    return false;
}

void
ieee80211_eht_negotiate(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    static const uint8_t widths[] = { IEEE80211_CHAN_WIDTH_20,
        IEEE80211_CHAN_WIDTH_40, IEEE80211_CHAN_WIDTH_80,
        IEEE80211_CHAN_WIDTH_160, IEEE80211_CHAN_WIDTH_320 };
    uint8_t local_widths = ic->ic_he_cap_elem.phy_cap_info[0] &
        ni->ni_he_cap_elem.phy_cap_info[0];
    uint8_t restrictions = ni->ni_chan->ic_reg_flags;
    uint16_t center, puncture = ni->ni_eht_puncture;
    unsigned width;
    int primary = ni->ni_chan->ic_freq;

    ni->ni_flags &= ~IEEE80211_NODE_EHT;
    ni->ni_eht_center_freq1 = 0;
    if (!ni->ni_eht_requested || !ic->ic_eht_cap_valid ||
        (restrictions & IEEE80211_CHAN_NO_EHT) ||
        !(ni->ni_flags & IEEE80211_NODE_HE) ||
        (ni->ni_flags & (IEEE80211_NODE_EHTCAP | IEEE80211_NODE_EHTOP)) !=
            (IEEE80211_NODE_EHTCAP | IEEE80211_NODE_EHTOP))
        return;

    if (ni->ni_eht_oper[0] & IEEE80211_EHT_OPER_INFO_PRESENT) {
        width = ni->ni_eht_oper_width;
        if (width >= nitems(widths))
            return;
        uint8_t center_channel = width >= 3 ? ni->ni_eht_ccfs1 : ni->ni_eht_ccfs0;
        if (!center_channel)
            return;
        center = ieee80211_ieee2mhz(center_channel, ni->ni_chan->ic_flags &
            (IEEE80211_CHAN_2GHZ | IEEE80211_CHAN_5GHZ | IEEE80211_CHAN_6GHZ));
    } else {
        /* With no EHT Operation Information, retain the HE channel definition. */
        for (width = 0; width < nitems(widths); width++)
            if (ni->ni_chw == widths[width])
                break;
        if (width == nitems(widths))
            return;
        center = ni->ni_chan->ic_center_freq1;
    }
    unsigned original_width = width;
    int distance = abs(primary - int(center));
    if ((width == 0 && center != primary) ||
        (width != 0 && (distance < 10 || distance > int((20U << width) / 2 - 10) ||
                       (distance - 10) % 20)))
        return;
    unsigned primary_index = (primary - (center - (20U << width) / 2 + 10)) / 20;
    unsigned narrowed_primary_index = primary_index;
    if (!ieee80211_eht_puncturing_valid(width, puncture, primary_index))
        return;
    while (width) {
        bool allowed = false;
        if (width == 1)
            allowed = !(restrictions & IEEE80211_CHAN_NO_40MHZ) &&
                (local_widths & (IEEE80211_IS_CHAN_2GHZ(ni->ni_chan) ?
                 IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_IN_2G :
                 IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G));
        if (width == 2)
            allowed = !IEEE80211_IS_CHAN_2GHZ(ni->ni_chan) &&
                !(restrictions & IEEE80211_CHAN_NO_80MHZ) &&
                (local_widths & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G);
        if (width == 3)
            allowed = !IEEE80211_IS_CHAN_2GHZ(ni->ni_chan) &&
                !(restrictions & IEEE80211_CHAN_NO_160MHZ) &&
                (local_widths & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G);
        if (width == 4)
            allowed = IEEE80211_IS_CHAN_6GHZ(ni->ni_chan) &&
                !(restrictions & IEEE80211_CHAN_NO_320MHZ) &&
                (ic->ic_eht_cap_elem.phy_cap_info[0] & IEEE80211_EHT_PHY_CAP0_320MHZ_IN_6GHZ) &&
                (ni->ni_eht_cap_elem.phy_cap_info[0] & IEEE80211_EHT_PHY_CAP0_320MHZ_IN_6GHZ);
        unsigned bw = width > 2 ? width - 2 : 0;
        unsigned peer_offset = ni->ni_eht_mcs_nss_len == 4 ? 0 : bw * 3;
        const uint8_t *local = (const uint8_t *)&ic->ic_eht_mcs_nss_supp;
        if (peer_offset >= ni->ni_eht_mcs_nss_len ||
            !(ni->ni_eht_mcs_nss[peer_offset] & 0x0f) ||
            !(ni->ni_eht_mcs_nss[peer_offset] >> 4) ||
            !(local[bw * 3] & 0x0f) || !(local[bw * 3] >> 4))
            allowed = false;
        if (allowed)
            break;
        width--;
    }
    if (width < original_width) {
        int low = center - (20U << original_width) / 2 + 10;
        unsigned start_index = (primary_index >> width) << width;
        center = low + start_index * 20 + (20U << width) / 2 - 10;
        puncture = (puncture >> start_index) & ((1U << (1U << width)) - 1);
        narrowed_primary_index = primary_index - start_index;
    }
    if (!ieee80211_eht_puncturing_valid(width, puncture,
        narrowed_primary_index))
        return;
    if (!(ni->ni_eht_mcs_nss[0] & 0x0f) ||
        !(ni->ni_eht_mcs_nss[0] >> 4))
        return;
    ni->ni_chw = widths[width];
    ni->ni_eht_center_freq1 = center;
    ni->ni_eht_puncture = puncture;
    ni->ni_flags |= IEEE80211_NODE_EHT;
    XYLog("EHT negotiated: width=%s center1=%u puncture=%04x\n",
        ieee80211_chan_width_name[ni->ni_chw], center, puncture);
}

void
ieee80211_sta_set_rx_nss(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    uint8_t ht_rx_nss = 0, vht_rx_nss = 0, rx_nss;

    if (ni->ni_flags & IEEE80211_NODE_EHT) {
        unsigned bw = ni->ni_chw == IEEE80211_CHAN_WIDTH_320 ? 2 :
            (ni->ni_chw == IEEE80211_CHAN_WIDTH_160 ? 1 : 0);
        const uint8_t *local = (const uint8_t *)&ic->ic_eht_mcs_nss_supp;
        unsigned groups = ni->ni_eht_mcs_nss_len == 4 ? 4 : 3;
        ni->ni_rx_nss = 1;
        for (unsigned group = 0; group < groups; group++) {
            unsigned peer_offset = groups == 4 ? group : bw * 3 + group;
            unsigned local_offset = bw * 3 + (groups == 4 && group ? group - 1 : group);
            if (peer_offset >= ni->ni_eht_mcs_nss_len)
                break;
            unsigned nss = min(unsigned(ni->ni_eht_mcs_nss[peer_offset] & 0x0f),
                unsigned(local[local_offset] >> 4));
            if (nss > ni->ni_rx_nss)
                ni->ni_rx_nss = nss;
        }
        return;
    }
    if (ni->ni_flags & IEEE80211_NODE_HE) {
        uint16_t map = ieee80211_he_mcs_intersection(
            le16toh(ni->ni_chw == IEEE80211_CHAN_WIDTH_160 ? ni->ni_he_mcs_nss_supp.rx_mcs_160 : ni->ni_he_mcs_nss_supp.rx_mcs_80),
            le16toh(ni->ni_chw == IEEE80211_CHAN_WIDTH_160 ? ic->ic_he_mcs_nss_supp.tx_mcs_160 : ic->ic_he_mcs_nss_supp.tx_mcs_80));
        ni->ni_rx_nss = 1;
        for (unsigned i = 0; i < 8; i++)
            if (((map >> (2 * i)) & 3) != 3)
                ni->ni_rx_nss = i + 1;
        return;
    }

    if (ni->ni_flags & IEEE80211_NODE_HT) {
        if (ni->ni_rxmcs[0])
            ht_rx_nss++;
        if (ni->ni_rxmcs[1])
            ht_rx_nss++;
        if (ni->ni_rxmcs[2])
            ht_rx_nss++;
        if (ni->ni_rxmcs[3])
            ht_rx_nss++;
        /* FIXME: consider rx_highest? */
    }

    if (ni->ni_flags & IEEE80211_NODE_VHT) {
        int i;
        uint16_t rx_mcs_map;

        rx_mcs_map = le16toh(ni->ni_vht_mcsinfo.rx_mcs_map);

        for (i = 7; i >= 0; i--) {
            uint8_t mcs = (rx_mcs_map >> (2 * i)) & 3;

            if (mcs != IEEE80211_VHT_MCS_NOT_SUPPORTED) {
                vht_rx_nss = i + 1;
                break;
            }
        }
        /* FIXME: consider rx_highest? */
    }

    rx_nss = max(vht_rx_nss, ht_rx_nss);
    ni->ni_rx_nss = max_t(u8, 1, rx_nss);
    XYLog("%s ni_rx_nss: %d\n", __FUNCTION__, ni->ni_rx_nss);
}

void
ieee80211_tx_ba_timeout(void *arg)
{
	struct ieee80211_tx_ba *ba = (struct ieee80211_tx_ba *)arg;
	struct ieee80211_node *ni = ba->ba_ni;
	struct ieee80211com *ic = ni->ni_ic;
	u_int8_t tid;
	int s;

	s = splnet();
	tid = ((caddr_t)ba - (caddr_t)ni->ni_tx_ba) / sizeof(*ba);
	if (ba->ba_state == IEEE80211_BA_REQUESTED) {
		/* MLME-ADDBA.confirm(TIMEOUT) */
		ba->ba_state = IEEE80211_BA_INIT;
		if (ni->ni_addba_req_intval[tid] <
		    IEEE80211_ADDBA_REQ_INTVAL_MAX)
			ni->ni_addba_req_intval[tid]++;
		/*
		 * In case the peer believes there is an existing
		 * block ack agreement with us, try to delete it.
		 */
		IEEE80211_SEND_ACTION(ic, ni, IEEE80211_CATEG_BA,
		    IEEE80211_ACTION_DELBA,
		    IEEE80211_REASON_SETUP_REQUIRED << 16 | 1 << 8 | tid);
	} else if (ba->ba_state == IEEE80211_BA_AGREED) {
		/* Block Ack inactivity timeout */
		ic->ic_stats.is_ht_tx_ba_timeout++;
		ieee80211_delba_request(ic, ni, IEEE80211_REASON_TIMEOUT,
		    1, tid);
	}
	splx(s);
}

void
ieee80211_rx_ba_timeout(void *arg)
{
	struct ieee80211_rx_ba *ba = (struct ieee80211_rx_ba *)arg;
	struct ieee80211_node *ni = ba->ba_ni;
	struct ieee80211com *ic = ni->ni_ic;
	u_int8_t tid;
	int s;

	ic->ic_stats.is_ht_rx_ba_timeout++;

	s = splnet();

	/* Block Ack inactivity timeout */
	tid = ((caddr_t)ba - (caddr_t)ni->ni_rx_ba) / sizeof(*ba);
	ieee80211_delba_request(ic, ni, IEEE80211_REASON_TIMEOUT, 0, tid);

	splx(s);
}

/*
 * Request initiation of Block Ack with the specified peer.
 */
int
ieee80211_addba_request(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int16_t ssn, u_int8_t tid)
{
	struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];

	if (ba->ba_state != IEEE80211_BA_INIT)
		return EBUSY;

	/* MLME-ADDBA.request */

	/* setup Block Ack */
	ba->ba_ni = ni;
	ba->ba_state = IEEE80211_BA_REQUESTED;
	ba->ba_token = ic->ic_dialog_token++;
	ba->ba_timeout_val = 0;
	timeout_set(&ba->ba_to, ieee80211_tx_ba_timeout, ba);
	ba->ba_winsize = IEEE80211_BA_MAX_WINSZ;
	ba->ba_winstart = ssn;
	ba->ba_winend = (ba->ba_winstart + ba->ba_winsize - 1) & 0xfff;
	ba->ba_params =
	    (ba->ba_winsize << IEEE80211_ADDBA_BUFSZ_SHIFT) |
	    (tid << IEEE80211_ADDBA_TID_SHIFT);
    if (ic->ic_caps & IEEE80211_C_TX_AMSDU) {
        ba->ba_params |= IEEE80211_ADDBA_AMSDU;
    }
	if ((ic->ic_htcaps & IEEE80211_HTCAP_DELAYEDBA) == 0)
		/* immediate BA */
		ba->ba_params |= IEEE80211_ADDBA_BA_POLICY;
    
    if ((ic->ic_caps & IEEE80211_C_TX_AMPDU_SETUP_IN_HW) &&
        ic->ic_ampdu_tx_start != NULL) {
        int err = ic->ic_ampdu_tx_start(ic, ni, tid);
        if (err && err != EBUSY) {
            /* driver failed to setup, rollback */
            ieee80211_addba_resp_refuse(ic, ni, tid,
                                        IEEE80211_STATUS_UNSPECIFIED);
        } else if (err == 0)
            ieee80211_addba_resp_accept(ic, ni, tid);
        return err; /* The device will send an ADDBA frame. */
    }

    timeout_add_sec(&ba->ba_to, 1);    /* dot11ADDBAResponseTimeout */
    IEEE80211_SEND_ACTION(ic, ni, IEEE80211_CATEG_BA,
                          IEEE80211_ACTION_ADDBA_REQ, tid);
	return 0;
}

/*
 * Request the deletion of Block Ack with a peer and notify driver.
 */
void
ieee80211_delba_request(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int16_t reason, u_int8_t dir, u_int8_t tid)
{
	ni = ieee80211_mld_primary_node(ic, ni);
	/* MLME-DELBA.request */

	if (reason) {
		/* transmit a DELBA frame */
		IEEE80211_SEND_ACTION(ic, ni, IEEE80211_CATEG_BA,
		    IEEE80211_ACTION_DELBA, reason << 16 | dir << 8 | tid);
	}
	if (dir) {
		/* MLME-DELBA.confirm(Originator) */
		struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];

		if (ic->ic_ampdu_tx_stop != NULL)
			ic->ic_ampdu_tx_stop(ic, ni, tid);

		ba->ba_state = IEEE80211_BA_INIT;
		/* stop Block Ack inactivity timer */
		timeout_del(&ba->ba_to);
	} else {
		/* MLME-DELBA.confirm(Recipient) */
		struct ieee80211_rx_ba *ba = &ni->ni_rx_ba[tid];
		int i;

		if (ic->ic_ampdu_rx_stop != NULL)
			ic->ic_ampdu_rx_stop(ic, ni, tid);

		ba->ba_state = IEEE80211_BA_INIT;
		/* stop Block Ack inactivity timer */
		timeout_del(&ba->ba_to);
		timeout_del(&ba->ba_gap_to);

		if (ba->ba_buf != NULL) {
			/* free all MSDUs stored in reordering buffer */
			for (i = 0; i < IEEE80211_RX_BA_MAX_WINSZ; i++)
				mbuf_freem(ba->ba_buf[i].m);
			/* free reordering buffer */
			free(ba->ba_buf);
			ba->ba_buf = NULL;
		}
	}
}

#ifndef IEEE80211_STA_ONLY
void
ieee80211_auth_open_confirm(struct ieee80211com *ic,
    struct ieee80211_node *ni, uint16_t seq)
{
	struct _ifnet *ifp = &ic->ic_if;

	IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH, seq + 1);
	if (ifp->if_flags & IFF_DEBUG)
		XYLog("%s: station %s %s authenticated (open)\n",
		    ifp->if_xname,
		    ether_sprintf((u_int8_t *)ni->ni_macaddr),
		    ni->ni_state != IEEE80211_STA_CACHE ?
		    "newly" : "already");
	ieee80211_node_newstate(ni, IEEE80211_STA_AUTH);
}
#endif

void
ieee80211_try_another_bss(struct ieee80211com *ic)
{
    XYLog("%s\n", __FUNCTION__);
	struct ieee80211_node *curbs, *selbs;
	struct _ifnet *ifp = &ic->ic_if;

	/* Don't select our current AP again. */
	curbs = ieee80211_find_node(ic, ic->ic_bss->ni_macaddr);
	if (curbs) {
		curbs->ni_fails++;
		ieee80211_node_newstate(curbs, IEEE80211_STA_CACHE);
	}

	/* Try a different AP from the same ESS if available. */
	if (ic->ic_caps & IEEE80211_C_SCANALLBAND) {
		/*
		 * Make sure we will consider APs on all bands during
		 * access point selection in ieee80211_node_choose_bss().
		 * During multi-band scans, our previous AP may be trying
		 * to steer us onto another band by denying authentication.
		 */
		ieee80211_setmode(ic, IEEE80211_MODE_AUTO);
	}
	selbs = ieee80211_node_choose_bss(ic, 0, NULL);
	if (selbs == NULL)
		return;

	/* Should not happen but seriously, don't try the same AP again. */
	if (memcmp(selbs->ni_macaddr, ic->ic_bss->ni_macaddr,
	    IEEE80211_NWID_LEN) == 0)
		return;

	if (ifp->if_flags & IFF_DEBUG)
		XYLog("%s: trying AP %s on channel %d instead\n",
		    ifp->if_xname, ether_sprintf(selbs->ni_macaddr),
		    ieee80211_chan2ieee(ic, selbs->ni_chan));

	/* Triggers an AUTH->AUTH transition, avoiding another SCAN. */
	ieee80211_node_join_bss(ic, selbs);
}

void
ieee80211_auth_open(struct ieee80211com *ic, const struct ieee80211_frame *wh,
    struct ieee80211_node *ni, struct ieee80211_rxinfo *rxi, u_int16_t seq,
    u_int16_t status)
{
    XYLog("%s\n", __FUNCTION__);
	struct _ifnet *ifp = &ic->ic_if;
	switch (ic->ic_opmode) {
#ifndef IEEE80211_STA_ONLY
	case IEEE80211_M_IBSS:
		if (ic->ic_state != IEEE80211_S_RUN ||
		    seq != IEEE80211_AUTH_OPEN_REQUEST) {
			DPRINTF(("discard auth from %s; state %u, seq %u\n",
			    ether_sprintf((u_int8_t *)wh->i_addr2),
			    ic->ic_state, seq));
			ic->ic_stats.is_rx_bad_auth++;
			return;
		}
		ieee80211_new_state(ic, IEEE80211_S_AUTH,
		    wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK);

		/* In IBSS mode no (re)association frames are sent. */
		if (ic->ic_flags & IEEE80211_F_RSNON)
			ni->ni_rsn_supp_state = RSNA_SUPP_PTKSTART;
		break;

	case IEEE80211_M_AHDEMO:
		/* should not come here */
		break;

	case IEEE80211_M_HOSTAP:
		if (ic->ic_state != IEEE80211_S_RUN ||
		    seq != IEEE80211_AUTH_OPEN_REQUEST) {
			DPRINTF(("discard auth from %s; state %u, seq %u\n",
			    ether_sprintf((u_int8_t *)wh->i_addr2),
			    ic->ic_state, seq));
			ic->ic_stats.is_rx_bad_auth++;
			return;
		}
		if (ni == ic->ic_bss) {
			ni = ieee80211_find_node(ic, wh->i_addr2);
			if (ni == NULL)
				ni = ieee80211_alloc_node(ic, wh->i_addr2);
			if (ni == NULL) {
				return;
			}
			IEEE80211_ADDR_COPY(ni->ni_bssid, ic->ic_bss->ni_bssid);
			ni->ni_rssi = rxi->rxi_rssi;
			ni->ni_rstamp = rxi->rxi_tstamp;
			ni->ni_chan = ic->ic_bss->ni_chan;
		}

		/*
		 * Drivers may want to set up state before confirming.
		 * In which case this returns EBUSY and the driver will
		 * later call ieee80211_auth_open_confirm() by itself.
		 */
		if (ic->ic_newauth && ic->ic_newauth(ic, ni,
		    ni->ni_state != IEEE80211_STA_CACHE, seq) != 0)
			break;
		ieee80211_auth_open_confirm(ic, ni, seq);
		break;
#endif	/* IEEE80211_STA_ONLY */

	case IEEE80211_M_STA:
		if (ic->ic_state != IEEE80211_S_AUTH ||
		    seq != IEEE80211_AUTH_OPEN_RESPONSE) {
			ic->ic_stats.is_rx_bad_auth++;
			DPRINTF(("discard auth from %s; state %u, seq %u\n",
			    ether_sprintf((u_int8_t *)wh->i_addr2),
			    ic->ic_state, seq));
			return;
		}
		if (ic->ic_flags & IEEE80211_F_RSNON) {
			/* XXX not here! */
			ic->ic_bss->ni_flags &= ~IEEE80211_NODE_TXRXPROT;
			ic->ic_bss->ni_flags &= ~(IEEE80211_NODE_RXMGMTPROT |
			    IEEE80211_NODE_TXMGMTPROT);
			ic->ic_bss->ni_port_valid = 0;
			ic->ic_bss->ni_replaycnt_ok = 0;
			(*ic->ic_delete_key)(ic, ic->ic_bss,
			    &ic->ic_bss->ni_pairwise_key);
		}
		if (status != 0) {
			if (ifp->if_flags & IFF_DEBUG)
				XYLog("%s: open authentication failed "
				    "(status %d) for %s\n", ifp->if_xname,
				    status,
				    ether_sprintf((u_int8_t *)wh->i_addr3));
			if (ni != ic->ic_bss)
				ni->ni_fails++;
			else
				ieee80211_try_another_bss(ic);
			ic->ic_stats.is_rx_auth_fail++;
			return;
		}
		ieee80211_new_state(ic, IEEE80211_S_ASSOC,
		    wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK);
		break;
	default:
		break;
	}
}

static void
ieee80211_auth_sae_failure(struct ieee80211com *ic,
    struct ieee80211_node *ni)
{
	explicit_bzero(&ni->ni_sae, sizeof(ni->ni_sae));
	ni->ni_sae.sae_state = SAE_STATE_NOTHING;
	ni->ni_flags &= ~(IEEE80211_NODE_PMKID | IEEE80211_NODE_PMK |
	    IEEE80211_NODE_RXMGMTPROT | IEEE80211_NODE_TXMGMTPROT);
	explicit_bzero(ni->ni_pmk, sizeof(ni->ni_pmk));
	explicit_bzero(ni->ni_pmkid, sizeof(ni->ni_pmkid));
	explicit_bzero(&ni->ni_ptk, sizeof(ni->ni_ptk));
	ic->ic_mgt_timer = 0;
	if (ni != ic->ic_bss)
		ni->ni_fails++;
	else
		ieee80211_try_another_bss(ic);
	ic->ic_stats.is_rx_auth_fail++;
	ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
}

int
ieee80211_auth_sae_timeout(struct ieee80211com *ic, struct ieee80211_node *ni,
    unsigned int attempts)
{
	u_int16_t retry_seq;

	/* Commit elements belong to the selected link/MLD identities.
	 * A changed address or authentication mode requires a fresh exchange. */
	if (ni->ni_sae.sae_state != SAE_STATE_NOTHING &&
	    !ieee80211_sae_auth_current(ic, ni)) {
		ieee80211_auth_sae_failure(ic, ni);
		return 1;
	}
	if (ni->ni_sae.sae_state == SAE_STATE_COMMITTED ||
	    ni->ni_sae.sae_state ==
	    (SAE_EVENT_COMMIT_SENT | SAE_EVENT_PEER_COMMIT_RECEIVED))
		retry_seq = IEEE80211_AUTH_OPEN_REQUEST;
	else if (ni->ni_sae.sae_state == SAE_STATE_CONFIRMED)
		retry_seq = IEEE80211_AUTH_OPEN_RESPONSE;
	else
		return 0;
	if (attempts >= 3) {
		ieee80211_auth_sae_failure(ic, ni);
		return 1;
	}
	ic->ic_mgt_timer = 0;
	if (ieee80211_send_mgmt(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH,
	    retry_seq, 0) != 0)
		ieee80211_auth_sae_failure(ic, ni);
	return 1;
}

/*
 * Validate the extension elements trailing an SAE commit frame.
 *
 * - Rejected Groups (ext 92): the peer lists groups it refuses. P-256 is the
 *   only group this driver implements, so if group 19 appears in the list the
 *   exchange cannot continue and must fail cleanly.
 * - AKM Suite Selector (ext 114): when SAE-EXT-KDF (24) is negotiated, the
 *   peer must carry 00-0F-AC:24; absence or a different suite fails. For
 *   plain SAE (8) a peer selector is informational and is ignored.
 * - Anti-Clogging Token Container (ext 93) and any other well-formed
 *   extension elements are skipped.
 */
static int
ieee80211_sae_validate_commit_tail(struct ieee80211_node *ni,
    const uint8_t *sae_data, size_t sae_len)
{
	const uint8_t *p;
	size_t fixed, left;
	int want_ext, found, pw_id_expected, pw_id_found;

	want_ext = (ni->ni_rsnakms & (IEEE80211_AKM_SAE_EXT |
	    IEEE80211_AKM_FT_SAE_EXT)) != 0;
	pw_id_expected = ni->ni_sae.sae_pw_id_len != 0;
	fixed = 2 + 3 * IEEE80211_SAE_MAX_ECC_PRIME_LEN;
	/*
	 * HnP places the Anti-Clogging Token before the commit-scalar; there
	 * are no extension elements after the fixed commit fields, so the
	 * generic H2E tail parser must not run on those bytes.
	 */
	if (ni->ni_sae.sae_h2e == 0)
		return 0;
	if (sae_len < fixed)
		return want_ext ? -1 : 0;
	p = sae_data + fixed;
	left = sae_len - fixed;
	found = 0;
	pw_id_found = 0;
	while (left >= 2) {
		uint8_t elen, extid;

		/*
		 * Stop at the first non-extension IE. MLO SAE authentication frames
		 * append an MLE after the SAE commit container; the commit parser
		 * already ignores anything past the fixed fields, so this validator
		 * must not reject a well-formed MLE tail merely because it is not
		 * an extension element.
		 */
		if (p[0] != IEEE80211_ELEMID_EXTENSION)
			break;
		elen = p[1];
		if (elen == 0 || (size_t)elen + 2 > left)
			return -1;
		extid = p[2];
		if (extid == IEEE80211_EID_EXT_PASSWORD_IDENTIFIER) {
			size_t id_len;

			/*
			 * A Password Identifier selects the password used for the
			 * hash-to-element derivation. It is only valid with H2E,
			 * and both sides must use the same identifier: pairing a
			 * peer identifier with a PT derived from a different
			 * password silently yields mismatching PMKs later.
			 */
			if (ni->ni_sae.sae_h2e == 0)
				return -1;
			if (elen < 2)	/* ext ID + at least one octet */
				return -1;
			id_len = elen - 1;
			if (id_len > IEEE80211_SAE_PASSWORD_ID_MAX)
				return -1;
			if (ni->ni_sae.sae_pw_id_len == 0 ||
			    id_len != ni->ni_sae.sae_pw_id_len ||
			    memcmp(p + 3, ni->ni_sae.sae_pw_id, id_len) != 0) {
				DPRINTF(("%s: peer Password Identifier mismatch\n",
				    __func__));
				return -1;
			}
			pw_id_found = 1;
		} else if (extid == IEEE80211_EID_EXT_REJECTED_GROUPS) {
			size_t payload, i;

			/* elen covers ext ID + 2-byte group entries. */
			payload = elen - 1;
			if (payload & 1)
				return -1;
			for (i = 0; i < payload; i += 2) {
				uint16_t group = LE_READ_2(p + 3 + i);

				if (group == IEEE80211_SAE_CURVE_ID_P256)
					return -1;
			}
			/*
			 * The list, even when empty, is part of the KCK/PMK
			 * derivation salt; keep it for derive_secret_keys().
			 */
			if (payload > sizeof(ni->ni_sae.sae_peer_rejected))
				return -1;
			memcpy(ni->ni_sae.sae_peer_rejected, p + 3, payload);
			ni->ni_sae.sae_peer_rejected_len = (uint8_t)payload;
			ni->ni_sae.sae_peer_rejected_present = 1;
		} else if (extid == IEEE80211_EID_EXT_AKM_SUITE_SELECTOR) {
			const uint8_t *sel;

			if (elen < 1 + 4)
				return -1;
			sel = p + 3;
			found = 1;
			if (sel[0] != 0x00 || sel[1] != 0x0f ||
			    sel[2] != 0xac ||
			    sel[3] != ((ni->ni_rsnakms & IEEE80211_AKM_FT_SAE_EXT) ?
				(uint8_t)25 : (uint8_t)24))
				return -1;
		}
		p += 2 + elen;
		left -= 2 + elen;
	}
	if (want_ext && !found)
		return -1;
	if (pw_id_expected && !pw_id_found) {
		DPRINTF(("%s: peer omitted required Password Identifier\n",
		    __func__));
		return -1;
	}
	return 0;
}

void
ieee80211_auth_sae(struct ieee80211com *ic, const struct ieee80211_frame *wh,
	const uint8_t *sae_data, size_t sae_len, struct ieee80211_node *ni,
	struct ieee80211_rxinfo *rxi, u_int16_t seq, u_int16_t status)
{
	const uint8_t *scalar, *element_x, *element_y;
	uint16_t peer_send_confirm;

	(void)rxi;
	if (ic->ic_opmode != IEEE80211_M_STA || ni != ic->ic_bss ||
	    !ieee80211_node_allow_wpa3(ic, ni))
		goto discard;

	if (ic->ic_state != IEEE80211_S_AUTH &&
	    (ic->ic_state != IEEE80211_S_ASSOC ||
	    ni->ni_sae.sae_state != SAE_STATE_ACCEPTED))
		goto discard;
	if (!ieee80211_sae_auth_current(ic, ni)) {
		ieee80211_auth_sae_failure(ic, ni);
		return;
	}
	if (ni->ni_sae.sae_auth.mld &&
	    !ieee80211_sae_auth_mle_valid(sae_data, sae_len, seq, status,
	    ni->ni_sae.sae_auth.peeraddr))
		goto discard;
	if (ic->ic_state == IEEE80211_S_ASSOC &&
	    ni->ni_sae.sae_state == SAE_STATE_ACCEPTED &&
	    seq == IEEE80211_AUTH_OPEN_RESPONSE &&
	    status == IEEE80211_STATUS_SUCCESS &&
	    sae_len >= IEEE80211_SAE_CONFIRM_MIN_LEN) {
		peer_send_confirm = LE_READ_2(sae_data);
		if (peer_send_confirm == ni->ni_sae.sae_peer_send_confirm &&
		    ieee80211_sae_verify_confirm(sae_data, sae_len,
		    ni->ni_sae.sae_kck, ni->ni_sae.sae_scalar,
		    ni->ni_sae.sae_element_x, ni->ni_sae.sae_element_y,
		    ni->ni_sae.sae_peer_scalar,
		    ni->ni_sae.sae_peer_element_x,
		    ni->ni_sae.sae_peer_element_y) == 0) {
			return;
		}
	}
	if (ic->ic_state != IEEE80211_S_AUTH)
		goto discard;

#ifdef IEEE80211_SAE_HNP_COMPAT
	/* An explicit HnP compatibility experiment may retry H2E-only APs. */
	if (seq == IEEE80211_AUTH_OPEN_REQUEST &&
	    status == IEEE80211_STATUS_H2E &&
	    ni->ni_chan != NULL && ni->ni_chan->ic_freq < 5925 &&
	    ni->ni_sae.sae_state == SAE_STATE_COMMITTED &&
	    ni->ni_sae.sae_h2e == 0) {
		if (ieee80211_sae_derive_password_elem(ic->ic_sae_pwe,
		    ic->ic_sae_pt, ic->ic_sae_auth.ownaddr,
		    ic->ic_sae_auth.peeraddr) != 0)
			goto discard;
		ni->ni_sae.sae_h2e = 1;
		ni->ni_sae.sae_state = SAE_STATE_NOTHING;
		explicit_bzero(ni->ni_sae.sae_peer_scalar,
		    sizeof(ni->ni_sae.sae_peer_scalar));
		explicit_bzero(ni->ni_sae.sae_peer_element_x,
		    sizeof(ni->ni_sae.sae_peer_element_x));
		explicit_bzero(ni->ni_sae.sae_peer_element_y,
		    sizeof(ni->ni_sae.sae_peer_element_y));
		ic->ic_mgt_timer = 0;
		if (ieee80211_send_mgmt(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH,
		    IEEE80211_AUTH_OPEN_REQUEST, 0) != 0)
			ieee80211_auth_sae_failure(ic, ni);
		return;
	}
#endif

	/*
	 * AP-initiated SAE: the peer sends its Commit before this station has
	 * sent one. The protocol is symmetric; generate our Commit, answer with
	 * transaction 1, and let the normal Confirm exchange finish the session.
	 * The old state machine rejected this outright, leaving the interface in
	 * a half-initialised AUTH state.
	 */
	if (seq == IEEE80211_AUTH_OPEN_REQUEST &&
	    ni->ni_sae.sae_state == SAE_STATE_NOTHING) {
		if (status != (ni->ni_sae.sae_h2e ?
		    IEEE80211_STATUS_H2E : IEEE80211_STATUS_SUCCESS) ||
		    sae_len < IEEE80211_SAE_COMMIT_MIN_LEN)
			goto discard;
		if (ieee80211_sae_verify_commit_elem(&scalar, &element_x,
		    &element_y, sae_data, sae_len, ni->ni_sae.sae_h2e,
		    ni->ni_sae.sae_scalar,
		    ni->ni_sae.sae_element_x, ni->ni_sae.sae_element_y) !=
		    IEEE80211_STATUS_SUCCESS)
			goto discard;
		if (ieee80211_sae_validate_commit_tail(ni, sae_data,
		    sae_len) != 0)
			goto discard;
		memcpy(ni->ni_sae.sae_peer_scalar, scalar,
		    sizeof(ni->ni_sae.sae_peer_scalar));
		memcpy(ni->ni_sae.sae_peer_element_x, element_x,
		    sizeof(ni->ni_sae.sae_peer_element_x));
		memcpy(ni->ni_sae.sae_peer_element_y, element_y,
		    sizeof(ni->ni_sae.sae_peer_element_y));
		explicit_bzero(ni->ni_sae.sae_token,
		    sizeof(ni->ni_sae.sae_token));
		ni->ni_sae.sae_token_len = 0;
		ic->ic_mgt_timer = 0;
		if (ieee80211_send_mgmt(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH,
		    IEEE80211_AUTH_OPEN_REQUEST, 0) != 0) {
			ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		ni->ni_sae.sae_state |= SAE_EVENT_PEER_COMMIT_RECEIVED;
		return;
	}

	/* Peer retransmitted its Commit while we wait for its Confirm. */
	if (seq == IEEE80211_AUTH_OPEN_REQUEST &&
	    ni->ni_sae.sae_state ==
	    (SAE_EVENT_COMMIT_SENT | SAE_EVENT_PEER_COMMIT_RECEIVED)) {
		if (status == (ni->ni_sae.sae_h2e ?
		    IEEE80211_STATUS_H2E : IEEE80211_STATUS_SUCCESS) &&
		    sae_len >= IEEE80211_SAE_COMMIT_MIN_LEN &&
		    ieee80211_sae_verify_commit_elem(&scalar, &element_x,
		    &element_y, sae_data, sae_len, ni->ni_sae.sae_h2e,
		    ni->ni_sae.sae_scalar,
		    ni->ni_sae.sae_element_x, ni->ni_sae.sae_element_y) ==
		    IEEE80211_STATUS_SUCCESS &&
		    timingsafe_bcmp(scalar, ni->ni_sae.sae_peer_scalar,
		    IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0 &&
		    timingsafe_bcmp(element_x, ni->ni_sae.sae_peer_element_x,
		    IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0 &&
		    timingsafe_bcmp(element_y, ni->ni_sae.sae_peer_element_y,
		    IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0 &&
		    ieee80211_sae_validate_commit_tail(ni, sae_data,
		    sae_len) == 0) {
			ic->ic_mgt_timer = 0;
			if (ieee80211_send_mgmt(ic, ni,
			    IEEE80211_FC0_SUBTYPE_AUTH,
			    IEEE80211_AUTH_OPEN_REQUEST, 0) != 0)
				ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		goto discard;
	}

	/* Peer Confirm for an AP-initiated exchange; send ours and associate. */
	if (seq == IEEE80211_AUTH_OPEN_RESPONSE &&
	    ni->ni_sae.sae_state ==
	    (SAE_EVENT_COMMIT_SENT | SAE_EVENT_PEER_COMMIT_RECEIVED)) {
		if (status != IEEE80211_STATUS_SUCCESS ||
		    sae_len < IEEE80211_SAE_CONFIRM_MIN_LEN)
			goto confirm_failure;
		peer_send_confirm = LE_READ_2(sae_data);
		if (ieee80211_sae_derive_session_keys(ic, ni) != 0 ||
		    ieee80211_sae_verify_confirm(sae_data, sae_len,
		    ni->ni_sae.sae_kck, ni->ni_sae.sae_scalar,
		    ni->ni_sae.sae_element_x, ni->ni_sae.sae_element_y,
		    ni->ni_sae.sae_peer_scalar,
		    ni->ni_sae.sae_peer_element_x,
		    ni->ni_sae.sae_peer_element_y) != 0)
			goto confirm_failure;
		ni->ni_sae.sae_peer_send_confirm = peer_send_confirm;
		ic->ic_mgt_timer = 0;
		if (ieee80211_send_mgmt(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH,
		    IEEE80211_AUTH_OPEN_RESPONSE, 0) != 0)
			goto confirm_failure;
		ni->ni_sae.sae_state |= SAE_EVENT_PEER_CONFIRM_RECEIVED;
		if (ni->ni_sae.sae_state != SAE_STATE_ACCEPTED)
			goto confirm_failure;
		/*
		 * FT-SAE must not put the SAE PMKID into the initial FT
		 * Association Request RSNE, and its per-target PMK-R1 must
		 * not enter the plain SAE PMKSA cache.  The PMKR1Name is
		 * derived during message 1 of the 4-way handshake instead.
		 */
		if (!ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
			memcpy(ni->ni_pmkid, ni->ni_sae.sae_pmkid,
			    sizeof(ni->ni_pmkid));
			ni->ni_flags |= IEEE80211_NODE_PMKID;
			(void)ieee80211_pmksa_add_sae(ic,
			    (enum ieee80211_akm)ni->ni_rsnakms, ni->ni_macaddr,
			    ni->ni_sae.sae_pmk, ni->ni_sae.sae_pmkid,
			    IEEE80211_PMK_INFINITE);
		}
		ieee80211_new_state(ic, IEEE80211_S_ASSOC,
		    wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK);
		return;
confirm_failure:
		ieee80211_auth_sae_failure(ic, ni);
		return;
	}

	if (seq == IEEE80211_AUTH_OPEN_REQUEST &&
	    ni->ni_sae.sae_state == SAE_STATE_CONFIRMED) {
		if (status == (ni->ni_sae.sae_h2e ?
		    IEEE80211_STATUS_H2E : IEEE80211_STATUS_SUCCESS) &&
		    sae_len >= IEEE80211_SAE_COMMIT_MIN_LEN &&
		    ieee80211_sae_verify_commit_elem(&scalar, &element_x,
		    &element_y, sae_data, sae_len, ni->ni_sae.sae_h2e,
		    ni->ni_sae.sae_scalar,
		    ni->ni_sae.sae_element_x, ni->ni_sae.sae_element_y) ==
		    IEEE80211_STATUS_SUCCESS &&
		    timingsafe_bcmp(scalar, ni->ni_sae.sae_peer_scalar,
		    IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0 &&
		    timingsafe_bcmp(element_x, ni->ni_sae.sae_peer_element_x,
		    IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0 &&
		    timingsafe_bcmp(element_y, ni->ni_sae.sae_peer_element_y,
		    IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0 &&
		    ieee80211_sae_validate_commit_tail(ni, sae_data,
		    sae_len) == 0) {
			ic->ic_mgt_timer = 0;
			if (ieee80211_send_mgmt(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH,
			    IEEE80211_AUTH_OPEN_RESPONSE, 0) != 0) {
				ieee80211_auth_sae_failure(ic, ni);
				return;
			}
			return;
		}
		goto discard;
	}

	if (seq == IEEE80211_AUTH_OPEN_REQUEST &&
	    status == IEEE80211_STATUS_ANTI_CLOGGING_TOKEN_REQ &&
	    ni->ni_sae.sae_state == SAE_STATE_COMMITTED) {
		const uint8_t *token;
		size_t token_len;

		if (sae_len < 2 || LE_READ_2(sae_data) !=
		    IEEE80211_SAE_CURVE_ID_P256)
			goto token_failure;
		token = sae_data + 2;
		token_len = sae_len - 2;
		if (ni->ni_sae.sae_h2e) {
			if (token_len < 3 || token[0] != IEEE80211_ELEMID_EXTENSION ||
			    token[1] < 2 || (size_t)token[1] + 2 > token_len ||
			    token[2] != IEEE80211_EID_EXT_ANTI_CLOGGING_TOKEN)
				goto token_failure;
			token_len = token[1] - 1;
			if (token_len > IEEE80211_SAE_H2E_TOKEN_MAX_LEN)
				goto token_failure;
			token += 3;
		} else if (token_len == 0) {
			goto token_failure;
		}
		if (token_len > sizeof(ni->ni_sae.sae_token))
			goto token_failure;
		explicit_bzero(ni->ni_sae.sae_token,
		    sizeof(ni->ni_sae.sae_token));
		memcpy(ni->ni_sae.sae_token, token, token_len);
		ni->ni_sae.sae_token_len = token_len;
		ic->ic_mgt_timer = 0;
		if (ieee80211_send_mgmt(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH,
		    IEEE80211_AUTH_OPEN_REQUEST, 0) != 0) {
			ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		return;
	token_failure:
		ieee80211_auth_sae_failure(ic, ni);
		return;
	}

	if (seq == IEEE80211_AUTH_OPEN_REQUEST &&
	    ni->ni_sae.sae_state == SAE_STATE_COMMITTED &&
	    status == (ni->ni_sae.sae_h2e ?
		IEEE80211_STATUS_H2E : IEEE80211_STATUS_SUCCESS) &&
	    sae_len >= IEEE80211_SAE_COMMIT_MIN_LEN &&
	    LE_READ_2(sae_data) == IEEE80211_SAE_CURVE_ID_P256 &&
	    (timingsafe_bcmp(sae_data + 2, ni->ni_sae.sae_scalar,
	    IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0 ||
	    timingsafe_bcmp(sae_data + 2 + IEEE80211_SAE_MAX_ECC_PRIME_LEN,
	    ni->ni_sae.sae_element_x, IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0 ||
	    timingsafe_bcmp(sae_data + 2 + 2 * IEEE80211_SAE_MAX_ECC_PRIME_LEN,
	    ni->ni_sae.sae_element_y, IEEE80211_SAE_MAX_ECC_PRIME_LEN) == 0))
		goto discard;

	if (seq == IEEE80211_AUTH_OPEN_REQUEST) {
		if (ni->ni_sae.sae_state != SAE_STATE_COMMITTED ||
		    status != (ni->ni_sae.sae_h2e ?
			IEEE80211_STATUS_H2E : IEEE80211_STATUS_SUCCESS) ||
		    sae_len < IEEE80211_SAE_COMMIT_MIN_LEN ||
		    ieee80211_sae_verify_commit_elem(&scalar, &element_x,
		    &element_y, sae_data, sae_len, ni->ni_sae.sae_h2e,
		    ni->ni_sae.sae_scalar,
		    ni->ni_sae.sae_element_x, ni->ni_sae.sae_element_y) !=
		    IEEE80211_STATUS_SUCCESS) {
			ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		if (ieee80211_sae_validate_commit_tail(ni, sae_data,
		    sae_len) != 0) {
			ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		memcpy(ni->ni_sae.sae_peer_scalar, scalar,
		    sizeof(ni->ni_sae.sae_peer_scalar));
		memcpy(ni->ni_sae.sae_peer_element_x, element_x,
		    sizeof(ni->ni_sae.sae_peer_element_x));
		memcpy(ni->ni_sae.sae_peer_element_y, element_y,
		    sizeof(ni->ni_sae.sae_peer_element_y));
		explicit_bzero(ni->ni_sae.sae_token,
		    sizeof(ni->ni_sae.sae_token));
		ni->ni_sae.sae_token_len = 0;
		ni->ni_sae.sae_state |= SAE_EVENT_PEER_COMMIT_RECEIVED;
		ic->ic_mgt_timer = 0;
		if (ieee80211_send_mgmt(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH,
		    IEEE80211_AUTH_OPEN_RESPONSE, 0) != 0) {
			ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		return;
	}

	if (seq == IEEE80211_AUTH_OPEN_RESPONSE) {
		if (sae_len < 2) {
			ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		peer_send_confirm = LE_READ_2(sae_data);
		if (ni->ni_sae.sae_state != SAE_STATE_CONFIRMED ||
		    status != IEEE80211_STATUS_SUCCESS ||
		    sae_len < IEEE80211_SAE_CONFIRM_MIN_LEN ||
		    ieee80211_sae_verify_confirm(sae_data, sae_len,
		    ni->ni_sae.sae_kck, ni->ni_sae.sae_scalar,
		    ni->ni_sae.sae_element_x, ni->ni_sae.sae_element_y,
		    ni->ni_sae.sae_peer_scalar,
		    ni->ni_sae.sae_peer_element_x,
		    ni->ni_sae.sae_peer_element_y) != 0) {
			ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		ni->ni_sae.sae_peer_send_confirm = peer_send_confirm;
		ni->ni_sae.sae_state |= SAE_EVENT_PEER_CONFIRM_RECEIVED;
		if (ni->ni_sae.sae_state != SAE_STATE_ACCEPTED) {
			ieee80211_auth_sae_failure(ic, ni);
			return;
		}
		/*
		 * Cache the SAE PMKSA for non-FT SAE only.  For FT-SAE the
		 * PMKID in the initial Association Request must stay absent;
		 * PMKR1Name is installed into the RSNE for message 2 after
		 * the FT hierarchy is derived in message 1.
		 */
		if (!ieee80211_is_ft_sae_akm((enum ieee80211_akm)ni->ni_rsnakms)) {
			memcpy(ni->ni_pmkid, ni->ni_sae.sae_pmkid,
			    sizeof(ni->ni_pmkid));
			ni->ni_flags |= IEEE80211_NODE_PMKID;
			(void)ieee80211_pmksa_add_sae(ic,
			    (enum ieee80211_akm)ni->ni_rsnakms, ni->ni_macaddr,
			    ni->ni_sae.sae_pmk, ni->ni_sae.sae_pmkid,
			    IEEE80211_PMK_INFINITE);
		}
		ic->ic_mgt_timer = 0;
		ieee80211_new_state(ic, IEEE80211_S_ASSOC,
		    wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK);
		return;
	}

discard:
	DPRINTF(("discard SAE auth from %s; state %u, seq %u, status %u\n",
	    ether_sprintf((u_int8_t *)wh->i_addr2), ic->ic_state, seq, status));
	ic->ic_stats.is_rx_bad_auth++;
}

void
ieee80211_set_beacon_miss_threshold(struct ieee80211com *ic)
{
	struct _ifnet *ifp = &ic->ic_if;

	/*
	 * Scale the missed beacon counter threshold to the AP's actual
     * beacon interval.
	 */
	int btimeout = MIN(IEEE80211_BEACON_MISS_THRES * ic->ic_bss->ni_intval,
         IEEE80211_BEACON_MISS_THRES * (IEEE80211_DUR_TU / 10));
    /* Ensure that at least one beacon may be missed. */
	btimeout = MAX(btimeout, 2 * ic->ic_bss->ni_intval);
	if (ic->ic_bss->ni_intval > 0) /* don't crash if interval is bogus */
		ic->ic_bmissthres = btimeout / ic->ic_bss->ni_intval;

	if (ifp->if_flags & IFF_DEBUG)
		XYLog("%s: missed beacon threshold set to %d beacons, "
		    "beacon interval is %u TU\n", ifp->if_xname,
		    ic->ic_bmissthres, ic->ic_bss->ni_intval);
}

/* Tell our peer, and the driver, to stop A-MPDU Tx for all TIDs. */
void
ieee80211_stop_ampdu_tx(struct ieee80211com *ic, struct ieee80211_node *ni,
    int mgt)
{
	int tid;

	for (tid = 0; tid < nitems(ni->ni_tx_ba); tid++) {
		struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
		if (ba->ba_state != IEEE80211_BA_AGREED)
			continue;
        ieee80211_delba_request(ic, ni,
                                ((ic->ic_caps & IEEE80211_C_TX_AMPDU_SETUP_IN_HW) || mgt == -1) ? 0 : IEEE80211_REASON_AUTH_LEAVE, 1, tid);
	}
}

void
ieee80211_check_wpa_supplicant_failure(struct ieee80211com *ic,
    struct ieee80211_node *ni)
{
	struct ieee80211_node *ni2;

	if (ic->ic_opmode != IEEE80211_M_STA
#ifndef IEEE80211_STA_ONLY
	    && ic->ic_opmode != IEEE80211_M_IBSS
#endif
	    )
		return;

	if (ni->ni_rsn_supp_state != RSNA_SUPP_PTKNEGOTIATING)
		return;

	ni->ni_assoc_fail |= IEEE80211_NODE_ASSOCFAIL_WPA_KEY;

	if (ni != ic->ic_bss)
		return;

	/* Also update the copy of our AP's node in the node cache. */
	ni2 = ieee80211_find_node(ic, ic->ic_bss->ni_macaddr);
	if (ni2)
		ni2->ni_assoc_fail |= ic->ic_bss->ni_assoc_fail;
}

void
ieee80211_ft_roam_clear(struct ieee80211com *ic)
{
	enum ieee80211_ft_roam_state state =
	    (enum ieee80211_ft_roam_state)ic->ic_ft_roam.state;

	explicit_bzero(&ic->ic_ft_roam, sizeof(ic->ic_ft_roam));
	ic->ic_ft_roam.state = IEEE80211_FT_ROAM_IDLE;
	if (state == IEEE80211_FT_ROAM_WAIT_ACTION ||
	    state == IEEE80211_FT_ROAM_WAIT_REASSOC)
		ic->ic_mgt_timer = 0;
}

/*
 * Start an FT over-the-DS transition to selbs.  The current AP must already
 * have a valid PMK-R0 from the initial FT-SAE association, and the target
 * must advertise the same mobility domain and the same FT AKM suite.
 */
int
ieee80211_ft_roam_start(struct ieee80211com *ic, struct ieee80211_node *cur,
    struct ieee80211_node *selbs)
{
	struct ieee80211_ft_roam *roam = &ic->ic_ft_roam;
	struct ieee80211_node *bss = ic->ic_bss;
	enum ieee80211_akm akm;
	int ft_akm;

	if (ic->ic_opmode != IEEE80211_M_STA || ic->ic_state != IEEE80211_S_RUN ||
	    cur == NULL || selbs == NULL || bss == NULL ||
	    bss->ni_port_valid == 0 ||
	    IEEE80211_ADDR_EQ(cur->ni_macaddr, selbs->ni_macaddr) ||
	    roam->active != 0)
		return -1;

	if (!bss->ni_ft.ft_pmk_r0_valid || !bss->ni_ft.ft_mdid_valid ||
	    !selbs->ni_ft.ft_mdid_valid ||
	    memcmp(bss->ni_ft.ft_mdid, selbs->ni_ft.ft_mdid,
	    IEEE80211_FT_MDID_LEN) != 0)
		return -1;
	if (bss->ni_esslen != selbs->ni_esslen ||
	    memcmp(bss->ni_essid, selbs->ni_essid, bss->ni_esslen) != 0)
		return -1;
	if ((bss->ni_flags & IEEE80211_NODE_MFP) == 0 ||
	    (selbs->ni_flags & IEEE80211_NODE_MFP) == 0)
		return -1;
	if ((selbs->ni_rsnciphers & IEEE80211_CIPHER_CCMP) == 0 ||
	    (bss->ni_rsnciphers & IEEE80211_CIPHER_CCMP) == 0)
		return -1;
	/*
	 * FT-SAE is a CCMP-only transition.  Checking the pairwise list alone
	 * is not enough: a target that advertises CCMP pairwise but TKIP for
	 * group traffic would make the GTK subelement and the group cipher in
	 * our Reassociation Request disagree.
	 */
	if (selbs->ni_rsngroupcipher != IEEE80211_CIPHER_CCMP ||
	    bss->ni_rsngroupcipher != IEEE80211_CIPHER_CCMP)
		return -1;

	ft_akm = (int)(bss->ni_rsnakms &
	    (IEEE80211_AKM_FT_SAE | IEEE80211_AKM_FT_SAE_EXT));
	if (ft_akm == 0)
		return -1;
	if (ft_akm & IEEE80211_AKM_FT_SAE) {
		if (!(selbs->ni_rsnakms & IEEE80211_AKM_FT_SAE))
			return -1;
		akm = IEEE80211_AKM_FT_SAE;
	} else if (ft_akm & IEEE80211_AKM_FT_SAE_EXT) {
		if (!(selbs->ni_rsnakms & IEEE80211_AKM_FT_SAE_EXT))
			return -1;
		akm = IEEE80211_AKM_FT_SAE_EXT;
	} else
		return -1;

	memset(roam, 0, sizeof(*roam));
	roam->active = 1;
	roam->state = IEEE80211_FT_ROAM_WAIT_ACTION;
	roam->akm = akm;
	IEEE80211_ADDR_COPY(roam->current, bss->ni_macaddr);
	IEEE80211_ADDR_COPY(roam->target, selbs->ni_macaddr);
	memcpy(roam->pmk_r0, bss->ni_ft.ft_pmk_r0, IEEE80211_FT_PMK_LEN);
	memcpy(roam->pmk_r0_name, bss->ni_ft.ft_pmk_r0_name,
	    IEEE80211_FT_PMK_NAME_LEN);
	roam->pmk_r0_valid = 1;
	memcpy(roam->r0kh_id, bss->ni_ft.ft_r0kh_id,
	    bss->ni_ft.ft_r0kh_id_len);
	roam->r0kh_id_len = bss->ni_ft.ft_r0kh_id_len;
	memcpy(roam->mdid, bss->ni_ft.ft_mdid, IEEE80211_FT_MDID_LEN);

	if (selbs->ni_ft.ft_assoc_mdie_len != 0) {
		roam->mdie_len = selbs->ni_ft.ft_assoc_mdie_len;
		memcpy(roam->mdie, selbs->ni_ft.ft_assoc_mdie,
		    roam->mdie_len);
	} else {
		roam->mdie[0] = IEEE80211_ELEMID_MDE;
		roam->mdie[1] = 3;
		memcpy(roam->mdie + 2, selbs->ni_ft.ft_mdid,
		    IEEE80211_FT_MDID_LEN);
		roam->mdie[4] = selbs->ni_ft.ft_capab;
		roam->mdie_len = IEEE80211_MDIE_LEN;
	}
	roam->mdie_capab = selbs->ni_ft.ft_capab;
	/*
	 * The Reassociation Request appends RSNXE whenever WPA3 is enabled,
	 * not merely when the target advertises H2E.  MIC Control must
	 * describe the frame actually built, so derive this from the same
	 * predicate used by ieee80211_get_assoc_req().
	 */
	roam->rsnxe_used = ieee80211_node_allow_wpa3(ic, selbs) ? 1 : 0;
	arc4random_buf(roam->snonce, sizeof(roam->snonce));

	/*
	 * The Action Request goes to the current AP, not the target.  A
	 * background scan leaves the radio on its last scanned channel and
	 * also overwrites ic_bss->ni_chan, so restore both before handing the
	 * frame to the driver.  Without a driver hook we cannot guarantee the
	 * frame leaves on the right channel; fall back to a normal roam
	 * instead of sending an FT Action on a random channel.
	 */
	if (ic->ic_ft_set_channel == NULL) {
		ieee80211_ft_roam_clear(ic);
		return -1;
	}
	bss->ni_chan = cur->ni_chan;
	if ((*ic->ic_ft_set_channel)(ic, cur->ni_chan) != 0) {
		XYLog("%s: cannot retune to current AP channel %u\n",
		    __func__, ieee80211_chan2ieee(ic, cur->ni_chan));
		ieee80211_ft_roam_clear(ic);
		return -1;
	}
	ic->ic_flags &= ~IEEE80211_F_BGSCAN;
	if (ieee80211_send_ft_action_req(ic, bss, selbs) != 0) {
		ieee80211_ft_roam_clear(ic);
		return -1;
	}
	XYLog("%s: FT-SAE over-the-DS started for  %s  (MDID %02x%02x)\n",
	    __func__, ether_sprintf(selbs->ni_macaddr), roam->mdid[0], roam->mdid[1]);
	return 0;
}

void
ieee80211_ft_recv_action_resp(struct ieee80211com *ic,
    struct ieee80211_node *src, const u_int8_t *frm, size_t len)
{
	struct ieee80211_ft_roam *roam = &ic->ic_ft_roam;
	struct ieee80211_ft parsed;
	struct ieee80211_node *target;
	const u_int8_t *p, *end, *rsne = NULL, *mdie = NULL, *ftie = NULL;
	const u_int8_t *rsnxe = NULL;
	size_t rsnxe_len = 0;
	u_int16_t status;

	if (ic->ic_opmode != IEEE80211_M_STA || roam->active == 0 ||
	    roam->state != IEEE80211_FT_ROAM_WAIT_ACTION ||
	    len < IEEE80211_FT_ACTION_FIXED_LEN + IEEE80211_FT_ACTION_STATUS_LEN)
		return;

	if (frm[0] != IEEE80211_CATEG_FAST_BSS_TRANS ||
	    frm[1] != IEEE80211_FT_ACTION_RESPONSE)
		return;
	if (!IEEE80211_ADDR_EQ(frm + 2, ic->ic_myaddr) ||
	    !IEEE80211_ADDR_EQ(frm + 8, roam->target))
		return;
	if (!IEEE80211_ADDR_EQ(src->ni_macaddr, roam->current) &&
	    !IEEE80211_ADDR_EQ(src->ni_macaddr, roam->target))
		return;
	status = LE_READ_2(frm + 14);
	if (status != IEEE80211_STATUS_SUCCESS) {
		XYLog("%s: FT Action Response status %u, keeping current AP\n",
		    __func__, status);
		ieee80211_ft_roam_clear(ic);
		return;
	}

	p = frm + IEEE80211_FT_ACTION_FIXED_LEN + IEEE80211_FT_ACTION_STATUS_LEN;
	end = frm + len;
	while (p + 2 <= end) {
		if (p + 2 + p[1] > end)
			return;
		switch (p[0]) {
		case IEEE80211_ELEMID_RSN:
			rsne = p;
			break;
		case IEEE80211_ELEMID_MDE:
			mdie = p;
			break;
		case IEEE80211_ELEMID_FTE:
			ftie = p;
			break;
		case IEEE80211_ELEMID_RSNXE:
			rsnxe = p;
			rsnxe_len = 2 + p[1];
			break;
		}
		p += 2 + p[1];
	}
	if (rsne == NULL || mdie == NULL || ftie == NULL)
		return;

	memset(&parsed, 0, sizeof(parsed));
	if (ieee80211_ft_parse_mdie(&parsed, mdie) != 0 ||
	    ieee80211_ft_parse_ftie(&parsed, ftie, 0) != 0 ||
	    !parsed.ft_r1kh_id_valid ||
	    memcmp(parsed.ft_mdid, roam->mdid, IEEE80211_FT_MDID_LEN) != 0 ||
	    parsed.ft_r0kh_id_len != roam->r0kh_id_len ||
	    memcmp(parsed.ft_r0kh_id, roam->r0kh_id, roam->r0kh_id_len) != 0 ||
	    memcmp(ftie + 52, roam->snonce, EAPOL_KEY_NONCE_LEN) != 0 ||
	    ieee80211_ft_validate_rsn_pmkid(rsne, 2 + rsne[1],
	    roam->pmk_r0_name) != 0) {
		XYLog("%s: invalid FT Action Response from  %s \n",
		    __func__, ether_sprintf(src->ni_macaddr));
		ieee80211_ft_roam_clear(ic);
		return;
	}

	memcpy(roam->anonce, ftie + 20, EAPOL_KEY_NONCE_LEN);
	memcpy(roam->r1kh_id, parsed.ft_r1kh_id, IEEE80211_FT_R1KH_ID_LEN);
	roam->r1kh_id_valid = 1;
	ieee80211_ft_derive_r1(roam->pmk_r0, roam->pmk_r0_name,
	    roam->r1kh_id, ic->ic_myaddr, roam->pmk_r1, roam->pmk_r1_name);
	roam->pmk_r1_valid = 1;
	ieee80211_ft_derive_ptk(roam->pmk_r1, roam->target, ic->ic_myaddr,
	    roam->anonce, roam->snonce, &roam->ptk);
	roam->ptk_valid = 1;
	roam->state = IEEE80211_FT_ROAM_READY;
	ic->ic_mgt_timer = 0;

	target = ieee80211_find_node(ic, roam->target);
	if (target == NULL) {
		XYLog("%s: FT target  %s  disappeared\n", __func__,
		    ether_sprintf(roam->target));
		ieee80211_ft_roam_clear(ic);
		return;
	}
	XYLog("%s: FT Action Response accepted, PMKR1Name set, reassociating\n",
	    __func__);
	ieee80211_node_join_bss(ic, target);
}

int
ieee80211_newstate(struct ieee80211com *ic, enum ieee80211_state nstate,
    int mgt)
{
	struct _ifnet *ifp = &ic->ic_if;
	struct ieee80211_node *ni;
	enum ieee80211_state ostate;
	u_int rate;
#ifndef IEEE80211_STA_ONLY
	int s;
#endif

	ostate = ic->ic_state;
	if (ifp->if_flags & IFF_DEBUG)
		XYLog("%s: %s -> %s\n", ifp->if_xname,
		    ieee80211_state_name[ostate], ieee80211_state_name[nstate]);
	ic->ic_state = nstate;			/* state transition */
	ni = ic->ic_bss;			/* NB: no reference held */
	if (!(ic->ic_opmode == IEEE80211_M_STA &&
	    ostate == IEEE80211_S_ASSOC && nstate == IEEE80211_S_RUN &&
	    ni->ni_port_valid))
		ieee80211_set_link_state(ic, LINK_STATE_DOWN);
	ic->ic_xflags &= ~IEEE80211_F_TX_MGMT_ONLY;
	/*
	 * A cached SAE PMKSA that never reached a usable link means the AP did
	 * not honour the PMKID (or the PMK is stale). Drop it so the next
	 * attempt runs a fresh dragonfly exchange instead of looping on the
	 * same cached key.
	 */
	if (nstate == IEEE80211_S_SCAN && ostate > IEEE80211_S_SCAN &&
	    ni != NULL && ni->ni_sae.sae_pmk_cached && !ni->ni_port_valid) {
		if (ifp->if_flags & IFF_DEBUG)
			XYLog("%s: dropping unused SAE PMKSA for %s\n",
			    ifp->if_xname, ether_sprintf(ni->ni_macaddr));
		ieee80211_pmksa_remove_sae(ic, ni->ni_macaddr);
		ni->ni_sae.sae_pmk_cached = 0;
	}
	switch (nstate) {
	case IEEE80211_S_INIT:
		/*
		 * Interface down or an explicit stop supersedes any in-flight
		 * FT transition.  Without this, a later node_join could treat
		 * the stale WAIT_ACTION/READY state as an active transition.
		 */
		if (ic->ic_ft_roam.active != 0)
			ieee80211_ft_roam_clear(ic);
		/*
		 * If mgt = -1, driver is already partway down, so do
		 * not send management frames.
		 */
		switch (ostate) {
		case IEEE80211_S_INIT:
			break;
		case IEEE80211_S_RUN:
			if (mgt == -1)
				goto justcleanup;
			ieee80211_stop_ampdu_tx(ic, ni, mgt);
			ieee80211_ba_del(ni);
			switch (ic->ic_opmode) {
			case IEEE80211_M_STA:
				IEEE80211_SEND_MGMT(ic, ni,
				    IEEE80211_FC0_SUBTYPE_DISASSOC,
				    IEEE80211_REASON_ASSOC_LEAVE);
				break;
#ifndef IEEE80211_STA_ONLY
			case IEEE80211_M_HOSTAP:
				s = splnet();
				RB_FOREACH(ni, ieee80211_tree, &ic->ic_tree) {
					if (ni->ni_state != IEEE80211_STA_ASSOC)
						continue;
					IEEE80211_SEND_MGMT(ic, ni,
					    IEEE80211_FC0_SUBTYPE_DISASSOC,
					    IEEE80211_REASON_ASSOC_LEAVE);
				}
				splx(s);
				break;
#endif
			default:
				break;
			}
			/* FALLTHROUGH */
		case IEEE80211_S_ASSOC:
			if (mgt == -1)
				goto justcleanup;
			switch (ic->ic_opmode) {
			case IEEE80211_M_STA:
				IEEE80211_SEND_MGMT(ic, ni,
				    IEEE80211_FC0_SUBTYPE_DEAUTH,
				    IEEE80211_REASON_AUTH_LEAVE);
				break;
#ifndef IEEE80211_STA_ONLY
			case IEEE80211_M_HOSTAP:
				s = splnet();
				RB_FOREACH(ni, ieee80211_tree, &ic->ic_tree) {
					IEEE80211_SEND_MGMT(ic, ni,
					    IEEE80211_FC0_SUBTYPE_DEAUTH,
					    IEEE80211_REASON_AUTH_LEAVE);
				}
				splx(s);
				break;
#endif
			default:
				break;
			}
			/* FALLTHROUGH */
		case IEEE80211_S_AUTH:
		case IEEE80211_S_SCAN:
justcleanup:
#ifndef IEEE80211_STA_ONLY
			if (ic->ic_opmode == IEEE80211_M_HOSTAP)
				timeout_del(&ic->ic_rsn_timeout);
#endif
			ieee80211_ba_del(ni);
			timeout_del(&ic->ic_bgscan_timeout);
			ic->ic_bgscan_fail = 0;
			ic->ic_mgt_timer = 0;
			mq_purge(&ic->ic_mgtq);
			mq_purge(&ic->ic_pwrsaveq);
			ieee80211_free_allnodes(ic, 1);
			break;
		}
		ni->ni_rsn_supp_state = RSNA_SUPP_INITIALIZE;
		ni->ni_assoc_fail = 0;
		if (ic->ic_flags & IEEE80211_F_RSNON)
			ieee80211_crypto_clear_groupkeys(ic);
		break;
	case IEEE80211_S_SCAN:
		/*
		 * Beacon loss, a failed FT reassociation or a user scan starts
		 * a fresh selection.  Discard any pending over-the-DS state so
		 * a delayed Action Response cannot resurrect the old target.
		 */
		if (ic->ic_ft_roam.active != 0)
			ieee80211_ft_roam_clear(ic);
		ic->ic_flags &= ~IEEE80211_F_SIBSS;
		/* initialize bss for probe request */
		IEEE80211_ADDR_COPY(ni->ni_macaddr, etherbroadcastaddr);
		IEEE80211_ADDR_COPY(ni->ni_bssid, etherbroadcastaddr);
		ni->ni_rates = ic->ic_sup_rates[
			ieee80211_chan2mode(ic, ni->ni_chan)];
		ni->ni_associd = 0;
		ni->ni_rstamp = 0;
		ni->ni_rsn_supp_state = RSNA_SUPP_INITIALIZE;
		if (ic->ic_flags & IEEE80211_F_RSNON)
			ieee80211_crypto_clear_groupkeys(ic);
		switch (ostate) {
		case IEEE80211_S_INIT:
#ifndef IEEE80211_STA_ONLY
			if (ic->ic_opmode == IEEE80211_M_HOSTAP &&
			    ic->ic_des_chan != IEEE80211_CHAN_ANYC) {
				/*
				 * AP operation and we already have a channel;
				 * bypass the scan and startup immediately.
				 */
				ieee80211_create_ibss(ic, ic->ic_des_chan);
			} else
#endif
				ieee80211_begin_scan(ifp);
			break;
		case IEEE80211_S_SCAN:
			/* scan next */
			if (ic->ic_flags & IEEE80211_F_ASCAN) {
				IEEE80211_SEND_MGMT(ic, ni,
				    IEEE80211_FC0_SUBTYPE_PROBE_REQ, 0);
			}
			break;
		case IEEE80211_S_RUN:
			/* beacon miss */
			if (ifp->if_flags & IFF_DEBUG) {
				/* XXX bssid clobbered above */
				XYLog("%s: no recent beacons from %s;"
				    " rescanning\n", ifp->if_xname,
				    ether_sprintf(ic->ic_bss->ni_bssid));
			}
			timeout_del(&ic->ic_bgscan_timeout);
			ic->ic_bgscan_fail = 0;
			ieee80211_stop_ampdu_tx(ic, ni, mgt);
			ieee80211_free_allnodes(ic, 1);
			/* FALLTHROUGH */
		case IEEE80211_S_AUTH:
		case IEEE80211_S_ASSOC:
			/* timeout restart scan */
			ni = ieee80211_find_node(ic, ic->ic_bss->ni_macaddr);
			if (ni != NULL)
				ni->ni_fails++;
			ieee80211_begin_scan(ifp);
			break;
		}
		break;
	case IEEE80211_S_AUTH:
        ieee80211_clean_sta_bss_node(ic);
		/*
		 * Authentication to anything other than the pending FT target
		 * supersedes the transition.  The FT path itself enters AUTH
		 * with READY and the target BSSID and must keep its state.
		 */
		if (ic->ic_ft_roam.active != 0 &&
		    !(ic->ic_ft_roam.state == IEEE80211_FT_ROAM_READY &&
		      IEEE80211_ADDR_EQ(ic->ic_ft_roam.target, ni->ni_bssid)))
			ieee80211_ft_roam_clear(ic);
		if (ostate == IEEE80211_S_RUN)
			ieee80211_check_wpa_supplicant_failure(ic, ni);
		ni->ni_rsn_supp_state = RSNA_SUPP_INITIALIZE;
		if ((ic->ic_flags & IEEE80211_F_RSNON) &&
		    !(ic->ic_ft_roam.active != 0 &&
		      ic->ic_ft_roam.state == IEEE80211_FT_ROAM_READY &&
		      IEEE80211_ADDR_EQ(ic->ic_ft_roam.target,
			ni->ni_bssid)))
			ieee80211_crypto_clear_groupkeys(ic);
		/*
		 * FT reassociation must not run the AUTH exchange.  The target is
		 * already selected and PMK-R1/PTK were derived from the FT Action
		 * Response, so jump directly to the Reassociation state.
		 */
		if (ic->ic_ft_roam.active != 0 &&
		    ic->ic_ft_roam.state == IEEE80211_FT_ROAM_READY &&
		    IEEE80211_ADDR_EQ(ic->ic_ft_roam.target, ni->ni_bssid)) {
			ieee80211_new_state(ic, IEEE80211_S_ASSOC, -1);
			break;
		}
		switch (ostate) {
		case IEEE80211_S_INIT:
			if (ifp->if_flags & IFF_DEBUG)
				XYLog("%s: invalid transition %s -> %s\n",
				    ifp->if_xname, ieee80211_state_name[ostate],
				    ieee80211_state_name[nstate]);
			break;
		case IEEE80211_S_SCAN:
			/*
			 * A cached SAE PMKSA makes a new commit/confirm exchange
			 * unnecessary: associate with the PMKID and let the 4-way
			 * handshake run with the cached PMK.
			 */
			if (ieee80211_is_sae_akm(
			    (enum ieee80211_akm)ni->ni_rsnakms) &&
			    (ni->ni_flags & IEEE80211_NODE_PMKID) &&
			    ieee80211_pmksa_find(ic, ni, NULL) != NULL) {
				ieee80211_new_state(ic, IEEE80211_S_ASSOC, -1);
				break;
			}
			IEEE80211_SEND_MGMT(ic, ni,
			    IEEE80211_FC0_SUBTYPE_AUTH, 1);
			break;
		case IEEE80211_S_AUTH:
		case IEEE80211_S_ASSOC:
			switch (mgt) {
			case IEEE80211_FC0_SUBTYPE_AUTH:
				if (ic->ic_opmode == IEEE80211_M_STA) {
					IEEE80211_SEND_MGMT(ic, ni,
					    IEEE80211_FC0_SUBTYPE_AUTH,
					    IEEE80211_AUTH_OPEN_REQUEST);
				}
				break;
			case IEEE80211_FC0_SUBTYPE_DEAUTH:
				/* ignore and retry scan on timeout */
				break;
			}
			break;
		case IEEE80211_S_RUN:
			timeout_del(&ic->ic_bgscan_timeout);
			ic->ic_bgscan_fail = 0;
			ieee80211_stop_ampdu_tx(ic, ni, mgt);
			ieee80211_ba_del(ni);
			switch (mgt) {
			case IEEE80211_FC0_SUBTYPE_AUTH:
				IEEE80211_SEND_MGMT(ic, ni,
				    IEEE80211_FC0_SUBTYPE_AUTH, 2);
				ic->ic_state = ostate;	/* stay RUN */
				break;
			case IEEE80211_FC0_SUBTYPE_DEAUTH:
				/* try to reauth */
				IEEE80211_SEND_MGMT(ic, ni,
				    IEEE80211_FC0_SUBTYPE_AUTH, 1);
				break;
			}
			break;
		}
		break;
	case IEEE80211_S_ASSOC:
		switch (ostate) {
		case IEEE80211_S_INIT:
		case IEEE80211_S_SCAN:
		case IEEE80211_S_ASSOC:
			if (ifp->if_flags & IFF_DEBUG)
				XYLog("%s: invalid transition %s -> %s\n",
				    ifp->if_xname, ieee80211_state_name[ostate],
				    ieee80211_state_name[nstate]);
			break;
		case IEEE80211_S_AUTH:
		{
			int ft_reassoc = ic->ic_ft_roam.active != 0 &&
			    ic->ic_ft_roam.state == IEEE80211_FT_ROAM_READY &&
			    IEEE80211_ADDR_EQ(ic->ic_ft_roam.target,
				ni->ni_bssid);
			if (ft_reassoc)
				ic->ic_ft_roam.state =
				    IEEE80211_FT_ROAM_WAIT_REASSOC;
			IEEE80211_SEND_MGMT(ic, ni,
			    ft_reassoc ? IEEE80211_FC0_SUBTYPE_REASSOC_REQ :
				IEEE80211_FC0_SUBTYPE_ASSOC_REQ, 0);
			break;
		}
		case IEEE80211_S_RUN:
			ieee80211_stop_ampdu_tx(ic, ni, mgt);
			ieee80211_ba_del(ni);
			IEEE80211_SEND_MGMT(ic, ni,
			    IEEE80211_FC0_SUBTYPE_ASSOC_REQ, 1);
			break;
		}
		break;
	case IEEE80211_S_RUN:
		if (ic->ic_ft_roam.active != 0 &&
		    ic->ic_ft_roam.state == IEEE80211_FT_ROAM_COMPLETE)
			ieee80211_ft_roam_clear(ic);
		switch (ostate) {
		case IEEE80211_S_INIT:
			if (ic->ic_opmode == IEEE80211_M_MONITOR)
				break;
		case IEEE80211_S_AUTH:
		case IEEE80211_S_RUN:
			if (ifp->if_flags & IFF_DEBUG)
				XYLog("%s: invalid transition %s -> %s\n",
				    ifp->if_xname, ieee80211_state_name[ostate],
				    ieee80211_state_name[nstate]);
			break;
		case IEEE80211_S_SCAN:		/* adhoc/hostap mode */
		case IEEE80211_S_ASSOC:		/* infra mode */
			if (ni->ni_txrate >= ni->ni_rates.rs_nrates)
				panic("%s: bogus xmit rate %u setup",
				    __FUNCTION__, ni->ni_txrate);
			if (ifp->if_flags & IFF_DEBUG) {
				XYLog("%s: %s with %s ssid ",
				    ifp->if_xname,
				    ic->ic_opmode == IEEE80211_M_STA ?
				    "associated" : "synchronized",
				    ether_sprintf(ni->ni_bssid));
				ieee80211_print_essid(ic->ic_bss->ni_essid,
				    ni->ni_esslen);
				rate = ni->ni_rates.rs_rates[ni->ni_txrate] &
				    IEEE80211_RATE_VAL;
				XYLog(" channel %d",
				    ieee80211_chan2ieee(ic, ni->ni_chan));
				if (ni->ni_flags & IEEE80211_NODE_HT)
					XYLog(" start MCS %u", ni->ni_txmcs);
				else
					XYLog(" start %u%sMb",
					    rate / 2, (rate & 1) ? ".5" : "");
				XYLog(" %s preamble %s slot time%s%s%s%s\n",
				    (ic->ic_flags & IEEE80211_F_SHPREAMBLE) ?
					"short" : "long",
				    (ic->ic_flags & IEEE80211_F_SHSLOT) ?
					"short" : "long",
				    (ic->ic_flags & IEEE80211_F_USEPROT) ?
					" protection enabled" : "",
				    (ni->ni_flags & IEEE80211_NODE_HT) ?
					" HT enabled" : "",
                    (ni->ni_flags & IEEE80211_NODE_VHT) ?
                    " VHT enabled" : "",
                    (ni->ni_flags & IEEE80211_NODE_HE) ?
                    " HE enabled" : "");
			}
#if defined(AIRPORT_WCL)
            if (!(ic->ic_flags & IEEE80211_F_RSNON) || ni->ni_port_valid) {
#elif defined(USE_APPLE_SUPPLICANT)
            {
#elif (defined IO80211FAMILY_V2)
            if (ieee80211_is_8021x_akm((enum ieee80211_akm)ni->ni_rsnakms) ||
                !(ic->ic_flags & IEEE80211_F_RSNON)) {
#else
			if (!(ic->ic_flags & IEEE80211_F_RSNON)) {
#endif
				/*
				 * NB: When RSN is enabled, we defer setting
				 * the link up until the port is valid.
				 */
				ieee80211_set_link_state(ic, LINK_STATE_UP);
				ni->ni_assoc_fail = 0;
			}
            ni->ni_fails = 0;
            ni = ieee80211_find_node(ic, ni->ni_macaddr);
            if (ni)
                ni->ni_fails = 0;
			ic->ic_mgt_timer = 0;
			ieee80211_set_beacon_miss_threshold(ic);
			(*ifp->if_start)(ifp);
			break;
		}
		break;
	}
	return 0;
}

void
ieee80211_set_link_state(struct ieee80211com *ic, int nstate)
{
	struct _ifnet *ifp = &ic->ic_if;
    int link_state;

#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (ic->ic_opmode == IEEE80211_M_STA &&
        (ic->ic_flags & IEEE80211_F_RSNON) &&
        nstate == LINK_STATE_UP && ic->ic_state != IEEE80211_S_RUN)
        return;
#endif
    
	switch (ic->ic_opmode) {
#ifndef IEEE80211_STA_ONLY
	case IEEE80211_M_IBSS:
	case IEEE80211_M_HOSTAP:
		nstate = LINK_STATE_UNKNOWN;
		break;
#endif
	case IEEE80211_M_MONITOR:
		nstate = LINK_STATE_DOWN;
		break;
	default:
		break;
	}
    link_state = nstate;
    if (link_state != ifp->if_link_state) {
        ifp->if_link_state = link_state;
        if (link_state == LINK_STATE_UP) {
            XYLog("%s LINK_STATE_IS_UP\n", __FUNCTION__);
            ifp->controller->setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, ifp->controller->getCurrentMedium());
        } else {
            XYLog("%s LINK_STATE_IS_DOWN\n", __FUNCTION__);
            ifp->controller->setLinkStatus(kIONetworkLinkValid);
        }
    }
//	if (nstate != ifp->if_link_state) {
//		ifp->if_link_state = nstate;
//		if (LINK_STATE_IS_UP(nstate)) {
//			struct if_ieee80211_data ifie;
//			memset(&ifie, 0, sizeof(ifie));
//			ifie.ifie_nwid_len = ic->ic_bss->ni_esslen;
//			memcpy(ifie.ifie_nwid, ic->ic_bss->ni_essid,
//			    sizeof(ifie.ifie_nwid));
//			memcpy(ifie.ifie_addr, ic->ic_bss->ni_bssid,
//			    sizeof(ifie.ifie_addr));
//			ifie.ifie_channel = ieee80211_chan2ieee(ic,
//			    ic->ic_bss->ni_chan);
//			ifie.ifie_flags = ic->ic_flags;
//			ifie.ifie_xflags = ic->ic_xflags;
//			rtm_80211info(&ic->ic_if, &ifie);
//		}
//		if_link_state_change(ifp);
//	}
}

/* TTLM/MLD protocol helpers are compiled on every target. They stay inactive
 * on legacy hardware (sc_use_mld_api stays false there) but are referenced by
 * shared code paths that are compiled unconditionally. */
/* TTLM parsers adapted from Linux linux-6.12.y net/mac80211/mlme.c and
 * include/linux/ieee80211.h; Copyright (C) 2024 Intel Corporation, GPL-2.0.
 * Driver acceptance follows iwl_mvm_mld_can_neg_ttlm() (dual BSD/GPLv2).
 */
extern mbuf_t ieee80211_getmgmt(int, int, u_int);
extern int ieee80211_mgmt_output(struct _ifnet *, struct ieee80211_node *, mbuf_t, int);

static uint64_t
ieee80211_ttlm_now(void)
{
    struct timeval tv;
    getmicrouptime(&tv);
    return (uint64_t)tv.tv_sec * 1000000 + tv.tv_usec;
}

static uint16_t
ieee80211_ttlm_setup_links(struct ieee80211com *ic)
{
    uint16_t links = 0;
    for (int i = 0; i < ic->ic_mld_link_count; i++)
        if (ic->ic_mld_links[i].assoc_accepted &&
            ic->ic_mld_links[i].ni != NULL)
            links |= 1U << ic->ic_mld_links[i].ap_link_id;
    return links;
}

static uint16_t
ieee80211_ttlm_map(struct ieee80211com *ic)
{
    struct ieee80211_ttlm_state *t = &ic->ic_ttlm;
    uint16_t links = ieee80211_ttlm_setup_links(ic);
    if (t->adv_valid)
        links &= t->adv_map;
    if (t->neg_valid)
        links &= t->neg_map;
    return links;
}

uint8_t
ieee80211_ttlm_allowed_links(struct ieee80211com *ic)
{
    uint16_t map = ieee80211_ttlm_map(ic);
    uint8_t local = 0;
    if (!ic->ic_wcl_peer_is_mlo || !ic->ic_mld_link_count)
        return 1;
    for (int i = 0; i < ic->ic_mld_link_count; i++)
        if (map & (1U << ic->ic_mld_links[i].ap_link_id))
            local |= 1U << i;
    return local;
}

static int
ieee80211_tid_to_link_map_size_ok(const uint8_t *data, size_t len)
{
	const struct ieee80211_ttlm_elem *t2l = (const struct ieee80211_ttlm_elem *)data;
	uint8_t control, fixed = sizeof(*t2l), elem_len = 0;

	if (len < fixed)
		return false;

	control = t2l->control;

	if (control & IEEE80211_TTLM_CONTROL_SWITCH_TIME_PRESENT)
		elem_len += 2;
	if (control & IEEE80211_TTLM_CONTROL_EXPECTED_DUR_PRESENT)
		elem_len += 3;

	if (!(control & IEEE80211_TTLM_CONTROL_DEF_LINK_MAP)) {
		uint8_t bm_size;

		elem_len += 1;
		if (len < fixed + elem_len)
			return false;

		if (control & IEEE80211_TTLM_CONTROL_LINK_MAP_SIZE)
			bm_size = 1;
		else
			bm_size = 2;

		elem_len += __builtin_popcount(t2l->optional[0]) * bm_size;
	}

	return len >= fixed + elem_len;
}

static uint16_t
ieee80211_get_ttlm(uint8_t bm_size, uint8_t *data)
{
	if (bm_size == 1)
		return *data;
	else
		return LE_READ_2(data);
}

static int
ieee80211_parse_neg_ttlm(struct ieee80211com *ic,
			 const struct ieee80211_ttlm_elem *ttlm,
			 struct ieee80211_neg_ttlm *neg_ttlm,
			 uint8_t *direction)
{
	uint8_t control, link_map_presence, map_size, tid;
	uint8_t *pos;

	/* The element size was already validated in
	 * ieee80211_tid_to_link_map_size_ok()
	 */
	pos = (uint8_t *)ttlm->optional;

	control = ttlm->control;

	/* mapping switch time and expected duration fields are not expected
	 * in case of negotiated TTLM
	 */
	if (control & (IEEE80211_TTLM_CONTROL_SWITCH_TIME_PRESENT |
		       IEEE80211_TTLM_CONTROL_EXPECTED_DUR_PRESENT)) {

		return -EINVAL;
	}

	if (control & IEEE80211_TTLM_CONTROL_DEF_LINK_MAP) {
		for (tid = 0; tid < IEEE80211_TTLM_NUM_TIDS; tid++) {
			neg_ttlm->downlink[tid] = ieee80211_ttlm_setup_links(ic);
			neg_ttlm->uplink[tid] = ieee80211_ttlm_setup_links(ic);
		}
		*direction = IEEE80211_TTLM_DIRECTION_BOTH;
		return 0;
	}

	*direction = (control & IEEE80211_TTLM_CONTROL_DIRECTION);
	if (*direction != IEEE80211_TTLM_DIRECTION_DOWN &&
	    *direction != IEEE80211_TTLM_DIRECTION_UP &&
	    *direction != IEEE80211_TTLM_DIRECTION_BOTH)
		return -EINVAL;

	link_map_presence = *pos;
	pos++;

	if (control & IEEE80211_TTLM_CONTROL_LINK_MAP_SIZE)
		map_size = 1;
	else
		map_size = 2;

	for (tid = 0; tid < IEEE80211_TTLM_NUM_TIDS; tid++) {
		uint16_t map;

		if (link_map_presence & (1U << tid)) {
			map = ieee80211_get_ttlm(map_size, pos);
			if (!map) {

				return -EINVAL;
			}
			pos += map_size;
		} else {
			map = 0;
		}

		switch (*direction) {
		case IEEE80211_TTLM_DIRECTION_BOTH:
			neg_ttlm->downlink[tid] = map;
			neg_ttlm->uplink[tid] = map;
			break;
		case IEEE80211_TTLM_DIRECTION_DOWN:
			neg_ttlm->downlink[tid] = map;
			break;
		case IEEE80211_TTLM_DIRECTION_UP:
			neg_ttlm->uplink[tid] = map;
			break;
		default:
			return -EINVAL;
		}
	}
	return 0;
}

static int
ieee80211_parse_adv_t2l(struct ieee80211com *ic,
			const struct ieee80211_ttlm_elem *ttlm,
			struct ieee80211_adv_ttlm_info *ttlm_info)
{
	/* The element size was already validated in
	 * ieee80211_tid_to_link_map_size_ok()
	 */
	uint8_t control, link_map_presence, map_size, tid;
	uint8_t *pos;

	memset(ttlm_info, 0, sizeof(*ttlm_info));
	pos = (uint8_t *)ttlm->optional;
	control	= ttlm->control;

	if ((control & IEEE80211_TTLM_CONTROL_DEF_LINK_MAP) ||
	    !(control & IEEE80211_TTLM_CONTROL_SWITCH_TIME_PRESENT))
		return 0;

	if ((control & IEEE80211_TTLM_CONTROL_DIRECTION) !=
	    IEEE80211_TTLM_DIRECTION_BOTH) {

		return -EINVAL;
	}

	link_map_presence = *pos;
	pos++;

	ttlm_info->switch_time = LE_READ_2(pos);

	/* Since ttlm_info->switch_time == 0 means no switch time, bump it
	 * by 1.
	 */
	if (!ttlm_info->switch_time)
		ttlm_info->switch_time = 1;

	pos += 2;

	if (control & IEEE80211_TTLM_CONTROL_EXPECTED_DUR_PRESENT) {
		ttlm_info->duration = pos[0] | pos[1] << 8 | pos[2] << 16;
		pos += 3;
	}

	if (control & IEEE80211_TTLM_CONTROL_LINK_MAP_SIZE)
		map_size = 1;
	else
		map_size = 2;

	/* According to Draft P802.11be_D3.0 clause 35.3.7.1.7, an AP MLD shall
	 * not advertise a TID-to-link mapping that does not map all TIDs to the
	 * same link set, reject frame if not all links have mapping
	 */
	if (link_map_presence != 0xff) {

		return -EINVAL;
	}

	ttlm_info->map = ieee80211_get_ttlm(map_size, pos);
	if (!ttlm_info->map) {

		return -EINVAL;
	}

	pos += map_size;

	for (tid = 1; tid < 8; tid++) {
		uint16_t map = ieee80211_get_ttlm(map_size, pos);

		if (map != ttlm_info->map) {

			return -EINVAL;
		}

		pos += map_size;
	}
	return 0;
}

static int
ieee80211_ttlm_can_negotiate(struct ieee80211com *ic,
    const struct ieee80211_neg_ttlm *map)
{
    uint16_t links = map->downlink[0];
    if (!links || (links & ~ieee80211_ttlm_setup_links(ic)))
        return EINVAL;
    /* iwl_mvm_mld_can_neg_ttlm(): identical UL/DL link sets for every TID. */
    for (int i = 0; i < IEEE80211_TTLM_NUM_TIDS; i++)
        if (map->downlink[i] != map->uplink[i] || map->uplink[i] != links)
            return EINVAL;
    return 0;
}

static int
ieee80211_ttlm_parse_neg(struct ieee80211com *ic, const uint8_t *ies,
    size_t len, struct ieee80211_neg_ttlm *map)
{
    unsigned count = 0, directions = 0;
    memset(map, 0, sizeof(*map));
    for (size_t off = 0; off < len;) {
        if (len - off < 2 || ies[off + 1] > len - off - 2)
            return EINVAL;
        size_t size = ies[off + 1] + 2;
        if (ies[off] == IEEE80211_ELEMID_EXTENSION && size >= 3 &&
            ies[off + 2] == IEEE80211_ELEMID_EXT_TID_TO_LINK_MAPPING) {
            uint8_t direction;
            if (++count > 2 ||
                !ieee80211_tid_to_link_map_size_ok(ies + off + 3, size - 3) ||
                ieee80211_parse_neg_ttlm(ic,
                    (const struct ieee80211_ttlm_elem *)(ies + off + 3), map, &direction))
                return EINVAL;
            unsigned bits = direction == IEEE80211_TTLM_DIRECTION_BOTH ? 3 : 1U << direction;
            if (directions & bits)
                return EINVAL;
            directions |= bits;
        }
        off += size;
    }
    return count ? ieee80211_ttlm_can_negotiate(ic, map) : ENOENT;
}

static void ieee80211_ttlm_timeout(void *);

static void
ieee80211_ttlm_schedule(struct ieee80211com *ic)
{
    if (!ic->ic_ttlm.initialized) {
        timeout_set(&ic->ic_ttlm.timer, ieee80211_ttlm_timeout, ic);
        ic->ic_ttlm.initialized = 1;
    }
    if (ic->ic_ttlm_schedule)
        ic->ic_ttlm_schedule(ic);
}

static void
ieee80211_ttlm_timeout(void *arg)
{
    ieee80211_ttlm_schedule((struct ieee80211com *)arg);
}

void
ieee80211_ttlm_reset(struct ieee80211com *ic)
{
    if (ic->ic_ttlm.initialized)
        timeout_free(&ic->ic_ttlm.timer);
    uint32_t epoch = ic->ic_ttlm.epoch + 1;
    memset(&ic->ic_ttlm, 0, sizeof(ic->ic_ttlm));
    ic->ic_ttlm.epoch = epoch;
}

static int
ieee80211_ttlm_send(struct ieee80211com *ic, uint8_t action,
    uint8_t token, uint16_t status, uint16_t map)
{
    uint8_t body[24], *pos = body;
    *pos++ = IEEE80211_CATEG_PROT_EHT;
    *pos++ = action;
    if (action != IEEE80211_ACTION_TID_TO_LINK_MAPPING_TEARDOWN)
        *pos++ = token;
    if (action == IEEE80211_ACTION_TID_TO_LINK_MAPPING_RESP) {
        LE_WRITE_2(pos, status);
        pos += 2;
    }
    if (action == IEEE80211_ACTION_TID_TO_LINK_MAPPING_REQ) {
        *pos++ = IEEE80211_ELEMID_EXTENSION;
        *pos++ = 19;
        *pos++ = IEEE80211_ELEMID_EXT_TID_TO_LINK_MAPPING;
        *pos++ = IEEE80211_TTLM_DIRECTION_BOTH;
        *pos++ = 0xff;
        for (int i = 0; i < 8; i++) {
            LE_WRITE_2(pos, map);
            pos += 2;
        }
    }
    size_t len = pos - body;
    mbuf_t m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, len);
    if (m == NULL)
        return ENOMEM;
    memcpy(mbuf_data(m), body, len);
    mbuf_setlen(m, len);
    mbuf_pkthdr_setlen(m, len);
    struct ieee80211_node *ni = ic->ic_bss;
    ieee80211_ref_node(ni);
    int err = ieee80211_mgmt_output((struct _ifnet *)ic, ni, m, IEEE80211_FC0_SUBTYPE_ACTION);
    if (err)
        ieee80211_release_node(ic, ni);
    return err;
}

int
ieee80211_ttlm_request(struct ieee80211com *ic, uint16_t map)
{
    struct ieee80211_ttlm_state *t = &ic->ic_ttlm;
    if (!ic->ic_wcl_peer_is_mlo || ic->ic_state != IEEE80211_S_RUN ||
        !ic->ic_bss->ni_port_valid || !ic->ic_ttlm_apply ||
        !(ic->ic_bss->ni_mld_capa_ops & IEEE80211_MLD_CAP_OP_TTLM_MASK))
        return ENOTSUP;
    if (!map || (map & ~ieee80211_ttlm_setup_links(ic)) ||
        (t->adv_valid && !(map & t->adv_map)))
        return EINVAL;
    if (t->waiting || t->event)
        return EBUSY;
    t->requested_map = map;
    t->event = 3; /* Send from the firmware work loop. */
    ieee80211_ttlm_schedule(ic);
    return 0;
}

void
ieee80211_ttlm_receive(struct ieee80211com *ic, struct ieee80211_node *ni,
    const uint8_t *ies, size_t len, int association)
{
    struct ieee80211_ttlm_state *t = &ic->ic_ttlm;
    struct ieee80211_adv_ttlm_info adv = {};
    unsigned found = 0;
    if (!ic->ic_wcl_peer_is_mlo || !ic->ic_ttlm_apply ||
        !ic->ic_bss || !IEEE80211_ADDR_EQ(ni->ni_bssid, ic->ic_bss->ni_bssid) ||
        (!association && ic->ic_state != IEEE80211_S_RUN))
        return;
    for (size_t off = 0; off < len;) {
        if (len - off < 2 || ies[off + 1] > len - off - 2)
            return;
        size_t size = ies[off + 1] + 2;
        if (ies[off] == IEEE80211_ELEMID_EXTENSION && size >= 3 &&
            ies[off + 2] == IEEE80211_ELEMID_EXT_TID_TO_LINK_MAPPING) {
            const struct ieee80211_ttlm_elem *elem =
                (const struct ieee80211_ttlm_elem *)(ies + off + 3);
            if (++found > 2 || !ieee80211_tid_to_link_map_size_ok(ies + off + 3, size - 3))
                return;
            if (association && !(elem->control & IEEE80211_TTLM_CONTROL_SWITCH_TIME_PRESENT)) {
                struct ieee80211_neg_ttlm map;
                if (ieee80211_ttlm_parse_neg(ic, ies, len, &map)) {
                    t->disconnect = 1;
                    ieee80211_ttlm_schedule(ic);
                    return;
                }
                adv.map = map.downlink[0];
                break;
            }
            struct ieee80211_adv_ttlm_info parsed;
            if (ieee80211_parse_adv_t2l(ic, elem, &parsed)) {
                t->disconnect = 1;
                ieee80211_ttlm_schedule(ic);
                return;
            }
            if (parsed.switch_time)
                adv = parsed;
        }
        off += size;
    }
    if (!found || !adv.map) {
        if (t->adv_valid || t->switch_at) {
            t->adv_valid = 0;
            t->switch_at = t->expire_at = 0;
            memset(&t->advertised, 0, sizeof(t->advertised));
            t->dirty = 1;
            ieee80211_ttlm_schedule(ic);
        }
        return;
    }
    adv.map &= ieee80211_ttlm_setup_links(ic);
    if (!adv.map) {
        t->disconnect = 1;
        ieee80211_ttlm_schedule(ic);
        return;
    }
    if (adv.map == t->advertised.map && adv.switch_time == t->advertised.switch_time)
        return;
    uint16_t delay = adv.switch_time ?
        (uint16_t)(adv.switch_time - (uint16_t)(LE_READ_4(ni->ni_tstamp) >> 10)) : 0;
    if (delay > 0xff00)
        return;
    t->advertised = adv;
    uint64_t usec = (uint64_t)delay * 1024;
    /* Linux prepares advertised link switching 100 ms ahead of the TSF. */
    uint64_t now = ieee80211_ttlm_now();
    t->switch_at = now + (usec > 100000 ? usec - 100000 : 1);
    t->next_expire_at = adv.duration ? now + usec + (uint64_t)adv.duration * 1024 : 0;
    ieee80211_ttlm_schedule(ic);
}

void
ieee80211_ttlm_action(struct ieee80211com *ic, struct ieee80211_node *ni,
    const uint8_t *frm, size_t len)
{
    struct ieee80211_ttlm_state *t = &ic->ic_ttlm;
    if (!ic->ic_wcl_peer_is_mlo || !ic->ic_ttlm_apply ||
        ic->ic_state != IEEE80211_S_RUN || !ic->ic_bss->ni_port_valid ||
        ieee80211_mld_primary_node(ic, ni) != ic->ic_bss || len < 2 || frm[0] != IEEE80211_CATEG_PROT_EHT)
        return;
    if (frm[1] == IEEE80211_ACTION_TID_TO_LINK_MAPPING_TEARDOWN) {
        t->event = 2;
        ieee80211_ttlm_schedule(ic);
        return;
    }
    if (len < 3)
        return;
    if (frm[1] == IEEE80211_ACTION_TID_TO_LINK_MAPPING_REQ) {
        struct ieee80211_neg_ttlm map;
        if (t->busy || t->event || t->waiting ||
            ieee80211_ttlm_parse_neg(ic, frm + 3, len - 3, &map) ||
            (t->adv_valid && !(map.downlink[0] & t->adv_map))) {
            ieee80211_ttlm_send(ic, IEEE80211_ACTION_TID_TO_LINK_MAPPING_RESP,
                frm[2], IEEE80211_STATUS_DENIED_TID_TO_LINK_MAPPING, 0);
            return;
        }
        t->candidate = map;
        t->token = frm[2];
        t->event = 1;
    } else if (frm[1] == IEEE80211_ACTION_TID_TO_LINK_MAPPING_RESP) {
        if (len < 5 || !t->waiting || frm[2] != t->dialog)
            return;
        uint16_t status = LE_READ_2(frm + 3);
        t->waiting = 0;
        t->response_at = 0;
        if (status == IEEE80211_STATUS_PREF_TID_TO_LINK_MAPPING_SUGGESTED && !t->retry &&
            !ieee80211_ttlm_parse_neg(ic, frm + 5, len - 5, &t->candidate)) {
            t->requested_map = t->candidate.downlink[0];
            t->retry = 1;
            t->event = 3;
        } else if (!status) {
            t->event = 4;
        } else {
            t->disconnect = 1;
        }
    } else {
        return;
    }
    ieee80211_ttlm_schedule(ic);
}

void
ieee80211_ttlm_task(struct ieee80211com *ic)
{
    struct ieee80211_ttlm_state *t = &ic->ic_ttlm;
    if (!t->initialized || !ic->ic_wcl_peer_is_mlo || !ic->ic_ttlm_apply ||
        ic->ic_state != IEEE80211_S_RUN || t->busy)
        return;
    uint64_t now = ieee80211_ttlm_now();
    if (t->waiting && t->response_at && now >= t->response_at)
        t->disconnect = 1;
    if (t->disconnect) {
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        return;
    }
    uint8_t event = t->event;
    t->event = 0;
    if (event == 3) {
        if (++t->dialog == 0)
            ++t->dialog;
        if (ieee80211_ttlm_send(ic,
            IEEE80211_ACTION_TID_TO_LINK_MAPPING_REQ, t->dialog,
            IEEE80211_STATUS_SUCCESS, t->requested_map)) {
            ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
            return;
        }
        t->waiting = 1;
        t->response_at = now + 200000; /* Linux negotiated TTLM response timeout. */
    }
    uint16_t old_adv = t->adv_map, old_neg = t->neg_map;
    uint8_t old_av = t->adv_valid, old_nv = t->neg_valid;
    if (t->switch_at && now >= t->switch_at) {
        t->adv_map = t->advertised.map;
        t->adv_valid = 1;
        t->neg_valid = 0;
        t->switch_at = 0;
        t->expire_at = t->next_expire_at;
        t->waiting = t->retry = 0;
        t->response_at = 0;
        t->dirty = 1;
    }
    if (t->expire_at && now >= t->expire_at) {
        t->expire_at = 0;
        t->adv_valid = 0;
        t->dirty = 1;
    }
    if ((event == 1 || event == 4) && t->adv_valid &&
        !((event == 1 ? t->candidate.downlink[0] : t->requested_map) & t->adv_map)) {
        if (event == 1) {
            ieee80211_ttlm_send(ic, IEEE80211_ACTION_TID_TO_LINK_MAPPING_RESP,
                    t->token, IEEE80211_STATUS_DENIED_TID_TO_LINK_MAPPING, 0);
            event = 0;
        } else {
            ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
            return;
        }
    }
    if (event == 1 || event == 4) {
        t->neg_map = event == 1 ? t->candidate.downlink[0] : t->requested_map;
        t->neg_valid = 1;
        t->dirty = 1;
    } else if (event == 2) {
        t->neg_valid = t->waiting = t->retry = 0;
        t->response_at = 0;
        t->dirty = 1;
    }
    if (t->dirty) {
        t->busy = 1;
        uint32_t epoch = t->epoch;
        int err = ic->ic_ttlm_apply(ic, ieee80211_ttlm_map(ic));
        if (epoch != t->epoch)
            return;
        t->busy = 0;
        if (err) {
            t->adv_map = old_adv; t->neg_map = old_neg;
            t->adv_valid = old_av; t->neg_valid = old_nv;
            if (event == 1)
                ieee80211_ttlm_send(ic, IEEE80211_ACTION_TID_TO_LINK_MAPPING_RESP,
                    t->token, IEEE80211_STATUS_DENIED_TID_TO_LINK_MAPPING, 0);
            ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
            return;
        }
        t->dirty = 0;
        if (event == 1)
            ieee80211_ttlm_send(ic, IEEE80211_ACTION_TID_TO_LINK_MAPPING_RESP,
                t->token, IEEE80211_STATUS_SUCCESS, 0);
        if (event == 4)
            t->retry = 0;
    }
    uint64_t next = 0;
    uint64_t deadlines[] = { t->switch_at, t->expire_at, t->response_at };
    for (unsigned i = 0; i < 3; i++)
        if (deadlines[i] && (!next || deadlines[i] < next))
            next = deadlines[i];
    timeout_del(&t->timer);
    if (next)
        timeout_add_msec(&t->timer, (unsigned)((next > now ? next - now : 0) / 1000 + 1));
}
