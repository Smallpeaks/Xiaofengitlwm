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
/*    $OpenBSD: if_iwx.c,v 1.45 2020/10/11 07:05:28 mpi Exp $    */

/*
 * Copyright (c) 2014, 2016 genua gmbh <info@genua.de>
 *   Author: Stefan Sperling <stsp@openbsd.org>
 * Copyright (c) 2014 Fixup Software Ltd.
 * Copyright (c) 2017, 2019, 2020 Stefan Sperling <stsp@openbsd.org>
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

/*-
 * Based on BSD-licensed source modules in the Linux iwlwifi driver,
 * which were used as the reference documentation for this implementation.
 *
 ******************************************************************************
 *
 * This file is provided under a dual BSD/GPLv2 license.  When using or
 * redistributing this file, you may do so under either license.
 *
 * GPL LICENSE SUMMARY
 *
 * Copyright(c) 2017 Intel Deutschland GmbH
 * Copyright(c) 2018 - 2019 Intel Corporation
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of version 2 of the GNU General Public License as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * BSD LICENSE
 *
 * Copyright(c) 2017 Intel Deutschland GmbH
 * Copyright(c) 2018 - 2019 Intel Corporation
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *  * Neither the name Intel Corporation nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 *****************************************************************************
 */

/*-
 * Copyright (c) 2007-2010 Damien Bergamini <damien.bergamini@free.fr>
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

#ifdef AIRPORT_WCL
#include "../../AirportItlwm/WCL/WCL.hpp"
#endif
#include "ItlIwx.hpp"

/*
 * Diagnostic ring kept in the IORegistry: survives the tiny kernel printf
 * buffer, and readable with plain ioreg without root.
 */
static char iwx_diag_buf[4096];
static size_t iwx_diag_len;

void
iwx_diag_add(IOService *svc, const char *line)
{
    size_t n;

    if (line == NULL)
        return;
    n = strlen(line);
    if (iwx_diag_len + n + 2 >= sizeof(iwx_diag_buf))
        iwx_diag_len = 0;
    if (iwx_diag_len != 0)
        iwx_diag_buf[iwx_diag_len++] = '\n';
    memcpy(iwx_diag_buf + iwx_diag_len, line, n);
    iwx_diag_len += n;
    iwx_diag_buf[iwx_diag_len] = 0;
    if (svc != NULL)
        svc->setProperty("AirportItlwm-DiagLog", iwx_diag_buf);
}

#include "if_iwxapi86.h"
#include <linux/types.h>
#include <linux/kernel.h>
#include <FwData.h>
#include <crypto/sha1.h>

__attribute__((used)) static const char kXiaofengHalCopyright[] =
    "Copyright © 2026 Xiaofeng. All rights reserved.";
__attribute__((used)) static const char kXiaofengHalCreated[] =
    "Created by Xiaofeng on 2026/11/8.";

#include <IOKit/IOInterruptController.h>
#include <IOKit/IOCommandGate.h>
#include <IOKit/network/IONetworkMedium.h>
#include <net/ethernet.h>
#include <net/if_llc.h>

#include <sys/_task.h>
#include <sys/pcireg.h>
#include <net80211/ieee80211_priv.h>

static bool iwx_valid_mcc(const char *mcc);
static bool iwx_resolved_mcc(const char *mcc);
static void iwx_setkey_queue_reset(struct iwx_softc *sc);

#define super ItlHalService
OSDefineMetaClassAndStructors(ItlIwx, ItlHalService)

#define DEVNAME(_s)    ((_s)->sc_dev.dv_xname)

/*
 * Country requested from the firmware when nothing else names one (see the
 * regulatory block in iwx_init_hw). Wi-Fi 7 family only; "-itlwm_lar" turns
 * it off, "itlwm_cc=XX" replaces it.
 */
#define IWX_DEFAULT_MCC "US"

#define IC2IFP(_ic_) (&(_ic_)->ic_if)

static void
iwx_scan_state_reset(struct iwx_softc *sc)
{
    sc->sc_scan_generation++;
    sc->sc_scan_task_generation = 0;
    sc->sc_scan_task_device_generation = 0;
    sc->sc_scan_next_channel = 0;
    sc->sc_scan_batch = 0;
    sc->sc_scan_active = 0;
    sc->sc_scan_batch_pending = 0;
    sc->sc_scan_bgscan = 0;
    sc->sc_scan_wcl_owned = 0;
    sc->sc_scan_wcl_join = 0;
}

struct iwx_deferred_eapol {
    struct task task;
    struct iwx_softc *sc;
    struct ieee80211_node *ni;
    mbuf_t m;
    int generation;
};

static void
iwx_process_deferred_eapol(struct iwx_deferred_eapol *deferred)
{
    struct iwx_softc *sc = deferred->sc;
    struct ieee80211com *ic = &sc->sc_ic;

    if (deferred->generation == sc->sc_generation &&
        !(sc->sc_flags & IWX_FLAG_SHUTDOWN)) {
        ieee80211_eapol_key_input(ic, deferred->m, deferred->ni);
    } else
        mbuf_freem(deferred->m);
    deferred->m = NULL;
    ieee80211_release_node(ic, deferred->ni);
    deferred->ni = NULL;
}

void ItlIwx::
iwx_deferred_eapol_task(void *arg)
{
    struct iwx_deferred_eapol *deferred = (struct iwx_deferred_eapol *)arg;
    ItlIwx *that = container_of(deferred->sc, ItlIwx, com);
    IOReturn result = that->getMainCommandGate()->runAction(
        [](OSObject *, void *arg0, void *, void *, void *) -> IOReturn {
            iwx_process_deferred_eapol((struct iwx_deferred_eapol *)arg0);
            return kIOReturnSuccess;
        }, deferred);

    if (result != kIOReturnSuccess) {
        if (deferred->m)
            mbuf_freem(deferred->m);
        if (deferred->ni)
            ieee80211_release_node(&deferred->sc->sc_ic, deferred->ni);
    }
    IOFree(deferred, sizeof(*deferred));
}

static void
iwx_defer_eapol_key_input(struct ieee80211com *ic, mbuf_t m,
    struct ieee80211_node *ni)
{
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    struct iwx_deferred_eapol *deferred =
        (struct iwx_deferred_eapol *)IOMalloc(sizeof(*deferred));

    if (!deferred) {
        mbuf_freem(m);
        return;
    }
    deferred->sc = sc;
    deferred->ni = ieee80211_ref_node(ni);
    deferred->m = m;
    deferred->generation = sc->sc_generation;
    task_set(&deferred->task, ItlIwx::iwx_deferred_eapol_task, deferred,
        "iwx_deferred_eapol");
    if (!task_add(sc->sc_nswq, &deferred->task)) {
        ieee80211_release_node(ic, deferred->ni);
        mbuf_freem(m);
        IOFree(deferred, sizeof(*deferred));
    }
}

enum iwx_rx_drop_reason {
    IWX_RX_DROP_DESC_SIZE = 0,
    IWX_RX_DROP_CRC,
    IWX_RX_DROP_MON_SHORT,
    IWX_RX_DROP_MGT_SHORT,
    IWX_RX_DROP_MPDU_BOUND,
    IWX_RX_DROP_TRAILER,
    IWX_RX_DROP_BAND,
    IWX_RX_DROP_CHAN,
    IWX_RX_DROP_HWDECRYPT,
    IWX_RX_DROP_DUP,
};

/* The diagnostics ring itself is a WCL-only facility. */
#ifdef AIRPORT_WCL
static const char *const iwx_rx_drop_names[] = {
    "desc-size",
    "crc-overrun",
    "monitor-short",
    "management-short",
    "mpdu-bound",
    "trailer",
    "bad-band",
    "no-channel",
    "hwdecrypt",
    "duplicate",
};

static void
iwx_record_rx_mpdu_drop(struct iwx_softc *sc, uint32_t reason,
    const struct iwx_rx_mpdu_desc *desc, size_t desc_size,
    size_t packet_len, const uint8_t *pktdata)
{
    if (reason < nitems(sc->sc_rx_drop_count))
        sc->sc_rx_drop_count[reason]++;
    sc->sc_rx_last_drop = reason;
    sc->sc_rx_last_status = desc ? le32toh(desc->status) : 0;
    sc->sc_rx_last_macflags = desc ?
        (desc->mac_flags1 | (desc->mac_flags2 << 8) |
         (desc->amsdu_info << 16) | (desc->mac_phy_idx << 24)) : 0;
    sc->sc_rx_last_mpdu_len = desc ? le16toh(desc->mpdu_len) : 0;
    sc->sc_rx_last_packet_len = (uint32_t)packet_len;
    sc->sc_rx_last_channel = desc ? desc->v3.channel : 0;
    sc->sc_rx_last_band = 0;
    sc->sc_rx_last_frame0 = 0;
    if (desc) {
        if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_BAND_IN_RX_DATA))
            sc->sc_rx_last_band = (desc->mac_phy_idx & IWX_RX_MPDU_BAND_MASK) >>
                IWX_RX_MPDU_BAND_POS;
        else
            sc->sc_rx_last_band = desc->v3.channel > 14 ?
                IWX_PHY_BAND_5 : IWX_PHY_BAND_24;
        const uint8_t *frame = pktdata + desc_size;
        if (pktdata && packet_len >= desc_size + sizeof(uint32_t))
            memcpy(&sc->sc_rx_last_frame0, frame, sizeof(uint32_t));
    }
}

static void
iwx_record_diagnostic(struct iwx_softc *sc, const char *event,
    const char *function, int line, int error, uint32_t command,
    int old_state = -1, int next_state = -1,
    const struct iwx_rx_packet *response = nullptr, uint32_t raw_status = 0)
{
    uint32_t sequence = __sync_add_and_fetch(&sc->sc_diagnostic_sequence, 1);
    struct iwx_diagnostic *record = &sc->sc_diagnostics[(sequence - 1) % 32];
    __atomic_store_n(&record->sequence, 0, __ATOMIC_RELEASE);
    clock_get_uptime(&record->uptime);
    record->event = event;
    record->function = function;
    record->line = line;
    record->error = error;
    record->command = command;
    record->generation = sc->sc_generation;
    record->flags = sc->sc_flags;
    record->state = old_state >= 0 ? old_state : sc->sc_ic.ic_state;
    record->next_state = next_state >= 0 ? next_state : sc->ns_nstate;
    record->if_flags = sc->sc_ic.ic_if.if_flags;
    record->mac_reconfig = sc->sc_ic.ic_wcl_mac_reconfig;
    record->response_length = response ? iwx_rx_packet_payload_len(response) : 0;
    record->response_flags = response ? response->hdr.group_id : 0;
    record->raw_status = raw_status;
    record->tx_protected = -1;
    record->response_word0 = record->response_word1 = 0;
    if (record->response_length >= sizeof(uint32_t))
        memcpy(&record->response_word0, response->data, sizeof(uint32_t));
    if (record->response_length >= 2 * sizeof(uint32_t))
        memcpy(&record->response_word1, response->data + sizeof(uint32_t), sizeof(uint32_t));
    __atomic_store_n(&record->sequence, sequence, __ATOMIC_RELEASE);
}

static void
iwx_publish_diagnostics(struct iwx_softc *sc)
{
    // IRQ producers only write fixed storage; publish properties on the workloop.
    for (unsigned int i = 0; i < 32; i++) {
        const struct iwx_diagnostic *slot = &sc->sc_diagnostics[i];
        uint32_t sequence = __atomic_load_n(&slot->sequence, __ATOMIC_ACQUIRE);
        if (!sequence)
            continue;
        struct iwx_diagnostic record = *slot;
        __sync_synchronize();
        if (sequence != __atomic_load_n(&slot->sequence, __ATOMIC_ACQUIRE))
            continue;
        char key[48], value[384];
        uint64_t nanos;
        absolutetime_to_nanoseconds(record.uptime, &nanos);
        snprintf(key, sizeof(key), "AirportItlwm-Diagnostic%02u", i);
        snprintf(value, sizeof(value),
            "seq=%u uptime_us=%llu event=%s source=%s:%d error=%d raw_status=0x%x cmd=0x%08x gen=%d flags=0x%x state=%d next=%d ifflags=0x%x mac_reconfig=%d response_flags=0x%x rxlen=%u txprotected=%d word0=0x%08x word1=0x%08x",
            sequence, nanos / 1000, record.event, record.function, record.line,
            record.error, record.raw_status, record.command, record.generation, record.flags,
            record.state, record.next_state, record.if_flags, record.mac_reconfig,
            record.response_flags, record.response_length,
            record.tx_protected,
            le32toh(record.response_word0), le32toh(record.response_word1));
        sc->sc_pcitag->setProperty(key, value);
    }
    sc->sc_pcitag->setProperty("AirportItlwm-DiagnosticSequence",
        __atomic_load_n(&sc->sc_diagnostic_sequence, __ATOMIC_ACQUIRE), 32);
    sc->sc_pcitag->setProperty("AirportItlwm-CmdErrorStage",
        sc->sc_cmd_error_stage, 32);
    for (uint32_t i = 0; i < nitems(sc->sc_rx_drop_count); i++) {
        char key[40];
        snprintf(key, sizeof(key), "AirportItlwm-RxDrop%02u", i);
        sc->sc_pcitag->setProperty(key, sc->sc_rx_drop_count[i], 32);
    }
    const char *reason = sc->sc_rx_last_drop < nitems(iwx_rx_drop_names) ?
        iwx_rx_drop_names[sc->sc_rx_last_drop] : "unknown";
    char last[320];
    snprintf(last, sizeof(last),
        "reason=%s reason_id=%u status=0x%x macflags=0x%x mpdu_len=%u packet_len=%u channel=%u band=%u frame0=0x%08x",
        reason, sc->sc_rx_last_drop, sc->sc_rx_last_status,
        sc->sc_rx_last_macflags, sc->sc_rx_last_mpdu_len,
        sc->sc_rx_last_packet_len, sc->sc_rx_last_channel,
        sc->sc_rx_last_band, le32toh(sc->sc_rx_last_frame0));
    sc->sc_pcitag->setProperty("AirportItlwm-RxDropLast", last);

    /* Publish the exact MAC_CONTEXT bytes and transport metadata. */
    if (sc->sc_macctx_cap_seq != 0) {
        uint32_t capn = MIN(sc->sc_macctx_cap_len, IWX_MACCTX_CAP_MAX);
        OSData *d = OSData::withBytes(sc->sc_macctx_cap, capn);
        if (d != NULL) {
            sc->sc_pcitag->setProperty("AirportItlwm-MacCtxCapture", d);
            d->release();
        }
        sc->sc_pcitag->setProperty("AirportItlwm-MacCtxCapLen",
            sc->sc_macctx_cap_len, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MacCtxCapHdrLen",
            sc->sc_macctx_cap_hdrlen, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MacCtxCapTB0",
            sc->sc_macctx_cap_tb0, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MacCtxCapTB1",
            sc->sc_macctx_cap_tb1, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MacCtxCapGen",
            sc->sc_macctx_cap_gen, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MacCtxCapSeq",
            __atomic_load_n(&sc->sc_macctx_cap_seq, __ATOMIC_ACQUIRE), 32);
    }

    /* Publish ordered host-command history in chronological order. */
    if (sc->sc_cmdhist_seq != 0) {
        uint32_t total = __atomic_load_n(&sc->sc_cmdhist_seq, __ATOMIC_ACQUIRE);
        uint32_t start = total >= IWX_CMDHIST_N ? total - IWX_CMDHIST_N : 0;
        for (uint32_t n = start; n < total; n++) {
            const struct iwx_cmdhist_slot *h = &sc->sc_cmdhist[n % IWX_CMDHIST_N];
            char key[32], val[128];
            snprintf(key, sizeof(key), "AirportItlwm-CmdHist%02u", n % IWX_CMDHIST_N);
            snprintf(val, sizeof(val),
                "n=%u gen=%u %c id=0x%08x (op=0x%02x grp=%u ver=%u) paylen=%u",
                n, h->gen, h->hdrtype, h->id, h->id & 0xff,
                (h->id >> 8) & 0xff, (h->id >> 16) & 0xff, h->paylen);
            sc->sc_pcitag->setProperty(key, val);
        }
        sc->sc_pcitag->setProperty("AirportItlwm-CmdHistSeq", total, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-CmdHistFrozen",
            __atomic_load_n(&sc->sc_cmdhist_frozen, __ATOMIC_ACQUIRE), 8);
    }
}

static void
iwx_mark_init_progress(struct iwx_softc *sc, const char *event, int line, int error)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct _ifnet *ifp = &ic->ic_if;

    sc->sc_pcitag->setProperty("AirportItlwm-LastInitEvent", event);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitLine", line, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitError", error, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitState", ic->ic_state, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitNextState", sc->ns_nstate, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitFlags", ifp->if_flags, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitDriverFlags", sc->sc_flags, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-InnerInitEvent", event);
    sc->sc_pcitag->setProperty("AirportItlwm-InnerInitLine", line, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-InnerInitError", error, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-InnerInitState", ic->ic_state, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-InnerInitNextState", sc->ns_nstate, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-InnerInitFlags", ifp->if_flags, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-InnerInitDriverFlags", sc->sc_flags, 32);
}

static void
iwx_mark_outer_progress(struct iwx_softc *sc, const char *event, int line, int error)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct _ifnet *ifp = &ic->ic_if;

    sc->sc_pcitag->setProperty("AirportItlwm-LastInitEvent", event);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitLine", line, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitError", error, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitState", ic->ic_state, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitNextState", sc->ns_nstate, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitFlags", ifp->if_flags, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-LastInitDriverFlags", sc->sc_flags, 32);
}
#else
/* Legacy (IO80211Family) builds have no diagnostics ring: no-op stubs so the
 * call sites need no per-site #ifdef. */
static inline void
iwx_record_rx_mpdu_drop(struct iwx_softc *sc, uint32_t reason,
    const struct iwx_rx_mpdu_desc *desc, size_t desc_size,
    size_t packet_len, const uint8_t *pktdata) {}
static inline void
iwx_record_diagnostic(struct iwx_softc *sc, const char *event,
    const char *function, int line, int error, uint32_t command,
    int old_state = -1, int next_state = -1,
    const struct iwx_rx_packet *response = nullptr, uint32_t raw_status = 0) {}
static inline void
iwx_publish_diagnostics(struct iwx_softc *sc) {}
#endif

static void
iwx_schedule_recovery(struct iwx_softc *sc, const char *function, int line)
{
#ifdef AIRPORT_WCL
    iwx_record_diagnostic(sc, "recovery-request", function, line, 0, 0);
#endif
    task_add(systq, &sc->init_task);
}

#define IWX_DEBUG

/* net80211's ieee80211_priv.h installs its own DPRINTF; replace it here. */
#undef DPRINTF
#undef DPRINTFN

#ifdef IWX_DEBUG
#define DPRINTF(x)    do { if (iwx_debug > 0) XYLog x; } while (0)
#define DPRINTFN(n, x)    do { if (iwx_debug >= (n)) XYLog x; } while (0)
int iwx_debug = 1;
#else
#define DPRINTF(x)    do { ; } while (0)
#define DPRINTFN(n, x)    do { ; } while (0)
#endif

bool ItlIwx::attach(IOPCIDevice *device)
{
#ifdef AIRPORT_WCL
    com.sc_diagnostic_sequence = 0;
    bzero(com.sc_diagnostics, sizeof(com.sc_diagnostics));
    device->setProperty("AirportItlwm-DiagnosticVersion", 2, 32);
#endif
    com.qfullmsk.reset();
    com.sc_mcc_last_valid = 0;
    com.sc_mcc_profile_synced = 0;
    pci.pa_tag = device;
    pci.workloop = getMainWorkLoop();
#ifdef AIRPORT_VTD
    if (!prepareDma(device, 36))
        return false;
    pci.pa_dmat = dmaArena;
#endif
    if (!iwx_attach(&com, &pci)) {
        detach(device);
        releaseAll();
        return false;
    }
    return true;
}

void ItlIwx::
detach(IOPCIDevice *device)
{
#ifdef AIRPORT_VTD
    getMainCommandGate()->runAction(
        [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
            auto that = static_cast<ItlIwx *>(arg0);
            auto pci = static_cast<IOPCIDevice *>(arg1);
            that->dmaDetaching = true;
            that->dmaEpoch++;
            that->com.sc_ic.ic_ac.ac_if.if_flags &= ~(IFF_UP | IFF_RUNNING);
            that->com.sc_ic.ic_state = IEEE80211_S_INIT;
            timeout_del(&that->com.sc_ic.ic_bgscan_timeout);
            that->com.sc_flags |= IWX_FLAG_SHUTDOWN;
            that->com.sc_generation++;
            pci->setBusMasterEnable(false);
            auto intr = that->com.ih;
            if (intr && intr->intr)
                intr->intr->disable();
            for (unsigned int i = 0; i < nitems(that->com.txq); i++)
                that->iwx_reset_tx_ring(&that->com, &that->com.txq[i]);
            return kIOReturnSuccess;
        }, this, device);
#endif
    struct _ifnet *ifp = &com.sc_ic.ic_ac.ac_if;
    struct iwx_softc *sc = &com;
    sc->sc_flags |= IWX_FLAG_SHUTDOWN;
    sc->sc_generation++;
    sc->sc_mld_mac_associated = 0;
    task_del(systq, &sc->mcc_task);
    iwx_setkey_queue_reset(sc);
    timeout_del(&sc->sc_mld_tpt_timer);
    timeout_free(&sc->sc_mld_tpt_timer);
#ifdef AIRPORT_VTD
    releaseAll();
    taskq_destroy(systq);
    taskq_destroy(com.sc_nswq);
#endif
    
    for (int txq_i = 0; txq_i < nitems(sc->txq); txq_i++)
        iwx_free_tx_ring(sc, &sc->txq[txq_i]);
    iwx_free_rx_ring(sc, &sc->rxq);
    iwx_dma_contig_free(&sc->ict_dma);
    iwx_dma_contig_free(&com.ctxt_info_dma);
#ifdef AIRPORT_VTD
    iwx_ctxt_info_free_fw_img(sc);
    iwx_ctxt_info_free_paging(sc);
    iwx_dma_contig_free(&sc->prph_info_dma);
    iwx_dma_contig_free(&sc->prph_scratch_dma);
    iwx_dma_contig_free(&sc->iml_dma);
    iwx_free_pnvm_dma(sc);
    sc->sc_mld_link_active = 0;
    sc->sc_mld_phy_active = 0;
    sc->sc_mld_active_links = 0;
    sc->sc_mld_primary_link = 0;
    sc->sc_mld_active_sta_mask = 0;
    sc->sc_mld_emlsr_active = 0;
    sc->sc_mld_txq_tidmask = 0;
    iwx_dma_contig_free(&sc->fw_mon);
    if (sc->sc_dmat)
        sc->sc_dmat->reclaim();
#endif
    ieee80211_ifdetach(ifp);
#ifndef AIRPORT_VTD
    taskq_destroy(systq);
    taskq_destroy(com.sc_nswq);
#endif
    releaseAll();
}

void ItlIwx::
releaseAll()
{
    pci_intr_handle *intrHandler = com.ih;
    
    if (intrHandler) {
        if (intrHandler->intr && intrHandler->workloop) {
//            intrHandler->intr->disable();
            intrHandler->workloop->removeEventSource(intrHandler->intr);
            intrHandler->intr->release();
        }
        intrHandler->intr = NULL;
        intrHandler->workloop = NULL;
        intrHandler->arg = NULL;
        intrHandler->dev = NULL;
        intrHandler->func = NULL;
        intrHandler->release();
        com.ih = NULL;
    }
    pci.pa_tag = NULL;
    pci.workloop = NULL;
}

void ItlIwx::free()
{
    XYLog("%s\n", __FUNCTION__);
    super::free();
}

ItlDriverInfo *ItlIwx::
getDriverInfo()
{
    return this;
}

ItlDriverController *ItlIwx::
getDriverController()
{
    return this;
}

IOReturn ItlIwx::enable(IONetworkInterface *netif)
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    struct _ifnet *ifp = &com.sc_ic.ic_ac.ac_if;
    if (ifp->if_flags & IFF_UP) {
        XYLog("%s already in activating state\n", __FUNCTION__);
        return kIOReturnSuccess;
    }
    ifp->if_flags |= IFF_UP;
    iwx_activate(&com, DVACT_RESUME);
    iwx_activate(&com, DVACT_WAKEUP);
    return kIOReturnSuccess;
}

IOReturn ItlIwx::disable(IONetworkInterface *netif)
{
    XYLog("%s\n", __FUNCTION__);
    struct _ifnet *ifp = &com.sc_ic.ic_ac.ac_if;
    if (!(ifp->if_flags & IFF_UP)) {
        XYLog("%s already in diactivating state\n", __FUNCTION__);
        return kIOReturnSuccess;
    }
    ifp->if_flags &= ~IFF_UP;
    iwx_activate(&com, DVACT_QUIESCE);
    return kIOReturnSuccess;
}

void ItlIwx::
clearScanningFlags()
{
    iwx_del_task(&com, com.sc_nswq, &com.sc_scan_task);
    iwx_scan_state_reset(&com);
    com.sc_flags &= ~(IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN |
                      IWX_FLAG_SCAN_ABORTING);
    com.sc_awdl_listen_active = 0;
    com.sc_aux_roc_pending = 0;
    com.sc_aux_roc_running = 0;
    com.sc_aux_roc_sta = 0;
}

bool ItlIwx::
setCountryCode(const char *countryCode)
{
    if (!iwx_valid_mcc(countryCode))
        return false;

    int s = splnet();
    if (com.sc_mcc_fixed) {
        splx(s);
        return true;
    }
    memcpy(com.sc_mcc_request, countryCode, 2);
    com.sc_mcc_request[2] = '\0';
    /* Ported from the Eric tree: the firmware only takes a host request under
     * the ME source; the wifi source is what access points' country IEs use. */
    com.sc_mcc_source = IWX_MCC_SOURCE_ME;
    com.sc_mcc_request_pending = 1;
    splx(s);
    iwx_add_task(&com, systq, &com.mcc_task);
    return true;
}

IOReturn ItlIwx::
setMulticastList(IOEthernetAddress *addr, int count)
{
    struct ieee80211com *ic = &com.sc_ic;
    struct iwx_mcast_filter_cmd *cmd;
    int len;
    uint8_t addr_count;
    int err;
    
    if (ic->ic_state != IEEE80211_S_RUN || ic->ic_bss == NULL)
        return kIOReturnError;
    addr_count = count;
    if (count > IWX_MAX_MCAST_FILTERING_ADDRESSES)
        addr_count = 0;
    if (addr == NULL)
        addr_count = 0;
    len = roundup(sizeof(struct iwx_mcast_filter_cmd) + addr_count * ETHER_ADDR_LEN, 4);
    XYLog("%s multicast count=%d bssid=%s\n", __FUNCTION__, count, ether_sprintf(ic->ic_bss->ni_bssid));
    cmd = (struct iwx_mcast_filter_cmd *)malloc(len, 0, 0);
    if (!cmd)
        return kIOReturnError;
    cmd->pass_all = addr_count == 0;
    cmd->count = addr_count;
    cmd->port_id = 0;
    IEEE80211_ADDR_COPY(cmd->bssid, ic->ic_bss->ni_bssid);
    if (addr_count > 0)
        memcpy(cmd->addr_list,
               addr->bytes, ETHER_ADDR_LEN * cmd->count);
    err = iwx_send_cmd_pdu(&com, IWX_MCAST_FILTER_CMD, IWX_CMD_ASYNC, len,
                     cmd);
    ::free(cmd);
    return err ? kIOReturnError : kIOReturnSuccess;
}

static bool
iwx_valid_mcc(const char *mcc)
{
    return mcc && ((mcc[0] == '0' && mcc[1] == '0') ||
        (mcc[0] >= 'A' && mcc[0] <= 'Z' &&
         mcc[1] >= 'A' && mcc[1] <= 'Z'));
}

static bool
iwx_resolved_mcc(const char *mcc)
{
    return iwx_valid_mcc(mcc) && !(mcc[0] == '0' && mcc[1] == '0') &&
        !(mcc[0] == 'Z' && mcc[1] == 'Z');
}

const char *ItlIwx::
getFirmwareVersion()
{
    return com.sc_fwver;
}

const char *ItlIwx::
getFirmwareName()
{
    return com.sc_fwname;
}

UInt32 ItlIwx::
supportedFeatures()
{
    return kIONetworkFeatureMultiPages;
}

const char *ItlIwx::
getFirmwareCountryCode()
{
    return com.sc_fw_mcc;
}

uint32_t ItlIwx::
getTxQueueSize()
{
    return com.sc_device_family >= IWX_DEVICE_FAMILY_AX210 ? IWX_TFD_QUEUE_SIZE_MAX_GEN3 : IWX_DEFAULT_QUEUE_SIZE;
}

int16_t ItlIwx::
getBSSNoise()
{
    return com.sc_noise;
}

bool ItlIwx::
is5GBandSupport()
{
    return com.sc_nvm.sku_cap_band_52GHz_enable;
}

int ItlIwx::
getTxNSS()
{
    if (com.sc_ic.ic_bss && (com.sc_ic.ic_bss->ni_flags & IEEE80211_NODE_HE) &&
        com.sc_ic.ic_bss->ni_he_tx_nss)
        return com.sc_ic.ic_bss->ni_he_tx_nss;
    return iwx_mimo_enabled(&com) && 
    (com.sc_ic.ic_bss != NULL && com.sc_ic.ic_bss->ni_rx_nss > 1) ? 2 : 1;
}

struct ieee80211com *ItlIwx::
get80211Controller()
{
    return &com.sc_ic;
}

#define MUL_NO_OVERFLOW    (1UL << (sizeof(size_t) * 4))

#define    M_CANFAIL    0x0004
void *ItlIwx::
mallocarray(size_t nmemb, size_t size, int type, int flags)
{
    if ((nmemb >= MUL_NO_OVERFLOW || size >= MUL_NO_OVERFLOW) &&
        nmemb > 0 && SIZE_MAX / nmemb < size) {
        if (flags & M_CANFAIL)
            return (NULL);
        panic("mallocarray: overflow %zu * %zu", nmemb, size);
    }
    return (malloc(size * nmemb, type, flags));
}

const uint8_t iwx_nvm_channels_8000[] = {
    /* 2.4 GHz */
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    /* 5 GHz */
    36, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76, 80, 84, 88, 92,
    96, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165, 169, 173, 177, 181
};

static const uint8_t iwx_nvm_channels_uhb[] = {
   /* 2.4 GHz */
   1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
   /* 5 GHz */
   36, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76, 80, 84, 88, 92,
   96, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
   149, 153, 157, 161, 165, 169, 173, 177, 181,
   /* 6-7 GHz */
   1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61, 65, 69,
   73, 77, 81, 85, 89, 93, 97, 101, 105, 109, 113, 117, 121, 125, 129,
   133, 137, 141, 145, 149, 153, 157, 161, 165, 169, 173, 177, 181, 185,
   189, 193, 197, 201, 205, 209, 213, 217, 221, 225, 229, 233
};

#define IWX_NUM_2GHZ_CHANNELS    14
#define IWX_FIRST_2GHZ_HT_MINUS        5
#define IWX_LAST_2GHZ_HT_PLUS        9

const struct iwx_rate {
    uint16_t rate;
    uint8_t plcp;
    uint8_t ht_plcp;
} iwx_rates[] = {
    /* Legacy */        /* HT */
    {   2,    IWX_RATE_1M_PLCP,    IWX_RATE_HT_SISO_MCS_INV_PLCP  },
    {   4,    IWX_RATE_2M_PLCP,    IWX_RATE_HT_SISO_MCS_INV_PLCP },
    {  11,    IWX_RATE_5M_PLCP,    IWX_RATE_HT_SISO_MCS_INV_PLCP  },
    {  22,    IWX_RATE_11M_PLCP,    IWX_RATE_HT_SISO_MCS_INV_PLCP },
    {  12,    IWX_RATE_6M_PLCP,    IWX_RATE_HT_SISO_MCS_0_PLCP },
    {  18,    IWX_RATE_9M_PLCP,    IWX_RATE_HT_SISO_MCS_INV_PLCP  },
    {  24,    IWX_RATE_12M_PLCP,    IWX_RATE_HT_SISO_MCS_1_PLCP },
    {  26,    IWX_RATE_12M_PLCP,    IWX_RATE_HT_MIMO2_MCS_8_PLCP },
    {  36,    IWX_RATE_18M_PLCP,    IWX_RATE_HT_SISO_MCS_2_PLCP },
    {  48,    IWX_RATE_24M_PLCP,    IWX_RATE_HT_SISO_MCS_3_PLCP },
    {  52,    IWX_RATE_24M_PLCP,    IWX_RATE_HT_MIMO2_MCS_9_PLCP },
    {  72,    IWX_RATE_36M_PLCP,    IWX_RATE_HT_SISO_MCS_4_PLCP },
    {  78,    IWX_RATE_36M_PLCP,    IWX_RATE_HT_MIMO2_MCS_10_PLCP },
    {  96,    IWX_RATE_48M_PLCP,    IWX_RATE_HT_SISO_MCS_5_PLCP },
    { 104,    IWX_RATE_48M_PLCP,    IWX_RATE_HT_MIMO2_MCS_11_PLCP },
    { 108,    IWX_RATE_54M_PLCP,    IWX_RATE_HT_SISO_MCS_6_PLCP },
    { 128,    IWX_RATE_54M_PLCP,    IWX_RATE_HT_SISO_MCS_7_PLCP },
    { 156,    IWX_RATE_54M_PLCP,    IWX_RATE_HT_MIMO2_MCS_12_PLCP },
    { 208,    IWX_RATE_54M_PLCP,    IWX_RATE_HT_MIMO2_MCS_13_PLCP },
    { 234,    IWX_RATE_54M_PLCP,    IWX_RATE_HT_MIMO2_MCS_14_PLCP },
    { 260,    IWX_RATE_54M_PLCP,    IWX_RATE_HT_MIMO2_MCS_15_PLCP },
};
#define IWX_RIDX_CCK    0
#define IWX_RIDX_OFDM    4
#define IWX_RIDX_MAX    (nitems(iwx_rates)-1)
#define IWX_RIDX_IS_CCK(_i_) ((_i_) < IWX_RIDX_OFDM)
#define IWX_RIDX_IS_OFDM(_i_) ((_i_) >= IWX_RIDX_OFDM)
#define IWX_RVAL_IS_OFDM(_i_) ((_i_) >= 12 && (_i_) != 22)

/* Convert an MCS index into an iwx_rates[] index. */
const int iwx_mcs2ridx[] = {
    IWX_RATE_MCS_0_INDEX,
    IWX_RATE_MCS_1_INDEX,
    IWX_RATE_MCS_2_INDEX,
    IWX_RATE_MCS_3_INDEX,
    IWX_RATE_MCS_4_INDEX,
    IWX_RATE_MCS_5_INDEX,
    IWX_RATE_MCS_6_INDEX,
    IWX_RATE_MCS_7_INDEX,
    IWX_RATE_MCS_8_INDEX,
    IWX_RATE_MCS_9_INDEX,
    IWX_RATE_MCS_10_INDEX,
    IWX_RATE_MCS_11_INDEX,
    IWX_RATE_MCS_12_INDEX,
    IWX_RATE_MCS_13_INDEX,
    IWX_RATE_MCS_14_INDEX,
    IWX_RATE_MCS_15_INDEX,
};
#define IWX_LAST_HE_RATE IWX_RATE_MCS_11_INDEX
#define IWL_RATE_COUNT IWX_LAST_HE_RATE
#define IWX_MAX_MCS_DISPLAY_SIZE    12

#define IWL_RATE_60M_PLCP 3

enum {
    IWX_RATE_INVM_INDEX = IWX_RATE_COUNT,
    IWX_RATE_INVALID = IWX_RATE_COUNT,
};

struct iwx_rate_mcs_info {
    char    mbps[IWX_MAX_MCS_DISPLAY_SIZE];
    char    mcs[IWX_MAX_MCS_DISPLAY_SIZE];
};

/* mbps, mcs */
static const struct iwx_rate_mcs_info iwx_rate_mcs[IWX_RATE_COUNT] = {
    {  "1", "BPSK DSSS"},
    {  "2", "QPSK DSSS"},
    {"5.5", "BPSK CCK"},
    { "11", "QPSK CCK"},
    {  "6", "BPSK 1/2"},
    {  "9", "BPSK 1/2"},
    { "12", "QPSK 1/2"},
    { "18", "QPSK 3/4"},
    { "24", "16QAM 1/2"},
    { "36", "16QAM 3/4"},
    { "48", "64QAM 2/3"},
    { "54", "64QAM 3/4"},
    { "60", "64QAM 5/6"},
};

#define IWX_MCS_INDEX_PER_STREAM    (8)

static const char *iwx_rs_pretty_ant(u8 ant)
{
    static const char * const ant_name[] = {
        [IWX_ANT_NONE] = "None",
        [IWX_ANT_A]    = "A",
        [IWX_ANT_B]    = "B",
        [IWX_ANT_AB]   = "AB",
    };

    if (ant > ARRAY_SIZE(ant_name))
        return "UNKNOWN";

    return ant_name[ant];
}

static const char *iwx_rs_pretty_bw(u8 bw)
{
    static const char * const pretty_bw[] = {
        "20Mhz",
        "40Mhz",
        "80Mhz",
        "160 Mhz",
        "320Mhz",
    };

    if (bw > ARRAY_SIZE(pretty_bw))
        return "UNKNOWN";

    return pretty_bw[bw];
}

static uint8_t iwx_rs_extract_rate(uint32_t rate_n_flags)
{
    /* also works for HT because bits 7:6 are zero there */
    return (uint8_t)(rate_n_flags & IWX_RATE_LEGACY_RATE_MSK_V1);
}

static int iwx_hwrate_to_plcp_idx(uint32_t rate_n_flags)
{
    int idx = 0;

    if (rate_n_flags & IWX_RATE_MCS_HT_MSK_V1) {
        idx = rate_n_flags & IWX_RATE_HT_MCS_RATE_CODE_MSK_V1;
        idx += IWX_RATE_MCS_0_INDEX;

        /* skip 9M not supported in HT*/
        if (idx >= IWX_RATE_9M_INDEX)
            idx += 1;
        if ((idx >= IWX_FIRST_HT_RATE) && (idx <= IWX_LAST_HT_RATE))
            return idx;
    } else if (rate_n_flags & IWX_RATE_MCS_VHT_MSK_V1 ||
           rate_n_flags & IWX_RATE_MCS_HE_MSK_V1) {
        idx = rate_n_flags & IWX_RATE_VHT_MCS_RATE_CODE_MSK;
        idx += IWX_RATE_MCS_0_INDEX;

        /* skip 9M not supported in VHT*/
        if (idx >= IWX_RATE_9M_INDEX)
            idx++;
        if ((idx >= IWX_FIRST_VHT_RATE) && (idx <= IWX_LAST_VHT_RATE))
            return idx;
        if ((rate_n_flags & IWX_RATE_MCS_HE_MSK_V1) &&
            (idx <= IWX_LAST_HE_RATE))
            return idx;
    } else {
        /* legacy rate format, search for match in table */

        uint8_t legacy_rate = iwx_rs_extract_rate(rate_n_flags);
        for (idx = 0; idx < ARRAY_SIZE(iwx_rates); idx++)
            if (iwx_rates[idx].plcp == legacy_rate)
                return idx;
    }

    return IWX_RATE_INVALID;
}

static int iwx_rs_pretty_print_rate_v1(char *buf, int bufsz, const u32 rate)
{
    const char *type;
    uint8_t mcs = 0, nss = 0;
    uint8_t ant = (rate & IWX_RATE_MCS_ANT_AB_MSK) >> IWX_RATE_MCS_ANT_POS;
    uint32_t bw = (rate & IWX_RATE_MCS_CHAN_WIDTH_MSK_V1) >>
        IWX_RATE_MCS_CHAN_WIDTH_POS;

    if (!(rate & IWX_RATE_MCS_HT_MSK_V1) &&
        !(rate & IWX_RATE_MCS_VHT_MSK_V1) &&
        !(rate & IWX_RATE_MCS_HE_MSK_V1)) {
        int index = iwx_hwrate_to_plcp_idx(rate);

        return snprintf(buf, bufsz, "Legacy | ANT: %s Rate: %s Mbps",
                 iwx_rs_pretty_ant(ant),
                 index == IWX_RATE_INVALID ? "BAD" :
                 iwx_rate_mcs[index].mbps);
    }

    if (rate & IWX_RATE_MCS_VHT_MSK_V1) {
        type = "VHT";
        mcs = rate & IWX_RATE_VHT_MCS_RATE_CODE_MSK;
        nss = ((rate & IWX_RATE_VHT_MCS_NSS_MSK)
               >> IWX_RATE_VHT_MCS_NSS_POS) + 1;
    } else if (rate & IWX_RATE_MCS_HT_MSK_V1) {
        type = "HT";
        mcs = rate & IWX_RATE_HT_MCS_INDEX_MSK_V1;
        nss = ((rate & IWX_RATE_HT_MCS_NSS_MSK_V1)
               >> IWX_RATE_HT_MCS_NSS_POS_V1) + 1;
    } else if (rate & IWX_RATE_MCS_HE_MSK_V1) {
        type = "HE";
        mcs = rate & IWX_RATE_VHT_MCS_RATE_CODE_MSK;
        nss = ((rate & IWX_RATE_VHT_MCS_NSS_MSK)
               >> IWX_RATE_VHT_MCS_NSS_POS) + 1;
    } else {
        type = "Unknown"; /* shouldn't happen */
    }

    return snprintf(buf, bufsz,
             "0x%x: %s | ANT: %s BW: %s MCS: %d NSS: %d %s%s%s%s%s",
             rate, type, iwx_rs_pretty_ant(ant), iwx_rs_pretty_bw(bw), mcs, nss,
             (rate & IWX_RATE_MCS_SGI_MSK_V1) ? "SGI " : "NGI ",
             (rate & IWX_RATE_MCS_STBC_MSK) ? "STBC " : "",
             (rate & IWX_RATE_MCS_LDPC_MSK_V1) ? "LDPC " : "",
             (rate & IWX_RATE_HE_DUAL_CARRIER_MODE_MSK) ? "DCM " : "",
             (rate & IWX_RATE_MCS_BF_MSK) ? "BF " : "");
}

static bool iwx_he_is_sgi(u32 rate_n_flags)
{
    u32 type = rate_n_flags & IWX_RATE_MCS_HE_TYPE_MSK;
    u32 ltf_gi = rate_n_flags & IWX_RATE_MCS_HE_GI_LTF_MSK;

    if (type == IWX_RATE_MCS_HE_TYPE_SU ||
        type == IWX_RATE_MCS_HE_TYPE_EXT_SU)
        return ltf_gi == IWX_RATE_MCS_HE_SU_4_LTF_08_GI;
    return false;
}

static int iwx_rs_pretty_print_rate(char *buf, int bufsz, const uint32_t rate)
{
    const char *type;
    u8 mcs = 0, nss = 0;
    u8 ant = (rate & IWX_RATE_MCS_ANT_AB_MSK) >> IWX_RATE_MCS_ANT_POS;
    u32 bw = (rate & IWX_RATE_MCS_CHAN_WIDTH_MSK) >>
        IWX_RATE_MCS_CHAN_WIDTH_POS;
    u32 format = rate & IWX_RATE_MCS_MOD_TYPE_MSK;
    bool sgi;

    if (format == IWX_RATE_MCS_CCK_MSK ||
        format == IWX_RATE_MCS_LEGACY_OFDM_MSK) {
        int legacy_rate = rate & IWX_RATE_LEGACY_RATE_MSK;
        int index = format == IWX_RATE_MCS_CCK_MSK ?
            legacy_rate :
            legacy_rate + IWX_FIRST_OFDM_RATE;

        return snprintf(buf, bufsz, "Legacy | ANT: %s Rate: %s Mbps",
                 iwx_rs_pretty_ant(ant),
                 index == IWX_RATE_INVALID ? "BAD" :
                 iwx_rate_mcs[index].mbps);
    }

    if (format ==  IWX_RATE_MCS_VHT_MSK)
        type = "VHT";
    else if (format == IWX_RATE_MCS_HT_MSK)
        type = "HT";
    else if (format == IWX_RATE_MCS_HE_MSK)
        type = "HE";
    else if (format == IWX_RATE_MCS_EHT_MSK)
        type = "EHT";
    else
        type = "Unknown"; /* shouldn't happen */

    mcs = format == IWX_RATE_MCS_HT_MSK ?
        IWX_RATE_HT_MCS_INDEX(rate) :
        rate & IWX_RATE_MCS_CODE_MSK;
    nss = ((rate & IWX_RATE_MCS_NSS_MSK)
           >> IWX_RATE_MCS_NSS_POS) + 1;
    sgi = format == IWX_RATE_MCS_HE_MSK ?
        iwx_he_is_sgi(rate) :
        rate & IWX_RATE_MCS_SGI_MSK;

    return snprintf(buf, bufsz,
             "0x%x: %s | ANT: %s BW: %s MCS: %d NSS: %d %s%s%s%s%s",
             rate, type, iwx_rs_pretty_ant(ant), iwx_rs_pretty_bw(bw), mcs, nss,
             (sgi) ? "SGI " : "NGI ",
             (rate & IWX_RATE_MCS_STBC_MSK) ? "STBC " : "",
             (rate & IWX_RATE_MCS_LDPC_MSK) ? "LDPC " : "",
             (rate & IWX_RATE_HE_DUAL_CARRIER_MODE_MSK) ? "DCM " : "",
             (rate & IWX_RATE_MCS_BF_MSK) ? "BF " : "");
}

#if NBPFILTER > 0
void    iwx_radiotap_attach(struct iwx_softc *);
#endif

uint8_t ItlIwx::
iwx_lookup_cmd_ver(struct iwx_softc *sc, uint8_t grp, uint8_t cmd)
{
    const struct iwx_fw_cmd_version *entry;
    int i;
    
    for (i = 0; i < sc->n_cmd_versions; i++) {
        entry = &sc->cmd_versions[i];
        if (entry->group == grp && entry->cmd == cmd)
            return entry->cmd_ver;
    }
    
    return IWX_FW_CMD_VER_UNKNOWN;
}

uint8_t ItlIwx::
iwx_lookup_notif_ver(struct iwx_softc *sc, uint8_t grp, uint8_t cmd)
{
    const struct iwx_fw_cmd_version *entry;
    int i;
    
    for (i = 0; i < sc->n_cmd_versions; i++) {
        entry = &sc->cmd_versions[i];
        if (entry->group == grp && entry->cmd == cmd)
            return entry->notif_ver;
    }
    
    return IWX_FW_CMD_VER_UNKNOWN;
}

uint32_t ItlIwx::
iwx_lmac_id(struct iwx_softc *sc, ieee80211_channel *chan)
{
    if (!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT) ||
        IEEE80211_IS_CHAN_2GHZ(chan))
        return IWX_LMAC_24G_INDEX;
    return IWX_LMAC_5G_INDEX;
}

int ItlIwx::
iwx_store_cscheme(struct iwx_softc *sc, uint8_t *data, size_t dlen)
{
    struct iwx_fw_cscheme_list *l = (struct iwx_fw_cscheme_list *)data;
    
    if (dlen < sizeof(*l) ||
        dlen < sizeof(l->size) + l->size * sizeof(*l->cs))
        return EINVAL;
    
    /* we don't actually store anything for now, always use s/w crypto */
    
    return 0;
}

int ItlIwx::
iwx_ctxt_info_alloc_dma(struct iwx_softc *sc,
                        const struct iwx_fw_onesect *sec, struct iwx_dma_info *dram)
{
    int err = iwx_dma_contig_alloc(sc->sc_dmat, dram, sec->fws_len, 0);
    if (err) {
        XYLog("%s: could not allocate context info DMA memory\n",
              DEVNAME(sc));
        return err;
    }
    
    memcpy(dram->vaddr, sec->fws_data, sec->fws_len);
    
    return 0;
}

void ItlIwx::
iwx_ctxt_info_free_paging(struct iwx_softc *sc)
{
    struct iwx_self_init_dram *dram = &sc->init_dram;
    int i;
    
    if (!dram->paging)
        return;
    
    /* free paging*/
    for (i = 0; i < dram->paging_cnt; i++)
        iwx_dma_contig_free(&dram->paging[i]);
    
    IOFree(dram->paging, dram->paging_cnt * sizeof(*dram->paging));
    dram->paging_cnt = 0;
    dram->paging = NULL;
}

int ItlIwx::
iwx_get_num_sections(const struct iwx_fw_sects *fws, int start)
{
    int i = 0;
    
    while (start < fws->fw_count &&
           fws->fw_sect[start].fws_devoff != IWX_CPU1_CPU2_SEPARATOR_SECTION &&
           fws->fw_sect[start].fws_devoff != IWX_PAGING_SEPARATOR_SECTION) {
        start++;
        i++;
    }
    
    return i;
}

int ItlIwx::
iwx_init_fw_sec(struct iwx_softc *sc, const struct iwx_fw_sects *fws,
                struct iwx_context_info_dram *ctxt_dram)
{
    struct iwx_self_init_dram *dram = &sc->init_dram;
    int i, ret, fw_cnt = 0;
    
    KASSERT(dram->paging == NULL, "dram->paging == NULL");
    
    dram->lmac_cnt = iwx_get_num_sections(fws, 0);
    /* add 1 due to separator */
    dram->umac_cnt = iwx_get_num_sections(fws, dram->lmac_cnt + 1);
    /* add 2 due to separators */
    dram->paging_cnt = iwx_get_num_sections(fws,
    dram->lmac_cnt + dram->umac_cnt + 2);
    
    dram->fw = (struct iwx_dma_info *)kcalloc(dram->umac_cnt + dram->lmac_cnt, sizeof(*dram->fw));
    if (!dram->fw) {
        XYLog("%s: could not allocate memory for firmware sections\n",
        DEVNAME(sc));
        return ENOMEM;
    }
    dram->paging = (struct iwx_dma_info *)kcalloc(dram->paging_cnt, sizeof(*dram->paging));
    if (!dram->paging) {
        XYLog("%s: could not allocate memory for firmware paging\n",
        DEVNAME(sc));
        return ENOMEM;
    }
    
    /* initialize lmac sections */
    for (i = 0; i < dram->lmac_cnt; i++) {
        ret = iwx_ctxt_info_alloc_dma(sc, &fws->fw_sect[i],
                           &dram->fw[fw_cnt]);
        if (ret)
            return ret;
        ctxt_dram->lmac_img[i] =
            htole64(dram->fw[fw_cnt].paddr);
        DPRINTFN(3, ("%s: firmware LMAC section %d at 0x%llx size %lld\n", __func__, i,
            (unsigned long long)dram->fw[fw_cnt].paddr,
            (unsigned long long)dram->fw[fw_cnt].size));
        fw_cnt++;
    }

    /* initialize umac sections */
    for (i = 0; i < dram->umac_cnt; i++) {
        /* access FW with +1 to make up for lmac separator */
        ret = iwx_ctxt_info_alloc_dma(sc,
            &fws->fw_sect[fw_cnt + 1], &dram->fw[fw_cnt]);
        if (ret)
            return ret;
        ctxt_dram->umac_img[i] =
            htole64(dram->fw[fw_cnt].paddr);
        DPRINTFN(3, ("%s: firmware UMAC section %d at 0x%llx size %lld\n", __func__, i,
            (unsigned long long)dram->fw[fw_cnt].paddr,
            (unsigned long long)dram->fw[fw_cnt].size));
        fw_cnt++;
    }

    /*
     * Initialize paging.
     * Paging memory isn't stored in dram->fw as the umac and lmac - it is
     * stored separately.
     * This is since the timing of its release is different -
     * while fw memory can be released on alive, the paging memory can be
     * freed only when the device goes down.
     * Given that, the logic here in accessing the fw image is a bit
     * different - fw_cnt isn't changing so loop counter is added to it.
     */
    for (i = 0; i < dram->paging_cnt; i++) {
        /* access FW with +2 to make up for lmac & umac separators */
        int fw_idx = fw_cnt + i + 2;

        ret = iwx_ctxt_info_alloc_dma(sc,
            &fws->fw_sect[fw_idx], &dram->paging[i]);
        if (ret)
            return ret;

        ctxt_dram->virtual_img[i] = htole64(dram->paging[i].paddr);
        DPRINTFN(3, ("%s: firmware paging section %d at 0x%llx size %lld\n", __func__, i,
            (unsigned long long)dram->paging[i].paddr,
            (unsigned long long)dram->paging[i].size));
    }

    return 0;
}

void ItlIwx::
iwx_fw_version_str(char *buf, size_t bufsize,
                   uint32_t major, uint32_t minor, uint32_t api)
{
    /*
     * Starting with major version 35 the Linux driver prints the minor
     * version in hexadecimal.
     */
    if (major >= 35)
        snprintf(buf, bufsize, "%u.%08x.%u", major, minor, api);
    else
        snprintf(buf, bufsize, "%u.%u.%u", major, minor, api);
}

int ItlIwx::
iwx_alloc_fw_monitor_block(struct iwx_softc *sc, uint8_t max_power,
                           uint8_t min_power)
{
    struct iwx_dma_info *fw_mon = &sc->fw_mon;
    uint32_t size = 0;
    uint8_t power;
    int err = 0;
    
    if (fw_mon->size)
        return 0;
    
    for (power = max_power; power >= min_power; power--) {
        size = (1 << power);
        
        err = iwx_dma_contig_alloc(sc->sc_dmat, fw_mon, size, 0);
        if (err)
            continue;
        
        DPRINTF(("%s: allocated 0x%08x bytes for firmware monitor.\n",
                 DEVNAME(sc), size));
        break;
    }
    
    if (err) {
        fw_mon->size = 0;
        return err;
    }
    
    if (power != max_power)
        DPRINTF(("%s: Sorry - debug buffer is only %luK while you requested %luK\n",
                 DEVNAME(sc), (unsigned long)(1 << (power - 10)),
                 (unsigned long)(1 << (max_power - 10))));
    
    return 0;
}

int ItlIwx::
iwx_alloc_fw_monitor(struct iwx_softc *sc, uint8_t max_power)
{
    if (!max_power) {
        /* default max_power is maximum */
        max_power = 26;
    } else {
        max_power += 11;
    }
    
    if (max_power > 26) {
        DPRINTF(("%s: External buffer size for monitor is too big %d, "
                 "check the FW TLV\n", DEVNAME(sc), max_power));
        return 0;
    }
    
    if (sc->fw_mon.size)
        return 0;
    
    return iwx_alloc_fw_monitor_block(sc, max_power, 11);
}

int ItlIwx::
iwx_apply_debug_destination(struct iwx_softc *sc)
{
    struct iwx_fw_dbg_dest_tlv_v1 *dest_v1;
    int i, err;
    uint8_t mon_mode, size_power, base_shift, end_shift;
    uint32_t base_reg, end_reg;
    
    dest_v1 = sc->sc_fw.dbg_dest_tlv_v1;
    mon_mode = dest_v1->monitor_mode;
    size_power = dest_v1->size_power;
    base_reg = le32toh(dest_v1->base_reg);
    end_reg = le32toh(dest_v1->end_reg);
    base_shift = dest_v1->base_shift;
    end_shift = dest_v1->end_shift;
    
    DPRINTF(("%s: applying debug destination %d\n", DEVNAME(sc), mon_mode));
    
    if (mon_mode == EXTERNAL_MODE) {
        err = iwx_alloc_fw_monitor(sc, size_power);
        if (err)
            return err;
    }
    
    if (!iwx_nic_lock(sc))
        return EBUSY;
    
    for (i = 0; i < sc->sc_fw.n_dest_reg; i++) {
        uint32_t addr, val;
        uint8_t op;
        
        addr = le32toh(dest_v1->reg_ops[i].addr);
        val = le32toh(dest_v1->reg_ops[i].val);
        op = dest_v1->reg_ops[i].op;
        
        DPRINTF(("%s: op=%u addr=%u val=%u\n", __func__, op, addr, val));
        switch (op) {
            case CSR_ASSIGN:
                IWX_WRITE(sc, addr, val);
                break;
            case CSR_SETBIT:
                IWX_SETBITS(sc, addr, (1 << val));
                break;
            case CSR_CLEARBIT:
                IWX_CLRBITS(sc, addr, (1 << val));
                break;
            case PRPH_ASSIGN:
                iwx_write_prph(sc, addr, val);
                break;
            case PRPH_SETBIT:
                iwx_set_bits_prph(sc, addr, (1 << val));
                break;
            case PRPH_CLEARBIT:
                iwx_clear_bits_prph(sc, addr, (1 << val));
                break;
            case PRPH_BLOCKBIT:
                if (iwx_read_prph(sc, addr) & (1 << val))
                    goto monitor;
                break;
            default:
                DPRINTF(("%s: FW debug - unknown OP %d\n",
                         DEVNAME(sc), op));
                break;
        }
    }
    
monitor:
    if (mon_mode == EXTERNAL_MODE && sc->fw_mon.size) {
        iwx_write_prph(sc, le32toh(base_reg),
                       (uint32_t)(sc->fw_mon.paddr >> base_shift));
        iwx_write_prph(sc, end_reg,
                       (uint32_t)((sc->fw_mon.paddr + sc->fw_mon.size - 256)
                       >> end_shift));
    }
    
    iwx_nic_unlock(sc);
    return 0;
}

void ItlIwx::
iwx_set_ltr(struct iwx_softc *sc)
{
    uint32_t ltr_val = IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_REQ |
                    u32_encode_bits(IWX_CSR_LTR_LONG_VAL_AD_SCALE_USEC,
                    IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_SCALE) |
                    u32_encode_bits(250,
                    IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_VAL) |
                    IWX_CSR_LTR_LONG_VAL_AD_SNOOP_REQ |
                    u32_encode_bits(IWX_CSR_LTR_LONG_VAL_AD_SCALE_USEC,
                    IWX_CSR_LTR_LONG_VAL_AD_SNOOP_SCALE) |
                    u32_encode_bits(250, IWX_CSR_LTR_LONG_VAL_AD_SNOOP_VAL);
    
    /*
     * To workaround hardware latency issues during the boot process,
     * initialize the LTR to ~250 usec (see ltr_val above).
     * The firmware initializes this again later (to a smaller value).
     */
    if ((sc->sc_device_family == IWX_DEVICE_FAMILY_AX210 ||
         sc->sc_device_family == IWX_DEVICE_FAMILY_22000) &&
        !sc->sc_integrated) {
        IWX_WRITE(sc, IWX_CSR_LTR_LONG_VAL_AD, ltr_val);
    } else if (sc->sc_integrated &&
           sc->sc_device_family == IWX_DEVICE_FAMILY_22000) {
        if (iwx_nic_lock(sc)) {
            iwx_write_prph(sc, IWX_HPM_MAC_LTR_CSR, IWX_HPM_MAC_LRT_ENABLE_ALL);
            iwx_write_prph(sc, IWX_HPM_UMAC_LTR, ltr_val);
            iwx_nic_unlock(sc);
        }
    }
}

int ItlIwx::
iwx_ctxt_info_init(struct iwx_softc *sc, const struct iwx_fw_sects *fws)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_context_info *ctxt_info;
    struct iwx_context_info_rbd_cfg *rx_cfg;
    uint32_t control_flags = 0, rb_size;
    int err;
    
    ctxt_info = (struct iwx_context_info *)sc->ctxt_info_dma.vaddr;
    
    ctxt_info->version.version = 0;
    ctxt_info->version.mac_id =
    htole16((uint16_t)IWX_READ(sc, IWX_CSR_HW_REV));
    /* size is in DWs */
    ctxt_info->version.size = htole16(sizeof(*ctxt_info) / 4);
    
    rb_size = IWX_CTXT_INFO_RB_SIZE_4K;
    
    KASSERT(IWX_RX_QUEUE_CB_SIZE(IWX_MQ_RX_TABLE_SIZE) < 0xF, "IWX_RX_QUEUE_CB_SIZE(IWX_MQ_RX_TABLE_SIZE) < 0xF");
    control_flags = IWX_CTXT_INFO_TFD_FORMAT_LONG |
    (IWX_RX_QUEUE_CB_SIZE(IWX_MQ_RX_TABLE_SIZE) <<
     IWX_CTXT_INFO_RB_CB_SIZE_POS) |
    (rb_size << IWX_CTXT_INFO_RB_SIZE_POS);
    ctxt_info->control.control_flags = htole32(control_flags);
    
    /* initialize RX default queue */
    rx_cfg = &ctxt_info->rbd_cfg;
    rx_cfg->free_rbd_addr = htole64(sc->rxq.free_desc_dma.paddr);
    rx_cfg->used_rbd_addr = htole64(sc->rxq.used_desc_dma.paddr);
    rx_cfg->status_wr_ptr = htole64(sc->rxq.stat_dma.paddr);
    
    /* initialize TX command queue */
    ctxt_info->hcmd_cfg.cmd_queue_addr =
    htole64(sc->txq[IWX_DQA_CMD_QUEUE].desc_dma.paddr);
    ctxt_info->hcmd_cfg.cmd_queue_size =
    IWX_TFD_QUEUE_CB_SIZE(IWX_CMD_QUEUE_SIZE);
    
    /* allocate ucode sections in dram and set addresses */
    err = iwx_init_fw_sec(sc, fws, &ctxt_info->dram);
    if (err) {
        iwx_ctxt_info_free_fw_img(sc);
        return err;
    }
    
    //zxystd: I don't know if it is necessary, but it is also works without the debug info, comment it to avoid DMA memory leak
#if 0
    /* Configure debug, if exists */
    if (sc->sc_fw.dbg_dest_tlv_v1) {
        err = iwx_apply_debug_destination(sc);
        if (err) {
            iwx_ctxt_info_free_fw_img(sc);
            return err;
        }
    }
#endif
    
    iwx_enable_fwload_interrupt(sc);
    
    IWX_WRITE64(sc, IWX_CSR_CTXT_INFO_BA, sc->ctxt_info_dma.paddr);
    
    iwx_set_ltr(sc);
    
    /* kick FW self load */
    if (!iwx_nic_lock(sc)) {
        iwx_ctxt_info_free_fw_img(sc);
        return EBUSY;
    }
    iwx_write_prph(sc, IWX_UREG_CPU_INIT_RUN, 1);
    iwx_nic_unlock(sc);
    
    /* Context info will be released upon alive or failure to get one */
    
    return 0;
}

int ItlIwx::
iwx_ctxt_info_gen3_init(struct iwx_softc *sc, const struct iwx_fw_sects *fws)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_context_info_gen3 *ctxt_info_gen3;
    struct iwx_prph_scratch *prph_scratch;
    struct iwx_prph_scratch_ctrl_cfg *prph_sc_ctrl;
    uint32_t control_flags = 0;
    int err;
    
    /* Allocate prph scratch. */
    err = iwx_dma_contig_alloc(sc->sc_dmat, &sc->prph_scratch_dma,
                               sizeof(struct iwx_prph_scratch), 0);
    if (err) {
        XYLog("%s: could not allocate prph scratch\n", DEVNAME(sc));
        return err;
    }
    
    prph_scratch = (struct iwx_prph_scratch *)sc->prph_scratch_dma.vaddr;
    memset(prph_scratch, 0, sizeof(*prph_scratch));
    
    prph_sc_ctrl = &prph_scratch->ctrl_cfg;
    prph_sc_ctrl->version.version = 0;
    prph_sc_ctrl->version.mac_id =
        htole16((uint16_t)IWX_READ(sc, IWX_CSR_HW_REV));
    prph_sc_ctrl->version.size = htole16(sizeof(*prph_scratch) / 4);
    
    control_flags = IWX_PRPH_SCRATCH_RB_SIZE_4K;
    control_flags |= IWX_PRPH_SCRATCH_MTR_MODE;
    control_flags |= (uint32_t)IWX_PRPH_MTR_FORMAT_256B & (uint32_t)IWX_PRPH_SCRATCH_MTR_FORMAT;
    
    /* initialize RX default queue */
    prph_sc_ctrl->rbd_cfg.free_rbd_addr =
        htole64(sc->rxq.free_desc_dma.paddr);
    
    prph_sc_ctrl->control.control_flags = htole32(control_flags);
    
    /* allocate ucode sections in dram and set addresses */
    err = iwx_init_fw_sec(sc, fws, &prph_scratch->dram);
    if (err) {
        iwx_ctxt_info_free_fw_img(sc);
        iwx_dma_contig_free(&sc->prph_scratch_dma);
        return err;
    }
    
    /* Allocate prph information. */
    err = iwx_dma_contig_alloc(sc->sc_dmat, &sc->prph_info_dma,
                               PAGE_SIZE, 0);
    if (err) {
        XYLog("%s: could not allocate prph information\n", DEVNAME(sc));
        goto fail0;
    }
    
    ctxt_info_gen3 = (struct iwx_context_info_gen3 *)sc->ctxt_info_dma.vaddr;
    memset(ctxt_info_gen3, 0, sizeof(*ctxt_info_gen3));
    
    ctxt_info_gen3->prph_info_base_addr =
        htole64(sc->prph_info_dma.paddr);
    ctxt_info_gen3->prph_scratch_base_addr =
        htole64(sc->prph_scratch_dma.paddr);
    ctxt_info_gen3->prph_scratch_size =
        htole32(sizeof(*prph_scratch));
    ctxt_info_gen3->cr_head_idx_arr_base_addr =
        htole64(sc->rxq.stat_dma.paddr);
    ctxt_info_gen3->tr_tail_idx_arr_base_addr =
        htole64((uint8_t *)sc->prph_info_dma.paddr + PAGE_SIZE / 2);
    ctxt_info_gen3->cr_tail_idx_arr_base_addr =
        htole64((uint8_t *)sc->prph_info_dma.paddr + 3 * PAGE_SIZE / 4);
    ctxt_info_gen3->mtr_base_addr =
        htole64(sc->txq[IWX_DQA_CMD_QUEUE].desc_dma.paddr);
    ctxt_info_gen3->mcr_base_addr =
        htole64(sc->rxq.used_desc_dma.paddr);
    ctxt_info_gen3->mtr_size =
        htole16(IWX_TFD_QUEUE_CB_SIZE(IWX_CMD_QUEUE_SIZE_GEN3));
    ctxt_info_gen3->mcr_size =
        htole16(IWX_RX_QUEUE_CB_SIZE(IWX_RX_MQ_RING_COUNT));
    
    /* Allocate IML. */
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89ObservedIMLLen", sc->sc_iml_len, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89IMLMaxLen", IWX_IML_MAX_LEN, 32);
    if (!sc->sc_iml_len || sc->sc_iml_len > IWX_IML_MAX_LEN) {
        err = EINVAL;
        goto fail1;
    }
    err = iwx_dma_contig_alloc(sc->sc_dmat, &sc->iml_dma,
                               sc->sc_iml_len, 0);
    if (err) {
        XYLog("%s: could not allocate IML\n", DEVNAME(sc));
        goto fail1;
    }
    
    memcpy(sc->iml_dma.vaddr, sc->sc_iml, sc->sc_iml_len);
    
    iwx_enable_fwload_interrupt(sc);
    
    /* kick FW self load */
    IWX_WRITE64(sc, IWX_CSR_CTXT_INFO_ADDR,
            sc->ctxt_info_dma.paddr);
    IWX_WRITE64(sc, IWX_CSR_IML_DATA_ADDR,
            sc->iml_dma.paddr);
    IWX_WRITE(sc, IWX_CSR_IML_SIZE_ADDR, sc->sc_iml_len);

    IWX_SETBITS(sc, IWX_CSR_CTXT_INFO_BOOT_CTRL,
            IWX_CSR_AUTO_FUNC_BOOT_ENA);
    
    iwx_set_ltr(sc);
    
    if (!iwx_nic_lock(sc))
        return EBUSY;
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ) {
        IWX_WRITE(sc, IWX_CSR_FUNC_SCRATCH, IWX_CSR_FUNC_SCRATCH_INIT_VALUE);
        IWX_SETBITS(sc, IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_ROM_START);
    } else
        iwx_write_umac_prph(sc, IWX_UREG_CPU_INIT_RUN, 1);
    iwx_nic_unlock(sc);
    
    return 0;
    
fail1:
    iwx_dma_contig_free(&sc->iml_dma);
fail0:
    iwx_ctxt_info_free_fw_img(sc);
    iwx_dma_contig_free(&sc->prph_info_dma);
    iwx_dma_contig_free(&sc->prph_scratch_dma);
    return err;
}

void ItlIwx::
iwx_force_power_gating(struct iwx_softc *sc)
{
   iwx_set_bits_prph(sc, IWX_HPM_HIPM_GEN_CFG,
       IWX_HPM_HIPM_GEN_CFG_CR_FORCE_ACTIVE);
   DELAY(20);
   iwx_set_bits_prph(sc, IWX_HPM_HIPM_GEN_CFG,
       IWX_HPM_HIPM_GEN_CFG_CR_PG_EN |
       IWX_HPM_HIPM_GEN_CFG_CR_SLP_EN);
   DELAY(20);
   iwx_clear_bits_prph(sc, IWX_HPM_HIPM_GEN_CFG,
       IWX_HPM_HIPM_GEN_CFG_CR_FORCE_ACTIVE);
}

void ItlIwx::
iwx_clear_persistence_bit(struct iwx_softc *sc)
{
    uint32_t hpm, wprot;
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        return;
    
    wprot = IWX_PREG_PRPH_WPROT_22000;
    hpm = iwx_read_prph_unlocked(sc, IWX_HPM_DEBUG);
    if (hpm != 0xa5a5a5a0 && (hpm & IWX_PERSISTENCE_BIT)) {
        uint32_t wprot_val = iwx_read_prph_unlocked(sc, wprot);
        
        if (wprot_val & IWX_PREG_WFPM_ACCESS) {
            XYLog("Error, can not clear persistence bit\n");
            return;
        }
        iwx_write_prph_unlocked(sc, IWX_HPM_DEBUG,
                                hpm & ~IWX_PERSISTENCE_BIT);
    }
}

void ItlIwx::
iwx_ctxt_info_free_fw_img(struct iwx_softc *sc)
{
    struct iwx_self_init_dram *dram = &sc->init_dram;
    int i;
    
    if (!dram->fw)
        return;

    for (i = 0; i < dram->lmac_cnt + dram->umac_cnt; i++)
        iwx_dma_contig_free(&dram->fw[i]);

    IOFree(dram->fw,
        (dram->lmac_cnt + dram->umac_cnt) * sizeof(*dram->fw));
    dram->lmac_cnt = 0;
    dram->umac_cnt = 0;
    dram->fw = NULL;
}

int ItlIwx::
iwx_firmware_store_section(struct iwx_softc *sc, enum iwx_ucode_type type,
                           uint8_t *data, size_t dlen)
{
    struct iwx_fw_sects *fws;
    struct iwx_fw_onesect *fwone;
    
    if (type >= IWX_UCODE_TYPE_MAX)
        return EINVAL;
    if (dlen < sizeof(uint32_t))
        return EINVAL;
    
    fws = &sc->sc_fw.fw_sects[type];
    DPRINTFN(3, ("%s: ucode type %d section %d\n", DEVNAME(sc), type, fws->fw_count));
    if (fws->fw_count >= IWX_UCODE_SECT_MAX)
        return EINVAL;
    
    fwone = &fws->fw_sect[fws->fw_count];
    
    /* first 32bit are device load offset */
    memcpy(&fwone->fws_devoff, data, sizeof(uint32_t));
    
    /* rest is data */
    fwone->fws_data = data + sizeof(uint32_t);
    fwone->fws_len = (uint32_t)(dlen - sizeof(uint32_t));
    
    fws->fw_count++;
    fws->fw_totlen += fwone->fws_len;
    
    return 0;
}

#define IWX_DEFAULT_SCAN_CHANNELS    40
/* Newer firmware might support more channels. Raise this value if needed. */
#define IWX_MAX_SCAN_CHANNELS        256 /* as of 8265-34 firmware image */
#define IWX_STATION_COUNT_MAX        16

struct iwx_tlv_calib_data {
    uint32_t ucode_type;
    struct iwx_tlv_calib_ctrl calib;
} __packed;

int ItlIwx::
iwx_set_default_calib(struct iwx_softc *sc, const void *data)
{
    const struct iwx_tlv_calib_data *def_calib = (const struct iwx_tlv_calib_data *)data;
    uint32_t ucode_type = le32toh(def_calib->ucode_type);
    
    if (ucode_type >= IWX_UCODE_TYPE_MAX)
        return EINVAL;
    
    sc->sc_default_calib[ucode_type].flow_trigger =
    def_calib->calib.flow_trigger;
    sc->sc_default_calib[ucode_type].event_trigger =
    def_calib->calib.event_trigger;
    
    return 0;
}

void ItlIwx::
iwx_fw_info_free(struct iwx_fw_info *fw)
{
    ::free(fw->fw_rawdata);
    fw->fw_rawdata = NULL;
    fw->fw_rawsize = 0;
    fw->pnvm_embed = NULL;
    fw->pnvm_embed_len = 0;
    /* don't touch fw->fw_status */
    memset(fw->fw_sects, 0, sizeof(fw->fw_sects));
}

void ItlIwx::
iwx_pnvm_free(struct iwx_fw_info *fw)
{
    if (fw->pnvm_rawdata) {
        ::free(fw->pnvm_rawdata);
        fw->pnvm_rawdata = NULL;
        fw->pnvm_rawsize = 0;
    }
}

void ItlIwx::
iwx_free_pnvm_dma(struct iwx_softc *sc)
{
    for (int i = 0; i < sc->pnvm_seg_count; i++)
        iwx_dma_contig_free(&sc->pnvm_seg_dma[i]);
    sc->pnvm_seg_count = 0;
    iwx_dma_contig_free(&sc->pnvm_dram);
}

#define IWX_FW_ADDR_CACHE_CONTROL 0xC0000000

//void ItlIwx::
//onLoadFW(OSKextRequestTag requestTag, OSReturn result, const void *resourceData, uint32_t resourceDataLength, void *context)
//{
//    XYLog("onLoadFW callback ret=0x%08x length=%d", result, resourceDataLength);
//    ResourceCallbackContext *resourceContxt = (ResourceCallbackContext*)context;
//    IOLockLock(resourceContxt->context->_fwLoadLock);
//    if (resourceDataLength > 0) {
//        XYLog("onLoadFW return success");
//        resourceContxt->resource = OSData::withBytes(resourceData, resourceDataLength);
//    }
//    IOLockUnlock(resourceContxt->context->_fwLoadLock);
//    IOLockWakeup(resourceContxt->context->_fwLoadLock, resourceContxt->context, false);
//    XYLog("onLoadFW wakeupOn");
//}

int ItlIwx::
iwx_read_firmware(struct iwx_softc *sc)
{
    if (sc->sc_be.family == IwxBE::None)
        return iwx_read_firmware_file(sc);
    if (sc->sc_fw.fw_status == IWX_FW_STATUS_DONE)
        return 0;
    if (sc->sc_fw.fw_status == IWX_FW_STATUS_INPROGRESS)
        return EBUSY;

    unsigned mac = CSR_HW_REV_TYPE(sc->sc_hw_rev);
    unsigned step = IWX_CSR_HW_REV_STEP(sc->sc_hw_rev);
    if (sc->sc_be.family == IwxBE::BZ) {
        if (!iwx_nic_lock(sc))
            return EBUSY;
        uint32_t control = iwx_read_umac_prph(sc, IWX_WFPM_CTRL_REG);
        iwx_write_umac_prph(sc, IWX_WFPM_CTRL_REG, control | 0x80000000);
        uint32_t cnvi = iwx_read_umac_prph(sc, IWX_CNVI_AUX_MISC_CHIP);
        step = IwxBE::bzStep(mac, cnvi);
        if (!CSR_HW_RFID_TYPE(sc->sc_hw_rf_id)) {
            uint32_t crf = iwx_read_prph(sc, IWX_SD_REG_VER_GEN2);
            uint32_t otp = iwx_read_umac_prph(sc, IWX_WFPM_OTP_CFG1_ADDR);
            sc->sc_hw_rf_id = IwxBE::mappedRF(crf, cnvi, otp);
        }
        iwx_nic_unlock(sc);
        if (step > 3)
            return ENOTSUP;
        sc->sc_hw_rev = (sc->sc_hw_rev & ~0xc) | (step << 2);
    }
    if (!IwxBE::makePrefix(sc->sc_be, mac, step, sc->sc_hw_rf_id)) {
        XYLog("BE unsupported MAC/RF: rev=0x%x rfid=0x%x\n", sc->sc_hw_rev, sc->sc_hw_rf_id);
        return ENOTSUP;
    }
    sc->sc_pcitag->setProperty("AirportItlwm-FirmwarePrefix", sc->sc_be.prefix);
    sc->sc_pcitag->setProperty("AirportItlwm-FirmwareAPILimit", sc->sc_be.max_api, 32);
    int err = ENOENT;
    for (unsigned index = 0; IwxBE::candidate(sc->sc_be, index); ++index) {
        sc->sc_fwname = sc->sc_be.firmware;
        XYLog("BE firmware candidate %s PNVM %s\n", sc->sc_fwname, sc->sc_be.pnvm);
        if (getFWDescByName(sc->sc_fwname) == NULL || getFWDescByName(sc->sc_be.pnvm) == NULL) {
            XYLog("BE candidate resource pair unavailable\n");
            continue;
        }
        err = iwx_read_firmware_file(sc);
        if (err == ENOMEM || err == EBUSY)
            return err;
        if (!err && (sc->sc_fw_api != sc->sc_be.selected_api ||
            !IwxBE::compatible(sc->sc_fw_api,
                isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT),
                [this, sc](unsigned group, unsigned cmd) { return iwx_lookup_cmd_ver(sc, group, cmd); }))) {
            XYLog("BE firmware API/command ABI rejected: %s\n", sc->sc_fwname);
            iwx_fw_info_free(&sc->sc_fw);
            sc->sc_fw.fw_status = IWX_FW_STATUS_NONE;
            err = ENOTSUP;
        }
        if (!err) {
            sc->sc_pcitag->setProperty("AirportItlwm-FirmwareAPI", sc->sc_fw_api, 32);
            sc->sc_pcitag->setProperty("AirportItlwm-PNVMName", sc->sc_be.pnvm);
            sc->sc_pcitag->setProperty("AirportItlwm-FirmwareCandidateIndex", index, 32);
            return 0;
        }
    }
    return err;
}

int ItlIwx::
iwx_read_firmware_file(struct iwx_softc *sc)
{
    struct iwx_fw_info *fw = &sc->sc_fw;
    struct iwx_tlv_ucode_header *uhdr;
    struct iwx_ucode_tlv tlv;
    uint32_t tlv_type = 0;
    uint32_t tlv_index = 0;
    uint8_t *data;
    int err = 0;
    size_t len;
    OSData *fwData = NULL;
    
    if (fw->fw_status == IWX_FW_STATUS_DONE)
        return 0;
    
    if (fw->fw_status == IWX_FW_STATUS_INPROGRESS)
        return EBUSY;
    fw->fw_status = IWX_FW_STATUS_INPROGRESS;
    
    if (fw->fw_rawdata != NULL)
        iwx_fw_info_free(fw);
    
//    IOLockLock(_fwLoadLock);
//    ResourceCallbackContext context =
//    {
//        .context = this,
//        .resource = NULL
//    };
//
//    //here leaks
//    IOReturn ret = OSKextRequestResource(OSKextGetCurrentIdentifier(), sc->sc_fwname, onLoadFW, &context, NULL);
//    IOLockSleep(_fwLoadLock, this, 0);
//    IOLockUnlock(_fwLoadLock);
//    if (context.resource == NULL) {
//        XYLog("%s resource load fail.\n", sc->sc_fwname);
//        goto out;
//    }
//    fw->fw_rawdata = malloc(context.resource->getLength(), 1, 1);
//    memcpy(fw->fw_rawdata, context.resource->getBytesNoCopy(), context.resource->getLength());
//    fw->fw_rawsize = context.resource->getLength();
    fwData = getFWDescByName(sc->sc_fwname);
    if (fwData == NULL) {
        err = EINVAL;
        XYLog("%s resource load fail.\n", sc->sc_fwname);
        goto out;
    }
    fw->fw_rawsize = fwData->getLength() * 4;
    fw->fw_rawdata = malloc(fw->fw_rawsize, 1, 1);
    uncompressFirmware((u_char *)fw->fw_rawdata, (uint *)&fw->fw_rawsize, (u_char *)fwData->getBytesNoCopy(), fwData->getLength());
    XYLog("load firmware %s done\n", sc->sc_fwname);
    
    sc->sc_capaflags = 0;
    sc->sc_capa_n_scan_channels = IWX_DEFAULT_SCAN_CHANNELS;
    memset(sc->sc_enabled_capa, 0, sizeof(sc->sc_enabled_capa));
    memset(sc->sc_ucode_api, 0, sizeof(sc->sc_ucode_api));
    sc->n_cmd_versions = 0;
    sc->sc_fw_api = 0;
    memcpy(sc->sc_fw_mcc, "ZZ", sizeof(sc->sc_fw_mcc));
    sc->sc_fw_mcc_int = htole16(0x5a5a);
    
    uhdr = (struct iwx_tlv_ucode_header *)fw->fw_rawdata;
    if (*(uint32_t *)fw->fw_rawdata != 0
        || le32toh(uhdr->magic) != IWX_TLV_UCODE_MAGIC) {
        XYLog("%s: invalid firmware %s\n",
              DEVNAME(sc), sc->sc_fwname);
        err = EINVAL;
        goto out;
    }
    
    iwx_fw_version_str(sc->sc_fwver, sizeof(sc->sc_fwver),
             IWX_UCODE_MAJOR(le32toh(uhdr->ver)),
             IWX_UCODE_MINOR(le32toh(uhdr->ver)),
             IWX_UCODE_API(le32toh(uhdr->ver)));
    data = uhdr->data;
    len = fw->fw_rawsize - sizeof(*uhdr);
    
    XYLog("parsing firmware %s\n", sc->sc_fwname);
    while (len >= sizeof(tlv)) {
        size_t tlv_len;
        void *tlv_data;

        memcpy(&tlv, data, sizeof(tlv));
        tlv_len = le32toh(tlv.length);
        tlv_type = le32toh(tlv.type);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89LastTLVIndex", tlv_index, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89LastTLVType", tlv_type, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89LastTLVLen", tlv_len, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89RemainingLen", (uint32_t)len, 32);

        len -= sizeof(tlv);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89AfterHeaderRemaining", (uint32_t)len, 32);
        data += sizeof(tlv);
        tlv_data = data;

        if (len < tlv_len) {
            XYLog("%s: firmware too short: %zu bytes\n",
                  DEVNAME(sc), len);
            err = EINVAL;
            goto parse_out;
        }
        
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89BeforeSwitchRemaining", (uint32_t)len, 32);
        switch (tlv_type) {
            case IWX_UCODE_TLV_PROBE_MAX_LEN:
                if (tlv_len < sizeof(uint32_t)) {
                    err = EINVAL;
                    goto parse_out;
                }
                sc->sc_capa_max_probe_len
                = le32toh(*(uint32_t *)tlv_data);
                if (sc->sc_capa_max_probe_len >
                    IWX_SCAN_OFFLOAD_PROBE_REQ_SIZE) {
                    err = EINVAL;
                    goto parse_out;
                }
                break;
            case IWX_UCODE_TLV_PAN:
                if (tlv_len) {
                    err = EINVAL;
                    goto parse_out;
                }
                sc->sc_capaflags |= IWX_UCODE_TLV_FLAGS_PAN;
                break;
            case IWX_UCODE_TLV_FLAGS:
                if (tlv_len < sizeof(uint32_t)) {
                    err = EINVAL;
                    goto parse_out;
                }
                /*
                 * Apparently there can be many flags, but Linux driver
                 * parses only the first one, and so do we.
                 *
                 * XXX: why does this override IWX_UCODE_TLV_PAN?
                 * Intentional or a bug?  Observations from
                 * current firmware file:
                 *  1) TLV_PAN is parsed first
                 *  2) TLV_FLAGS contains TLV_FLAGS_PAN
                 * ==> this resets TLV_PAN to itself... hnnnk
                 */
                sc->sc_capaflags = le32toh(*(uint32_t *)tlv_data);
                break;
            case IWX_UCODE_TLV_CSCHEME:
                err = iwx_store_cscheme(sc, (uint8_t *)tlv_data, tlv_len);
                if (err)
                    goto parse_out;
                break;
            case IWX_UCODE_TLV_NUM_OF_CPU: {
                uint32_t num_cpu;
                if (tlv_len != sizeof(uint32_t)) {
                    err = EINVAL;
                    goto parse_out;
                }
                num_cpu = le32toh(*(uint32_t *)tlv_data);
                if (num_cpu < 1 || num_cpu > 2) {
                    err = EINVAL;
                    goto parse_out;
                }
                break;
            }
            case IWX_UCODE_TLV_SEC_RT:
                err = iwx_firmware_store_section(sc,
                                                 IWX_UCODE_TYPE_REGULAR, (uint8_t *)tlv_data, tlv_len);
                if (err)
                    goto parse_out;
                break;
            case IWX_UCODE_TLV_SEC_INIT:
                err = iwx_firmware_store_section(sc,
                                                 IWX_UCODE_TYPE_INIT, (uint8_t *)tlv_data, tlv_len);
                if (err)
                    goto parse_out;
                break;
            case IWX_UCODE_TLV_SEC_WOWLAN:
                err = iwx_firmware_store_section(sc,
                                                 IWX_UCODE_TYPE_WOW, (uint8_t *)tlv_data, tlv_len);
                if (err)
                    goto parse_out;
                break;
            case IWX_UCODE_TLV_DEF_CALIB:
                if (tlv_len != sizeof(struct iwx_tlv_calib_data)) {
                    err = EINVAL;
                    goto parse_out;
                }
                err = iwx_set_default_calib(sc, tlv_data);
                if (err)
                    goto parse_out;
                break;
            case IWX_UCODE_TLV_PHY_SKU:
                if (tlv_len != sizeof(uint32_t)) {
                    err = EINVAL;
                    goto parse_out;
                }
                sc->sc_fw_phy_config = le32toh(*(uint32_t *)tlv_data);
                break;
                
            case IWX_UCODE_TLV_API_CHANGES_SET: {
                struct iwx_ucode_api *api;
                int idx, i;
                if (tlv_len != sizeof(*api)) {
                    err = EINVAL;
                    goto parse_out;
                }
                api = (struct iwx_ucode_api *)tlv_data;
                idx = le32toh(api->api_index);
                if (idx >= howmany(IWX_NUM_UCODE_TLV_API, 32)) {
                    err = EINVAL;
                    goto parse_out;
                }
                for (i = 0; i < 32; i++) {
                    if ((le32toh(api->api_flags) & (1 << i)) == 0)
                        continue;
                    setbit(sc->sc_ucode_api, i + (32 * idx));
                }
                break;
            }
                
            case IWX_UCODE_TLV_ENABLED_CAPABILITIES: {
                struct iwx_ucode_capa *capa;
                int idx, i;
                if (tlv_len != sizeof(*capa)) {
                    err = EINVAL;
                    goto parse_out;
                }
                capa = (struct iwx_ucode_capa *)tlv_data;
                idx = le32toh(capa->api_index);
                sc->sc_pcitag->setProperty("AirportItlwm-Fw89CapaIndex", idx, 32);
                sc->sc_pcitag->setProperty("AirportItlwm-Fw89CapaBitmap", le32toh(capa->api_capa), 32);
                sc->sc_pcitag->setProperty("AirportItlwm-Fw89CapaLimit", howmany(IWX_NUM_UCODE_TLV_CAPA, 32), 32);
                if (idx >= howmany(IWX_NUM_UCODE_TLV_CAPA, 32)) {
                    sc->sc_pcitag->setProperty("AirportItlwm-Fw89CapaReject", "index-limit");
                    goto parse_out;
                }
                for (i = 0; i < 32; i++) {
                    if ((le32toh(capa->api_capa) & (1 << i)) == 0)
                        continue;
                    setbit(sc->sc_enabled_capa, i + (32 * idx));
                }
                sc->sc_pcitag->setProperty("AirportItlwm-Fw89CapaAccepted", "yes");
                break;
            }
                
            case IWX_UCODE_TLV_SDIO_ADMA_ADDR:
            case IWX_UCODE_TLV_FW_GSCAN_CAPA:
                /* ignore, not used by current driver */
                break;
                
            case IWX_UCODE_TLV_SEC_RT_USNIFFER:
                err = iwx_firmware_store_section(sc,
                                                 IWX_UCODE_TYPE_REGULAR_USNIFFER, (uint8_t *)tlv_data,
                                                 tlv_len);
                if (err)
                    goto parse_out;
                break;
                
            case IWX_UCODE_TLV_PAGING:
                if (tlv_len != sizeof(uint32_t)) {
                    err = EINVAL;
                    goto parse_out;
                }
                break;
                
            case IWX_UCODE_TLV_N_SCAN_CHANNELS:
                if (tlv_len != sizeof(uint32_t)) {
                    err = EINVAL;
                    goto parse_out;
                }
                sc->sc_capa_n_scan_channels =
                le32toh(*(uint32_t *)tlv_data);
                if (sc->sc_capa_n_scan_channels > IWX_MAX_SCAN_CHANNELS) {
                    err = ERANGE;
                    goto parse_out;
                }
                break;
                
            case IWX_UCODE_TLV_FW_VERSION:
                if (tlv_len != sizeof(uint32_t) * 3) {
                    err = EINVAL;
                    goto parse_out;
                }
                sc->sc_fw_api = le32toh(((uint32_t *)tlv_data)[0]);
                iwx_fw_version_str(sc->sc_fwver, sizeof(sc->sc_fwver),
                         sc->sc_fw_api,
                         le32toh(((uint32_t *)tlv_data)[1]),
                         le32toh(((uint32_t *)tlv_data)[2]));
                break;
                
            case IWX_UCODE_TLV_FW_DBG_DEST: {
                struct iwx_fw_dbg_dest_tlv_v1 *dest_v1 = NULL;
                
                fw->dbg_dest_ver = (uint8_t *)tlv_data;
                if (*fw->dbg_dest_ver != 0) {
                    err = EINVAL;
                    goto parse_out;
                }
                
                if (fw->dbg_dest_tlv_init)
                    break;
                fw->dbg_dest_tlv_init = true;
                
                dest_v1 = (struct iwx_fw_dbg_dest_tlv_v1 *)tlv_data;
                fw->dbg_dest_tlv_v1 = dest_v1;
                fw->n_dest_reg = tlv_len -
                offsetof(struct iwx_fw_dbg_dest_tlv_v1, reg_ops);
                fw->n_dest_reg /= sizeof(dest_v1->reg_ops[0]);
                DPRINTF(("%s: found debug dest; n_dest_reg=%d\n", __func__, fw->n_dest_reg));
                break;
            }
                
            case IWX_UCODE_TLV_FW_DBG_CONF: {
                struct iwx_fw_dbg_conf_tlv *conf = (struct iwx_fw_dbg_conf_tlv *)tlv_data;
                
                if (!fw->dbg_dest_tlv_init ||
                    conf->id >= nitems(fw->dbg_conf_tlv) ||
                    fw->dbg_conf_tlv[conf->id] != NULL)
                    break;
                
                DPRINTF(("Found debug configuration: %d\n", conf->id));
                fw->dbg_conf_tlv[conf->id] = conf;
                fw->dbg_conf_tlv_len[conf->id] = tlv_len;
                break;
            }
                
            case IWX_UCODE_TLV_UMAC_DEBUG_ADDRS: {
                struct iwx_umac_debug_addrs *dbg_ptrs =
                (struct iwx_umac_debug_addrs *)tlv_data;
                
                if (tlv_len != sizeof(*dbg_ptrs)) {
                    err = EINVAL;
                    goto parse_out;
                }
                if (sc->sc_device_family < IWX_DEVICE_FAMILY_22000)
                    break;
                sc->sc_uc.uc_umac_error_event_table =
                le32toh(dbg_ptrs->error_info_addr) &
                ~IWX_FW_ADDR_CACHE_CONTROL;
                sc->sc_uc.error_event_table_tlv_status |=
                IWX_ERROR_EVENT_TABLE_UMAC;
                break;
            }
                
            case IWX_UCODE_TLV_LMAC_DEBUG_ADDRS: {
                struct iwx_lmac_debug_addrs *dbg_ptrs =
                (struct iwx_lmac_debug_addrs *)tlv_data;
                
                if (tlv_len != sizeof(*dbg_ptrs)) {
                    err = EINVAL;
                    goto parse_out;
                }
                if (sc->sc_device_family < IWX_DEVICE_FAMILY_22000)
                    break;
                sc->sc_uc.uc_lmac_error_event_table[0] =
                le32toh(dbg_ptrs->error_event_table_ptr) &
                ~IWX_FW_ADDR_CACHE_CONTROL;
                sc->sc_uc.error_event_table_tlv_status |=
                IWX_ERROR_EVENT_TABLE_LMAC1;
                break;
            }
                
            case IWX_UCODE_TLV_FW_MEM_SEG:
                break;

            case IWX_UCODE_TLV_PNVM_DATA:
                /* Embedded PNVM package; the buffer lives in fw_rawdata.
                 * Mirrors upstream IWL_UCODE_TLV_PNVM_DATA handling. */
                if (fw->pnvm_embed)
                    break;
                fw->pnvm_embed = (const uint8_t *)tlv_data;
                fw->pnvm_embed_len = tlv_len;
                XYLog("Found embedded PNVM data, len %zu\n", tlv_len);
                break;
                
            case IWX_UCODE_TLV_IML:
                if (sizeof(sc->sc_iml) < tlv_len) {
                    XYLog("IML max len mismatch. len1: %zu len2: %zu\n", sizeof(sc->sc_iml), tlv_len);
                    err = EINVAL;
                    goto parse_out;
                }
                sc->sc_iml_len = (uint32_t)tlv_len;
                memcpy(sc->sc_iml, tlv_data, sc->sc_iml_len);
                sc->sc_pcitag->setProperty("AirportItlwm-Fw89ParsedIMLLen", sc->sc_iml_len, 32);
                break;
                
            case IWX_UCODE_TLV_CMD_VERSIONS:
                if (tlv_len % sizeof(struct iwx_fw_cmd_version)) {
                    tlv_len /= sizeof(struct iwx_fw_cmd_version);
                    tlv_len *= sizeof(struct iwx_fw_cmd_version);
                }
                if (sc->n_cmd_versions != 0) {
                    err = EINVAL;
                    goto parse_out;
                }
                if (tlv_len > sizeof(sc->cmd_versions)) {
                    err = EINVAL;
                    goto parse_out;
                }
                memcpy(&sc->cmd_versions[0], tlv_data, tlv_len);
                sc->n_cmd_versions = (int)(tlv_len / sizeof(struct iwx_fw_cmd_version));
                break;
                
            case IWX_UCODE_TLV_FW_RECOVERY_INFO:
                break;
                
            case IWX_UCODE_TLV_FW_FSEQ_VERSION: {
                struct sfseq_ver {
                    uint8_t version[32];
                    uint8_t sha1[20];
                };
                sfseq_ver *seq_ver = (sfseq_ver *)tlv_data;
                if (tlv_len != sizeof(struct sfseq_ver)) {
                    err = EINVAL;
                    goto parse_out;
                }
                XYLog("TLV_FW_FSEQ_VERSION: %s\n", seq_ver->version);
            }
                break;
                
            case IWX_UCODE_PHY_INTEGRATION_VERSION:
                break;
            case IWX_UCODE_TLV_FW_NUM_STATIONS:
                if (tlv_len != sizeof(uint32_t)) {
                    err = EINVAL;
                    goto parse_out;
                }
                sc->sc_capa_num_stations = le32toh(*(uint32_t *)tlv_data);
                if (sc->sc_capa_num_stations > IWX_STATION_COUNT_MAX) {
                    XYLog("%d is an invalid number of station\n",
                          sc->sc_capa_num_stations);
                    err = EINVAL;
                    goto parse_out;
                }
                break;
                
                /* undocumented TLVs found in iwx-cc-a0-48 image */
            case 58:
            case 0x1000003:
            case 0x1000004:
                break;
                
                /* undocumented TLVs found in iwx-cc-a0-48 image */
            case 0x1000000:
            case 0x1000002:
            case IWX_UCODE_TLV_TYPE_DEBUG_INFO:
            case IWX_UCODE_TLV_TYPE_BUFFER_ALLOCATION:
            case IWX_UCODE_TLV_TYPE_HCMD:
            case IWX_UCODE_TLV_TYPE_REGIONS:
            case IWX_UCODE_TLV_TYPE_TRIGGERS:
            case IWX_UCODE_TLV_TYPE_CONF_SET:
                break;

                /* undocumented TLV found in iwx-cc-a0-67 image */
            case 0x100000b:
                break;
                
            default:
                //            err = EINVAL;
                //            goto parse_out;
                XYLog("%s unhandle section type= %d\n", __FUNCTION__, tlv_type);
                break;
        }
        
        /*
         * Check for size_t overflow and ignore missing padding at
         * end of firmware file.
         */
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89PostSwitchRemaining", (uint32_t)len, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89RoundupTLVLen", (uint32_t)roundup(tlv_len, 4), 32);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89SwitchErr", err, 32);
        if (roundup(tlv_len, 4) > len) {
            sc->sc_pcitag->setProperty("AirportItlwm-Fw89BreakReason", "post-switch-length");
            break;
        }

        len -= roundup(tlv_len, 4);
        data += roundup(tlv_len, 4);
        tlv_index++;
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89AfterAdvanceIndex", tlv_index, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89AfterAdvanceRemaining", (uint32_t)len, 32);
    }

    KASSERT(err == 0, "err == 0");
    
    XYLog("firmware parse done: %s %s\n", sc->sc_fwname, sc->sc_fwver);
    
parse_out:
    if (err) {
        XYLog("%s: firmware parse error %d, "
              "section type %d\n", DEVNAME(sc), err, tlv_type);
    }
    
out:
    if (err) {
        fw->fw_status = IWX_FW_STATUS_NONE;
        if (fw->fw_rawdata != NULL)
            iwx_fw_info_free(fw);
    } else
        fw->fw_status = IWX_FW_STATUS_DONE;
    wakeupOn(&sc->sc_fw);

    OSSafeReleaseNULL(fwData);
    
    return err;
}

struct iwx_pnvm_section {
    uint32_t offset;
    const uint8_t data[];
} __packed;

int ItlIwx::
iwx_pnvm_handle_section(struct iwx_softc *sc, const uint8_t *data, size_t len)
{
    struct iwx_ucode_tlv *tlv;
    uint32_t sha1 = 0;
    uint16_t mac_type = 0, rf_id = 0;
    uint8_t *pnvm_data = NULL, *tmp;
    bool hw_match = false;
    uint32_t size = 0;
    uint32_t segment_offset[IWX_MAX_DRAM_ENTRY], segment_size[IWX_MAX_DRAM_ENTRY];
    int segment_count = 0;
    int err = 0;
    struct iwx_prph_scratch_ctrl_cfg *prph_sc_ctrl;
    
    XYLog("Handling PNVM section\n");
    
    while (len >= sizeof(*tlv)) {
        uint32_t tlv_len, tlv_type;
        
        len -= sizeof(*tlv);
        tlv = (struct iwx_ucode_tlv *)data;
        
        tlv_len = le32toh(tlv->length);
        tlv_type = le32toh(tlv->type);
        
        if (len < tlv_len) {
            XYLog("invalid TLV len: %zd/%u\n",
                  len, tlv_len);
            err = -EINVAL;
            goto out;
        }
        
        data += sizeof(*tlv);
        
        switch (tlv_type) {
            case IWX_UCODE_TLV_PNVM_VERSION:
                if (tlv_len < sizeof(__le32)) {
                    XYLog("Invalid size for IWL_UCODE_TLV_PNVM_VERSION (expected %zd, got %d)\n",
                          sizeof(__le32), tlv_len);
                    break;
                }
                
                sha1 = le32_to_cpup((__le32 *)data);
                
                XYLog("Got IWL_UCODE_TLV_PNVM_VERSION %0x\n",
                      sha1);
                break;
            case IWX_UCODE_TLV_HW_TYPE:
                if (tlv_len < 2 * sizeof(__le16)) {
                    XYLog("Invalid size for IWL_UCODE_TLV_HW_TYPE (expected %zd, got %d)\n",
                          2 * sizeof(__le16), tlv_len);
                    break;
                }
                
                if (hw_match)
                    break;

                mac_type = le16_to_cpup((__le16 *)data);
                rf_id = le16_to_cpup((__le16 *)(data + sizeof(__le16)));
                
                XYLog("Got IWL_UCODE_TLV_HW_TYPE mac_type 0x%0x rf_id 0x%0x\n",
                      mac_type, rf_id);
                
                if (mac_type == CSR_HW_REV_TYPE(sc->sc_hw_rev) &&
                    rf_id == CSR_HW_RFID_TYPE(sc->sc_hw_rf_id))
                    hw_match = true;
                break;
            case IWX_UCODE_TLV_SEC_RT: {
                if (tlv_len < sizeof(struct iwx_pnvm_section) ||
                    segment_count == IWX_MAX_DRAM_ENTRY) {
                    err = EINVAL;
                    goto out;
                }
                struct iwx_pnvm_section *section = (struct iwx_pnvm_section *)data;
                u32 data_len = tlv_len - sizeof(*section);
                
                XYLog("Got IWL_UCODE_TLV_SEC_RT len %d\n",
                      tlv_len);
                
                /* TODO: remove, this is a deprecated separator */
                if (le32_to_cpup((__le32 *)data) == 0xddddeeee) {
                    XYLog("Ignoring separator.\n");
                    break;
                }
                
                XYLog("Adding data (size %d)\n",
                      data_len);
                
                tmp = (uint8_t *)malloc(size + data_len, 0, 0);
                if (!tmp) {
                    XYLog("Couldn't allocate (more) pnvm_data\n");
                    
                    err = -ENOMEM;
                    goto out;
                }
                if (pnvm_data && size > 0) {
                    memcpy(tmp, pnvm_data, size);
                    ::free(pnvm_data);
                }
                
                pnvm_data = tmp;
                
                memcpy(pnvm_data + size, section->data, data_len);
                segment_offset[segment_count] = size;
                segment_size[segment_count++] = data_len;
                
                size += data_len;
                
                break;
            }
            case IWX_UCODE_TLV_PNVM_SKU:
                XYLog("New PNVM section started, stop parsing.\n");
                goto done;
            default:
                XYLog("Found TLV 0x%0x, len %d\n",
                      tlv_type, tlv_len);
                break;
        }
        
        if (roundup(tlv_len, 4) > len)
            break;
        
        len -= roundup(tlv_len, 4);
        data += roundup(tlv_len, 4);
    }
    
done:
    if (!hw_match) {
        XYLog("HW mismatch, skipping PNVM section (need mac_type 0x%x rf_id 0x%x)\n",
                 CSR_HW_REV_TYPE(sc->sc_hw_rev),
                 CSR_HW_RFID_TYPE(sc->sc_hw_rf_id));
        err = -ENOENT;
        goto out;
    }

    if (!size) {
        XYLog("Empty PNVM, skipping.\n");
        err = -ENOENT;
        goto out;
    }
    
    XYLog("loaded PNVM version %08x\n", sha1);
    sc->sc_pcitag->setProperty("AirportItlwm-PNVMVersion", sha1, 32);
    sc->sc_pcitag->setProperty("AirportItlwm-PNVMDramLen", size, 32);
    
    prph_sc_ctrl = &((struct iwx_prph_scratch *)sc->prph_scratch_dma.vaddr)->ctrl_cfg;
    
    iwx_free_pnvm_dma(sc);
    err = iwx_dma_contig_alloc(sc->sc_dmat, &sc->pnvm_dram,
        isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG) ?
        sizeof(struct iwx_pnvm_info_dram) : size, 0);
    if (err) {
        XYLog("%s: could not allocate context info DMA memory\n",
              DEVNAME(sc));
        goto out;
    }
    
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG)) {
        struct iwx_pnvm_info_dram *info =
            (struct iwx_pnvm_info_dram *)sc->pnvm_dram.vaddr;
        memset(info, 0, sizeof(*info));
        for (int i = 0; i < segment_count; i++) {
            err = iwx_dma_contig_alloc(sc->sc_dmat, &sc->pnvm_seg_dma[i], segment_size[i], 0);
            if (err) {
                iwx_free_pnvm_dma(sc);
                goto out;
            }
            sc->pnvm_seg_count++;
            memcpy(sc->pnvm_seg_dma[i].vaddr, pnvm_data + segment_offset[i], segment_size[i]);
            info->pnvm_img[i] = htole64(sc->pnvm_seg_dma[i].paddr);
        }
    } else
        memcpy(sc->pnvm_dram.vaddr, pnvm_data, size);
    
    prph_sc_ctrl->pnvm_cfg.pnvm_base_addr =
        htole64(sc->pnvm_dram.paddr);
    prph_sc_ctrl->pnvm_cfg.pnvm_size =
        htole32(size);
    
out:
    ::free(pnvm_data);
    
    return err;
}

int ItlIwx::
iwx_read_pnvm(struct iwx_softc *sc)
{
    int err = 0;
    OSData *fwData = NULL;
    struct iwx_fw_info *fw = &sc->sc_fw;
    char fwname_copy[64];
    char pnvm_name[64];
    struct iwx_ucode_tlv *tlv;
    uint8_t *data;
    size_t len;
    const char *find;
    
    if (fw->pnvm_rawdata != NULL)
        iwx_pnvm_free(fw);
    strlcpy(fwname_copy, sc->sc_fwname, sizeof(fwname_copy));
    find = strrchr(sc->sc_fwname, '-');
    if (!find)
        goto out;
    if (find - sc->sc_fwname - 1 <= 0)
        goto out;
    fwname_copy[find - sc->sc_fwname] = '\0';
    
    snprintf(pnvm_name, sizeof(pnvm_name), "%s.pnvm", fwname_copy);
    if (sc->sc_be.family != IwxBE::None)
        strlcpy(pnvm_name, sc->sc_be.pnvm, sizeof(pnvm_name));

    /*
     * Firmware newer than the AX210 generation (e.g. core 107) embeds its
     * own PNVM package in the .ucode file (TLV IWX_UCODE_TLV_PNVM_DATA).
     * It must be used instead of any external .pnvm file: the external
     * files belong to older firmware releases and their PHY sections do
     * not match this firmware (the FW asserts after ALIVE with them).
     * This mirrors upstream iwl_select_pnvm_source() -> IWL_PNVM_SOURCE_EMBEDDED.
     */
    if (fw->pnvm_embed != NULL && fw->pnvm_embed_len != 0) {
        if (fw->pnvm_rawdata != NULL)
            iwx_pnvm_free(fw);
        snprintf(pnvm_name, sizeof(pnvm_name), "%s#embedded", sc->sc_fwname);
        sc->sc_pcitag->setProperty("AirportItlwm-PNVMName", pnvm_name);
        sc->sc_pcitag->setProperty("AirportItlwm-PNVMSource", "embedded");
        sc->sc_pcitag->setProperty("AirportItlwm-PNVMImageLen", (uint32_t)fw->pnvm_embed_len, 32);
        XYLog("Using embedded PNVM package, len %zu\n", fw->pnvm_embed_len);

        data = (uint8_t *)fw->pnvm_embed;
        len = fw->pnvm_embed_len;
        goto parse;
    }

    sc->sc_pcitag->setProperty("AirportItlwm-PNVMName", pnvm_name);
    sc->sc_pcitag->setProperty("AirportItlwm-PNVMSource", "external");
    
    fwData = getFWDescByName(pnvm_name);

    if (fwData == NULL) {
        err = EINVAL;
        XYLog("%s resource load fail.\n", pnvm_name);
        goto out;
    }
    fw->pnvm_rawsize = fwData->getLength() * 20;
    fw->pnvm_rawdata = malloc(fw->pnvm_rawsize, 1, 1);
    uncompressFirmware((u_char *)fw->pnvm_rawdata, (uint *)&fw->pnvm_rawsize, (u_char *)fwData->getBytesNoCopy(), fwData->getLength());
    XYLog("load firmware %s done %zu\n", pnvm_name, fw->pnvm_rawsize);
    
    XYLog("Parsing PNVM file\n");
    
    data = (uint8_t *)fw->pnvm_rawdata;
    len = fw->pnvm_rawsize;
    
parse:
    while (len >= sizeof(*tlv)) {
        uint32_t tlv_len, tlv_type;

        len -= sizeof(*tlv);
        tlv = (struct iwx_ucode_tlv *)data;

        tlv_len = le32toh(tlv->length);
        tlv_type = le32toh(tlv->type);

        if (len < tlv_len || roundup(tlv_len, 4) > len) {
            XYLog("invalid TLV len: %zd/%u\n",
                len, tlv_len);
            err = -EINVAL;
            goto out;
        }

        if (tlv_type == IWX_UCODE_TLV_PNVM_SKU) {
            struct iwx_sku_id *sku_id =
                (struct iwx_sku_id *)(data + sizeof(*tlv));

            XYLog("Got IWL_UCODE_TLV_PNVM_SKU len %d\n",
                     tlv_len);
            XYLog("sku_id 0x%0x 0x%0x 0x%0x\n",
                     le32toh(sku_id->data[0]),
                     le32toh(sku_id->data[1]),
                     le32toh(sku_id->data[2]));

            data += sizeof(*tlv) + roundup(tlv_len, 4);
            len -= roundup(tlv_len, 4);

            if (sc->sku_id[0] == le32toh(sku_id->data[0]) &&
                sc->sku_id[1] == le32toh(sku_id->data[1]) &&
                sc->sku_id[2] == le32toh(sku_id->data[2])) {

                err = iwx_pnvm_handle_section(sc, data, len);
                if (!err)
                    goto out;
            } else {
                XYLog("SKU ID didn't match!\n");
            }
        } else {
            data += sizeof(*tlv) + roundup(tlv_len, 4);
            len -= roundup(tlv_len, 4);
        }
    }
    
    XYLog("PNVM parse done\n");
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ)
        err = ENOENT;
    
out:
    OSSafeReleaseNULL(fwData);
    
    return err;
}

int ItlIwx::
iwx_load_pnvm(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    int err;
    sc->sc_pnvm_status = UINT32_MAX;
    sc->sc_pnvm_payload_len = UINT32_MAX;
    
    /* if the SKU_ID is empty, there's nothing to do */
    if (!sc->sku_id[0] && !sc->sku_id[1] && !sc->sku_id[2])
        return sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ ? ENOENT : 0;
    
    err = iwx_read_pnvm(sc);
    if (err)
        return err;
    sc->sc_init_complete &= ~IWX_PNVM_COMPLETE;
    sc->sc_pnvm_status = UINT32_MAX;
    /* kick the doorbell */
    if (iwx_nic_lock(sc)) {
        iwx_write_umac_prph(sc, IWX_UREG_DOORBELL_TO_ISR6,
        IWX_UREG_DOORBELL_TO_ISR6_PNVM);
        iwx_nic_unlock(sc);
    } else
        return EBUSY;
    
    err = iwx_wait_notification(sc, &sc->sc_init_complete, IWX_PNVM_COMPLETE, 2000);
    if (err == ENXIO)
        return err;
    
    iwx_pnvm_free(&sc->sc_fw);
    // Match the reference wait contract and keep the firmware status diagnostic.
    if (!err && sc->sc_pnvm_payload_len != sizeof(uint32_t))
        return EINVAL;
    
    return err;
}

static uint32_t iwx_prph_msk(struct iwx_softc *sc)
{
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        return 0x00FFFFFF;
    else
        return 0x000FFFFF;
}

uint32_t ItlIwx::
iwx_read_prph_unlocked(struct iwx_softc *sc, uint32_t addr)
{
    IWX_WRITE(sc,
              IWX_HBUS_TARG_PRPH_RADDR, ((addr & iwx_prph_msk(sc)) | (3 << 24)));
    IWX_BARRIER_READ_WRITE(sc);
    return IWX_READ(sc, IWX_HBUS_TARG_PRPH_RDAT);
}

uint32_t ItlIwx::
iwx_read_prph(struct iwx_softc *sc, uint32_t addr)
{
    iwx_nic_assert_locked(sc);
    return iwx_read_prph_unlocked(sc, addr);
}

uint32_t ItlIwx::
iwx_read_umac_prph(struct iwx_softc *sc, uint32_t addr)
{
    int off = 0;
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        off = GEN3_UMAC_PRPH_OFFSET;
    return iwx_read_prph(sc, off + addr);
}

void ItlIwx::
iwx_write_prph_unlocked(struct iwx_softc *sc, uint32_t addr, uint32_t val)
{
    IWX_WRITE(sc,
              IWX_HBUS_TARG_PRPH_WADDR, ((addr & iwx_prph_msk(sc)) | (3 << 24)));
    IWX_BARRIER_WRITE(sc);
    IWX_WRITE(sc, IWX_HBUS_TARG_PRPH_WDAT, val);
}

void ItlIwx::
iwx_write_umac_prph(struct iwx_softc *sc, uint32_t addr, uint32_t val)
{
    int off = 0;
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        off = GEN3_UMAC_PRPH_OFFSET;
    iwx_write_prph(sc, off + addr, val);
}

void ItlIwx::
iwx_write_prph(struct iwx_softc *sc, uint32_t addr, uint32_t val)
{
    iwx_nic_assert_locked(sc);
    iwx_write_prph_unlocked(sc, addr, val);
}

void ItlIwx::
iwx_write_prph64(struct iwx_softc *sc, uint64_t addr, uint64_t val)
{
    iwx_write_prph(sc, (uint32_t)addr, val & 0xffffffff);
    iwx_write_prph(sc, (uint32_t)addr + 4, val >> 32);
}

int ItlIwx::
iwx_read_mem(struct iwx_softc *sc, uint32_t addr, void *buf, int dwords)
{
    int offs, err = 0;
    uint32_t *vals = (uint32_t *)buf;
    
    if (iwx_nic_lock(sc)) {
        IWX_WRITE(sc, IWX_HBUS_TARG_MEM_RADDR, addr);
        for (offs = 0; offs < dwords; offs++)
            vals[offs] = le32toh(IWX_READ(sc, IWX_HBUS_TARG_MEM_RDAT));
        iwx_nic_unlock(sc);
    } else {
        err = EBUSY;
    }
    return err;
}

int ItlIwx::
iwx_write_mem(struct iwx_softc *sc, uint32_t addr, const void *buf, int dwords)
{
    int offs;
    const uint32_t *vals = (const uint32_t *)buf;
    
    if (iwx_nic_lock(sc)) {
        IWX_WRITE(sc, IWX_HBUS_TARG_MEM_WADDR, addr);
        /* WADDR auto-increments */
        for (offs = 0; offs < dwords; offs++) {
            uint32_t val = vals ? vals[offs] : 0;
            IWX_WRITE(sc, IWX_HBUS_TARG_MEM_WDAT, val);
        }
        iwx_nic_unlock(sc);
    } else {
        return EBUSY;
    }
    return 0;
}

int ItlIwx::
iwx_write_mem32(struct iwx_softc *sc, uint32_t addr, uint32_t val)
{
    return iwx_write_mem(sc, addr, &val, 1);
}

/*
 * A register that reads as all ones means the device is not answering on
 * the bus. That can happen briefly while the PCIe link comes back after
 * resume, so an all-ones read never counts as success but polling goes on
 * until the caller's timeout.
 */
int ItlIwx::
iwx_poll_bit(struct iwx_softc *sc, int reg, uint32_t bits, uint32_t mask,
             int timo)
{
    uint32_t val;

    for (;;) {
        val = IWX_READ(sc, reg);
        if (val != 0xffffffff && (val & mask) == (bits & mask))
            return 1;
        if (timo < 10) {
            if (val == 0xffffffff)
                XYLog("%s: device not responding (reg 0x%x reads 0xffffffff)\n",
                      DEVNAME(sc), reg);
            return 0;
        }
        timo -= 10;
        DELAY(10);
    }
}

int ItlIwx::
iwx_nic_lock(struct iwx_softc *sc)
{
    uint32_t access_req, ready, mask;
    if (sc->sc_nic_locks > 0) {
        iwx_nic_assert_locked(sc);
        sc->sc_nic_locks++;
        return 1; /* already locked */
    }
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ) {
        access_req = IWX_CSR_GP_CNTRL_REG_FLAG_BZ_MAC_ACCESS_REQ;
        ready = mask = IWX_CSR_GP_CNTRL_REG_FLAG_MAC_STATUS;
    } else {
        access_req = IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ;
        ready = IWX_CSR_GP_CNTRL_REG_VAL_MAC_ACCESS_EN;
        mask = IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY |
               IWX_CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP;
    }
    IWX_SETBITS(sc, IWX_CSR_GP_CNTRL, access_req);
    
    DELAY(2);
    
    if (iwx_poll_bit(sc, IWX_CSR_GP_CNTRL, ready, mask, 150000)) {
        sc->sc_nic_locks++;
        return 1;
    }
    
    XYLog("%s: acquiring device failed\n", DEVNAME(sc));
    return 0;
}

void ItlIwx::
iwx_nic_assert_locked(struct iwx_softc *sc)
{
    if (sc->sc_nic_locks <= 0)
        panic("%s: nic locks counter %d", DEVNAME(sc), sc->sc_nic_locks);
}

void ItlIwx::
iwx_nic_unlock(struct iwx_softc *sc)
{
    uint32_t access_req = sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ ?
        IWX_CSR_GP_CNTRL_REG_FLAG_BZ_MAC_ACCESS_REQ :
        IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ;
    if (sc->sc_nic_locks > 0) {
        if (--sc->sc_nic_locks == 0)
            IWX_CLRBITS(sc, IWX_CSR_GP_CNTRL, access_req);
    } else
        XYLog("%s: NIC already unlocked\n", DEVNAME(sc));
}

void ItlIwx::
iwx_set_bits_mask_prph(struct iwx_softc *sc, uint32_t reg, uint32_t bits,
                       uint32_t mask)
{
    uint32_t val;
    
    /* XXX: no error path? */
    if (iwx_nic_lock(sc)) {
        val = iwx_read_prph(sc, reg) & mask;
        val |= bits;
        iwx_write_prph(sc, reg, val);
        iwx_nic_unlock(sc);
    }
}

void ItlIwx::
iwx_set_bits_prph(struct iwx_softc *sc, uint32_t reg, uint32_t bits)
{
    iwx_set_bits_mask_prph(sc, reg, bits, ~0);
}

void ItlIwx::
iwx_clear_bits_prph(struct iwx_softc *sc, uint32_t reg, uint32_t bits)
{
    iwx_set_bits_mask_prph(sc, reg, 0, ~bits);
}

bool allocDmaMemory2(bus_dma_tag_t tag, struct iwx_dma_info *dma, size_t size, int alignment)
{
#ifdef AIRPORT_VTD
    if (!tag || !dma || size > UINT32_MAX || alignment < 0 ||
        !tag->allocate(static_cast<uint32_t>(size), alignment, dma->mapping))
        return false;
    dma->vaddr = dma->mapping.vaddr;
    dma->paddr = dma->mapping.address;
    dma->size = static_cast<bus_size_t>(size);
    return true;
#else
    IOBufferMemoryDescriptor *bmd;
    IODMACommand::Segment64 seg;
    UInt64 ofs = 0;
    UInt32 numSegs = 1;
    
    bmd = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous | kIOMapInhibitCache, size, DMA_BIT_MASK(64));
    
    if (bmd == NULL) {
        XYLog("%s alloc DMA memory failed.\n", __FUNCTION__);
        return false;
    }
    
    if (bmd->prepare() != kIOReturnSuccess) {
        XYLog("%s prepare DMA memory failed.\n", __FUNCTION__);
        bmd->release();
        bmd = NULL;
        return false;
    }
    IODMACommand *cmd = IODMACommand::withSpecification(kIODMACommandOutputHost64, 64, 0, IODMACommand::kMapped, 0, alignment);
    
    if (cmd == NULL) {
        XYLog("%s alloc IODMACommand memory failed.\n", __FUNCTION__);
        bmd->complete();
        bmd->release();
        return false;
    }

    if (cmd->setMemoryDescriptor(bmd) != kIOReturnSuccess
        || cmd->gen64IOVMSegments(&ofs, &seg, &numSegs) != kIOReturnSuccess) {
        cmd->release();
        cmd = NULL;
        bmd->complete();
        bmd->release();
        bmd = NULL;
        return false;
    }
    dma->paddr = seg.fIOVMAddr;
    dma->vaddr = bmd->getBytesNoCopy();
    dma->size = (bus_size_t)size;
    dma->buffer = bmd;
    dma->cmd = cmd;
    memset(dma->vaddr, 0, dma->size);
    return true;
#endif
}

int ItlIwx::
iwx_dma_contig_alloc(bus_dma_tag_t tag, struct iwx_dma_info *dma,
                     bus_size_t size, bus_size_t alignment)
{
    if (!allocDmaMemory2(tag, dma, size, alignment)) {
        return 1;
    }
    
    return 0;
}

void ItlIwx::
iwx_dma_contig_free(struct iwx_dma_info *dma)
{
#ifdef AIRPORT_VTD
    if (!dma)
        return;
    if (dma->mapping.arena)
        dma->mapping.arena->deallocate(dma->mapping);
    dma->vaddr = nullptr;
    dma->paddr = 0;
    dma->size = 0;
#else
    if (dma == NULL || dma->cmd == NULL)
        return;
    if (dma->vaddr == NULL)
        return;
    dma->cmd->clearMemoryDescriptor();
    dma->cmd->release();
    dma->cmd = NULL;
    dma->buffer->complete();
    dma->buffer->release();
    dma->buffer = NULL;
    dma->vaddr = NULL;
#endif
}

/**
 * struct iwl_rx_transfer_desc - transfer descriptor
 * @addr: ptr to free buffer start address
 * @rbid: unique tag of the buffer
 * @reserved: reserved
 */
struct iwx_rx_transfer_desc {
    uint16_t rbid;
    uint16_t reserved[3];
    uint64_t addr;
} __packed;

struct iwx_rx_completion_desc_bz {
    uint16_t rbid;
    uint8_t flags;
    uint8_t reserved;
} __packed;

static_assert(sizeof(struct iwx_rx_completion_desc_bz) == 4,
              "BZ RX completion descriptor size");

int ItlIwx::
iwx_alloc_rx_ring(struct iwx_softc *sc, struct iwx_rx_ring *ring)
{
    bus_size_t size;
    int i, err;
    int rb_stts_size = sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210 ? sizeof(uint16_t) : sizeof(iwx_rb_status);
    int rb_stts_align = sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210 ? 0 : 16;
    
    ring->cur = 0;
    
    /* Allocate RX descriptors (256-byte aligned). */
    size = IWX_RX_MQ_RING_COUNT * (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210 ? sizeof(struct iwx_rx_transfer_desc) : sizeof(uint64_t));
    err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->free_desc_dma, size, 256);
    if (err) {
        XYLog("%s: could not allocate RX ring DMA memory\n",
              DEVNAME(sc));
        goto fail;
    }
    ring->desc = ring->free_desc_dma.vaddr;
    
    /* Allocate RX status area (16-byte aligned). */
    err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->stat_dma,
                               rb_stts_size, rb_stts_align);
    if (err) {
        XYLog("%s: could not allocate RX status DMA memory\n",
              DEVNAME(sc));
        goto fail;
    }
    ring->stat = ring->stat_dma.vaddr;
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ)
        size = IWX_RX_MQ_RING_COUNT * sizeof(struct iwx_rx_completion_desc_bz);
    else
        size = IWX_RX_MQ_RING_COUNT * (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210 ? sizeof(struct iwx_rx_completion_desc) : sizeof(uint32_t));
    err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->used_desc_dma,
                               size, 256);
    if (err) {
        XYLog("%s: could not allocate RX ring DMA memory\n",
              DEVNAME(sc));
        goto fail;
    }
    
    for (i = 0; i < IWX_RX_MQ_RING_COUNT; i++) {
        struct iwx_rx_data *data = &ring->data[i];
        
        memset(data, 0, sizeof(*data));
        err = bus_dmamap_create(sc->sc_dmat, IWX_RBUF_SIZE, 1,
                                IWX_RBUF_SIZE, 0, BUS_DMA_NOWAIT,
                                &data->map);
        if (err) {
            XYLog("%s: could not create RX buf DMA map\n",
                  DEVNAME(sc));
            goto fail;
        }
        
        err = iwx_rx_addbuf(sc, IWX_RBUF_SIZE, i);
        if (err)
            goto fail;
    }
    return 0;
    
fail:    iwx_free_rx_ring(sc, ring);
    return err;
}

void ItlIwx::
iwx_disable_rx_dma(struct iwx_softc *sc)
{
    int ntries;
    
    if (iwx_nic_lock(sc)) {
        if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
            iwx_write_umac_prph(sc, IWX_RFH_RXF_DMA_CFG_GEN3, 0);
            for (ntries = 0; ntries < 1000; ntries++) {
                if (iwx_read_umac_prph(sc, IWX_RFH_GEN_STATUS_GEN3) &
                    IWX_RXF_DMA_IDLE)
                    break;
                DELAY(10);
            }
        } else {
            iwx_write_prph(sc, IWX_RFH_RXF_DMA_CFG, 0);
            for (ntries = 0; ntries < 1000; ntries++) {
                if (iwx_read_prph(sc, IWX_RFH_GEN_STATUS) &
                    IWX_RXF_DMA_IDLE)
                    break;
                DELAY(10);
            }
        }
        iwx_nic_unlock(sc);
    }
}

void ItlIwx::
iwx_reset_rx_ring(struct iwx_softc *sc, struct iwx_rx_ring *ring)
{
    ring->cur = 0;
    //    bus_dmamap_sync(sc->sc_dmat, ring->stat_dma.map, 0,
    //        ring->stat_dma.size, BUS_DMASYNC_PREWRITE);
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        memset(ring->stat, 0, sizeof(uint16_t));
    else
        memset(ring->stat, 0, sizeof(struct iwx_rb_status));
    //    bus_dmamap_sync(sc->sc_dmat, ring->stat_dma.map, 0,
    //        ring->stat_dma.size, BUS_DMASYNC_POSTWRITE);
    
}

void ItlIwx::
iwx_free_rx_ring(struct iwx_softc *sc, struct iwx_rx_ring *ring)
{
    int i;
    
    iwx_dma_contig_free(&ring->free_desc_dma);
    iwx_dma_contig_free(&ring->stat_dma);
    iwx_dma_contig_free(&ring->used_desc_dma);
    
    for (i = 0; i < IWX_RX_MQ_RING_COUNT; i++) {
        struct iwx_rx_data *data = &ring->data[i];
        
        if (data->m != NULL) {
            //            bus_dmamap_sync(sc->sc_dmat, data->map, 0,
            //                data->map->dm_mapsize, BUS_DMASYNC_POSTREAD);
            //            bus_dmamap_unload(sc->sc_dmat, data->map);
            mbuf_freem(data->m);
            data->m = NULL;
        }
        if (data->map != NULL) {
            bus_dmamap_destroy(sc->sc_dmat, data->map);
            data->map = NULL;
        }
    }
}

void ItlIwx::
iwx_tx_ring_init(struct iwx_softc *sc, struct iwx_tx_ring *ring, int size)
{
    int low_mark, high_mark;

    ring->ring_count = size;
    low_mark = ring->ring_count / 4;
    if (low_mark < 4)
        low_mark = 4;
    ring->low_mark = ring->ring_count - low_mark;

    high_mark = ring->ring_count / 8;
    if (high_mark < 2)
        high_mark = 2;
    ring->hi_mark = ring->ring_count - high_mark;
    ring->queued = 0;
    ring->cur = 0;
    ring->tail = 0;
}

int ItlIwx::
iwx_alloc_tx_ring(struct iwx_softc *sc, struct iwx_tx_ring *ring, int qid)
{
    bus_addr_t paddr;
    bus_size_t size;
    int i, err;

    /* 0:CMD 2:MGMT */
    if (qid > IWX_QID_MGMT) {
        ring->qid = IWX_INVALID_QUEUE;
        return 0;
    }
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
        if (qid == IWX_DQA_CMD_QUEUE)
            size = IWX_CMD_QUEUE_SIZE_GEN3;
        else
            size = IWX_MIN_256_BA_QUEUE_SIZE_GEN3;
    }
    else {
        if (qid == IWX_DQA_CMD_QUEUE)
            size = IWX_CMD_QUEUE_SIZE;
        else
            size = IWX_DEFAULT_QUEUE_SIZE;
    }
    iwx_tx_ring_init(sc, ring, size);
    ring->qid = qid;
    /* Allocate TX descriptors (256-byte aligned). */
    size = ring->ring_count * sizeof (struct iwx_tfh_tfd);
    err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->desc_dma, size, 256);
    if (err) {
        XYLog("%s: could not allocate TX ring DMA memory\n",
              DEVNAME(sc));
        goto fail;
    }
    ring->desc = (struct iwx_tfh_tfd*)ring->desc_dma.vaddr;

    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->bc_tbl,
                                   sizeof(struct iwx_gen3_bc_tbl), 0);
    else
        err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->bc_tbl,
                                   sizeof(struct iwx_agn_scd_bc_tbl), 0);
    if (err) {
        XYLog("%s: could not allocate byte count table DMA memory\n",
              DEVNAME(sc));
        goto fail;
    }
    
    size = ring->ring_count * sizeof(struct iwx_device_cmd);
    err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->cmd_dma, size,
                               IWX_FIRST_TB_SIZE_ALIGN);
    if (err) {
        XYLog("%s: could not allocate cmd DMA memory\n", DEVNAME(sc));
        goto fail;
    }
    ring->cmd = (struct iwx_device_cmd*)ring->cmd_dma.vaddr;
    
    paddr = ring->cmd_dma.paddr;
    for (i = 0; i < ring->ring_count; i++) {
        struct iwx_tx_data *data = &ring->data[i];
        size_t mapsize;
        
        data->cmd_paddr = paddr;
        paddr += sizeof(struct iwx_device_cmd);
        
        /* FW commands may require more mapped space than packets. */
        if (qid == IWX_DQA_CMD_QUEUE)
            mapsize = (sizeof(struct iwx_cmd_header) +
                       IWX_MAX_CMD_PAYLOAD_SIZE);
        else
            mapsize = MCLBYTES;
        err = bus_dmamap_create(sc->sc_dmat, (bus_size_t)mapsize,
                                IWX_TFH_NUM_TBS - 2, (bus_size_t)mapsize, 0, BUS_DMA_NOWAIT,
                                &data->map);
        if (err) {
            XYLog("%s: could not create TX buf DMA map\n",
                  DEVNAME(sc));
            goto fail;
        }
    }
    KASSERT(paddr == ring->cmd_dma.paddr + size, "paddr == ring->cmd_dma.paddr + size");
    return 0;
    
fail:    iwx_free_tx_ring(sc, ring);
    return err;
}

void ItlIwx::
iwx_reset_tx_ring(struct iwx_softc *sc, struct iwx_tx_ring *ring)
{
    int i;
    
    for (i = 0; i < ring->ring_count; i++) {
        struct iwx_tx_data *data = &ring->data[i];
        if (ring->qid == IWX_DQA_CMD_QUEUE) {
            data->flags = 0;
            ::free(sc->sc_cmd_resp_pkt[i]);
            sc->sc_cmd_resp_pkt[i] = NULL;
            sc->sc_cmd_resp_len[i] = 0;
            if (ring->desc)
                getMainCommandGate()->commandWakeup(&ring->desc[i]);
        }
        
        if (data->m != NULL) {
            //            bus_dmamap_sync(sc->sc_dmat, data->map, 0,
            //                data->map->dm_mapsize, BUS_DMASYNC_POSTWRITE);
            //            bus_dmamap_unload(sc->sc_dmat, data->map);
            mbuf_freem(data->m);
            data->m = NULL;
        }
    }

    if (ring->qid == IWX_INVALID_QUEUE || !ring->desc) {
        return;
    }
    
    /* Clear byte count table. */
    memset(ring->bc_tbl.vaddr, 0, ring->bc_tbl.size);
    
    /* Clear TX descriptors. */
    memset(ring->desc, 0, ring->desc_dma.size);
    //    bus_dmamap_sync(sc->sc_dmat, ring->desc_dma.map, 0,
    //        ring->desc_dma.size, BUS_DMASYNC_PREWRITE);
    sc->qfullmsk.clear(ring->qid);
    ring->queued = 0;
    ring->cur = 0;
    ring->tail = 0;
}

void ItlIwx::
iwx_free_tx_ring(struct iwx_softc *sc, struct iwx_tx_ring *ring)
{
    int i;
    
    iwx_dma_contig_free(&ring->desc_dma);
    iwx_dma_contig_free(&ring->cmd_dma);
    iwx_dma_contig_free(&ring->bc_tbl);
    
    for (i = 0; i < ring->ring_count; i++) {
        struct iwx_tx_data *data = &ring->data[i];
        
        if (data->m != NULL) {
            //            bus_dmamap_sync(sc->sc_dmat, data->map, 0,
            //                data->map->dm_mapsize, BUS_DMASYNC_POSTWRITE);
            //            bus_dmamap_unload(sc->sc_dmat, data->map);
            mbuf_freem(data->m);
            data->m = NULL;
        }
        if (data->map != NULL) {
            bus_dmamap_destroy(sc->sc_dmat, data->map);
            data->map = NULL;
        }
    }
    ring->qid = IWX_INVALID_QUEUE;
    ring->hi_mark = 0;
    ring->low_mark = 0;
    ring->ring_count = 0;
}

void ItlIwx::
iwx_enable_rfkill_int(struct iwx_softc *sc)
{
    if (!sc->sc_msix) {
        sc->sc_intmask = IWX_CSR_INT_BIT_RF_KILL;
        IWX_WRITE(sc, IWX_CSR_INT_MASK, sc->sc_intmask);
    } else {
        IWX_WRITE(sc, IWX_CSR_MSIX_FH_INT_MASK_AD,
                  sc->sc_fh_init_mask);
        IWX_WRITE(sc, IWX_CSR_MSIX_HW_INT_MASK_AD,
                  ~IWX_MSIX_HW_INT_CAUSES_REG_RF_KILL);
        sc->sc_fh_mask = 0;
        sc->sc_hw_mask = IWX_MSIX_HW_INT_CAUSES_REG_RF_KILL;
    }
    
    IWX_SETBITS(sc, IWX_CSR_GP_CNTRL,
                IWX_CSR_GP_CNTRL_REG_FLAG_RFKILL_WAKE_L1A_EN);
}

int ItlIwx::
iwx_check_rfkill(struct iwx_softc *sc)
{
    uint32_t v;
    int s;
    int rv;
    
    s = splnet();
    
    /*
     * "documentation" is not really helpful here:
     *  27:    HW_RF_KILL_SW
     *    Indicates state of (platform's) hardware RF-Kill switch
     *
     * But apparently when it's off, it's on ...
     */
    v = IWX_READ(sc, IWX_CSR_GP_CNTRL);
    rv = (v & IWX_CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW) == 0;
    if (rv) {
        sc->sc_flags |= IWX_FLAG_RFKILL;
    } else {
        sc->sc_flags &= ~IWX_FLAG_RFKILL;
    }
    
    XYLog("%s RF_KILL hw: %d\n", __FUNCTION__, rv);

    splx(s);
    return rv;
}

void ItlIwx::
iwx_enable_interrupts(struct iwx_softc *sc)
{
    if (!sc->sc_msix) {
        sc->sc_intmask = IWX_CSR_INI_SET_MASK;
        IWX_WRITE(sc, IWX_CSR_INT_MASK, sc->sc_intmask);
    } else {
        /*
         * fh/hw_mask keeps all the unmasked causes.
         * Unlike msi, in msix cause is enabled when it is unset.
         */
        sc->sc_hw_mask = sc->sc_hw_init_mask;
        sc->sc_fh_mask = sc->sc_fh_init_mask;
        IWX_WRITE(sc, IWX_CSR_MSIX_FH_INT_MASK_AD,
                  ~sc->sc_fh_mask);
        IWX_WRITE(sc, IWX_CSR_MSIX_HW_INT_MASK_AD,
                  ~sc->sc_hw_mask);
    }
}

void ItlIwx::
iwx_enable_fwload_interrupt(struct iwx_softc *sc)
{
    
    XYLog("%s\n", __FUNCTION__);
    if (!sc->sc_msix) {
        sc->sc_intmask = IWX_CSR_INT_BIT_ALIVE | IWX_CSR_INT_BIT_FH_RX;
        IWX_WRITE(sc, IWX_CSR_INT_MASK, sc->sc_intmask);
    } else {
        IWX_WRITE(sc, IWX_CSR_MSIX_HW_INT_MASK_AD,
                  ~IWX_MSIX_HW_INT_CAUSES_REG_ALIVE);
        sc->sc_hw_mask = IWX_MSIX_HW_INT_CAUSES_REG_ALIVE;
        /*
         * Leave all the FH causes enabled to get the ALIVE
         * notification.
         */
        IWX_WRITE(sc, IWX_CSR_MSIX_FH_INT_MASK_AD,
                  ~sc->sc_fh_init_mask);
        sc->sc_fh_mask = sc->sc_fh_init_mask;
    }
}

void ItlIwx::
iwx_restore_interrupts(struct iwx_softc *sc)
{
    IWX_WRITE(sc, IWX_CSR_INT_MASK, sc->sc_intmask);
}

void ItlIwx::
iwx_disable_interrupts(struct iwx_softc *sc)
{
    int s = splnet();
    
    if (!sc->sc_msix) {
        IWX_WRITE(sc, IWX_CSR_INT_MASK, 0);
        
        /* acknowledge all interrupts */
        IWX_WRITE(sc, IWX_CSR_INT, ~0);
        IWX_WRITE(sc, IWX_CSR_FH_INT_STATUS, ~0);
    } else {
        sc->sc_fh_mask = 0;
        sc->sc_hw_mask = 0;
        IWX_WRITE(sc, IWX_CSR_MSIX_FH_INT_MASK_AD,
                  sc->sc_fh_init_mask);
        IWX_WRITE(sc, IWX_CSR_MSIX_HW_INT_MASK_AD,
                  sc->sc_hw_init_mask);
    }
    
    splx(s);
}

void ItlIwx::
iwx_ict_reset(struct iwx_softc *sc)
{
    iwx_disable_interrupts(sc);
    
    memset(sc->ict_dma.vaddr, 0, IWX_ICT_SIZE);
    sc->ict_cur = 0;
    
    /* Set physical address of ICT (4KB aligned). */
    IWX_WRITE(sc, IWX_CSR_DRAM_INT_TBL_REG,
              IWX_CSR_DRAM_INT_TBL_ENABLE
              | IWX_CSR_DRAM_INIT_TBL_WRAP_CHECK
              | IWX_CSR_DRAM_INIT_TBL_WRITE_POINTER
              | (uint32_t)(sc->ict_dma.paddr >> IWX_ICT_PADDR_SHIFT));
    
    /* Switch to ICT interrupt mode in driver. */
    sc->sc_flags |= IWX_FLAG_USE_ICT;
    
    IWX_WRITE(sc, IWX_CSR_INT, sc->sc_intmask);
    iwx_enable_interrupts(sc);
}

#define IWX_HW_READY_TIMEOUT 50
int ItlIwx::
iwx_set_hw_ready(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    int ready;
    
    IWX_SETBITS(sc, IWX_CSR_HW_IF_CONFIG_REG,
                IWX_CSR_HW_IF_CONFIG_REG_BIT_NIC_READY);
    
    ready = iwx_poll_bit(sc, IWX_CSR_HW_IF_CONFIG_REG,
                         IWX_CSR_HW_IF_CONFIG_REG_BIT_NIC_READY,
                         IWX_CSR_HW_IF_CONFIG_REG_BIT_NIC_READY,
                         IWX_HW_READY_TIMEOUT);
    if (ready)
        IWX_SETBITS(sc, IWX_CSR_MBOX_SET_REG,
                    IWX_CSR_MBOX_SET_REG_OS_ALIVE);
    
    return ready;
}
#undef IWX_HW_READY_TIMEOUT

int ItlIwx::
iwx_prepare_card_hw(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    int ntries;
    
    if (iwx_set_hw_ready(sc))
        return 0;
    
    IWX_SETBITS(sc, IWX_CSR_DBG_LINK_PWR_MGMT_REG,
                IWX_CSR_RESET_LINK_PWR_MGMT_DISABLED);
    DELAY(1000);
    
    
    for (ntries = 0; ntries < 10; ntries++) {
        int t = 0;
        /* If HW is not ready, prepare the conditions to check again */
        IWX_SETBITS(sc, IWX_CSR_HW_IF_CONFIG_REG,
                    IWX_CSR_HW_IF_CONFIG_REG_PREPARE);
        
        do {
            if (iwx_set_hw_ready(sc))
                return 0;
            DELAY(200);
            t += 200;
        } while (t < 150000);
        DELAY(25000);
    }
    
    return ETIMEDOUT;
}

void ItlIwx::
iwx_apm_config(struct iwx_softc *sc)
{
    pcireg_t lctl, cap;
    
    /*
     * L0S states have been found to be unstable with our devices
     * and in newer hardware they are not officially supported at
     * all, so we must always set the L0S_DISABLED bit.
     */
    IWX_SETBITS(sc, IWX_CSR_GIO_REG, IWX_CSR_GIO_REG_VAL_L0S_DISABLED);
    lctl = pci_conf_read(sc->sc_pct, sc->sc_pcitag,
                         sc->sc_cap_off + PCI_PCIE_LCSR);
    /*
     * Disable L0s and L1s in PCIE register because we don't support ASPM now.
     */
    lctl &= ~(PCI_PCIE_LCSR_ASPM_L0S | PCI_PCIE_LCSR_ASPM_L1);
    pci_conf_write(sc->sc_pct, sc->sc_pcitag, sc->sc_cap_off + PCI_PCIE_LCSR, lctl);
    lctl = pci_conf_read(sc->sc_pct, sc->sc_pcitag, sc->sc_cap_off + PCI_PCIE_LCSR);
    
    cap = pci_conf_read(sc->sc_pct, sc->sc_pcitag,
                        sc->sc_cap_off + PCI_PCIE_DCSR2);
    sc->sc_ltr_enabled = (cap & PCI_PCIE_DCSR2_LTREN) ? 1 : 0;
    DPRINTF(("%s: L1 %sabled - LTR %sabled\n",
             DEVNAME(sc),
             (lctl & PCI_PCIE_LCSR_ASPM_L1) ? "En" : "Dis",
             sc->sc_ltr_enabled ? "En" : "Dis"));
}

/*
 * Start up NIC's basic functionality after it has been reset
 * e.g. after platform boot or shutdown.
 * NOTE:  This does not load uCode nor start the embedded processor
 */
int ItlIwx::
iwx_apm_init(struct iwx_softc *sc)
{
    int err = 0;
    uint32_t ready;
    
    /*
     * Disable L0s without affecting L1;
     *  don't wait for ICH L0s (ICH bug W/A)
     */
    IWX_SETBITS(sc, IWX_CSR_GIO_CHICKEN_BITS,
                IWX_CSR_GIO_CHICKEN_BITS_REG_BIT_L1A_NO_L0S_RX);
    
    /* Set FH wait threshold to maximum (HW error during stress W/A) */
    IWX_SETBITS(sc, IWX_CSR_DBG_HPET_MEM_REG, IWX_CSR_DBG_HPET_MEM_REG_VAL);
    
    /*
     * Enable HAP INTA (interrupt from management bus) to
     * wake device's PCI Express link L1a -> L0s
     */
    IWX_SETBITS(sc, IWX_CSR_HW_IF_CONFIG_REG,
                IWX_CSR_HW_IF_CONFIG_REG_BIT_HAP_WAKE_L1A);
    
    iwx_apm_config(sc);
    
    /*
     * Set "initialization complete" bit to move adapter from
     * D0U* --> D0A* (powered-up active) state.
     */
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ) {
        IWX_SETBITS(sc, IWX_CSR_GP_CNTRL,
                    IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY |
                    IWX_CSR_GP_CNTRL_REG_FLAG_MAC_INIT);
        ready = IWX_CSR_GP_CNTRL_REG_FLAG_MAC_STATUS;
    } else {
        IWX_SETBITS(sc, IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
        ready = IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY;
    }
    
    /*
     * Wait for clock stabilization; once stabilized, access to
     * device-internal resources is supported, e.g. iwx_write_prph()
     * and accesses to uCode SRAM.
     */
    if (!iwx_poll_bit(sc, IWX_CSR_GP_CNTRL, ready, ready, 25000)) {
        XYLog("%s: timeout waiting for clock stabilization\n",
              DEVNAME(sc));
        err = ETIMEDOUT;
        goto out;
    }
out:
    if (err)
        XYLog("%s: apm init error %d\n", DEVNAME(sc), err);
    return err;
}

void ItlIwx::
iwx_apm_stop(struct iwx_softc *sc)
{
    IWX_SETBITS(sc, IWX_CSR_DBG_LINK_PWR_MGMT_REG,
                IWX_CSR_RESET_LINK_PWR_MGMT_DISABLED);
    IWX_SETBITS(sc, IWX_CSR_HW_IF_CONFIG_REG,
                IWX_CSR_HW_IF_CONFIG_REG_PREPARE |
                IWX_CSR_HW_IF_CONFIG_REG_ENABLE_PME);
    DELAY(1000);
    IWX_CLRBITS(sc, IWX_CSR_DBG_LINK_PWR_MGMT_REG,
                IWX_CSR_RESET_LINK_PWR_MGMT_DISABLED);
    DELAY(5000);
    
    /* stop device's busmaster DMA activity */
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ) {
        IWX_SETBITS(sc, IWX_CSR_GP_CNTRL,
                    IWX_CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_REQ);
        if (!iwx_poll_bit(sc, IWX_CSR_GP_CNTRL,
                         IWX_CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_STATUS,
                         IWX_CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_STATUS, 5000))
            XYLog("%s: timeout waiting for master\n", DEVNAME(sc));
        DELAY(20000);
    } else {
        IWX_SETBITS(sc, IWX_CSR_RESET, IWX_CSR_RESET_REG_FLAG_STOP_MASTER);
        if (!iwx_poll_bit(sc, IWX_CSR_RESET,
                         IWX_CSR_RESET_REG_FLAG_MASTER_DISABLED,
                         IWX_CSR_RESET_REG_FLAG_MASTER_DISABLED, 100))
            XYLog("%s: timeout waiting for master\n", DEVNAME(sc));
    }
    
    /*
     * Clear "initialization complete" bit to move adapter from
     * D0A* (powered-up Active) --> D0U* (Uninitialized) state.
     */
    IWX_CLRBITS(sc, IWX_CSR_GP_CNTRL,
                sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ ?
                IWX_CSR_GP_CNTRL_REG_FLAG_MAC_INIT :
                IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
}

void ItlIwx::
iwx_sw_reset(struct iwx_softc *sc)
{
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ) {
        IWX_SETBITS(sc, IWX_CSR_GP_CNTRL, IWX_CSR_GP_CNTRL_REG_FLAG_SW_RESET);
        DELAY(20000);
    } else {
        IWX_SETBITS(sc, IWX_CSR_RESET, IWX_CSR_RESET_REG_FLAG_SW_RESET);
        DELAY(5000);
    }
}

void ItlIwx::
iwx_init_msix_hw(struct iwx_softc *sc)
{
    iwx_conf_msix_hw(sc, 0);
    
    if (!sc->sc_msix)
        return;
    
    sc->sc_fh_init_mask = ~IWX_READ(sc, IWX_CSR_MSIX_FH_INT_MASK_AD);
    sc->sc_fh_mask = sc->sc_fh_init_mask;
    sc->sc_hw_init_mask = ~IWX_READ(sc, IWX_CSR_MSIX_HW_INT_MASK_AD);
    sc->sc_hw_mask = sc->sc_hw_init_mask;
}

void ItlIwx::
iwx_conf_msix_hw(struct iwx_softc *sc, int stopped)
{
    int vector = 0;
    
    if (!sc->sc_msix) {
        /* Newer chips default to MSIX. */
        if (!stopped && iwx_nic_lock(sc)) {
            iwx_write_umac_prph(sc, IWX_UREG_CHICK,
                           IWX_UREG_CHICK_MSI_ENABLE);
            iwx_nic_unlock(sc);
        }
        return;
    }
    
    if (!stopped && iwx_nic_lock(sc)) {
        iwx_write_umac_prph(sc, IWX_UREG_CHICK, IWX_UREG_CHICK_MSIX_ENABLE);
        iwx_nic_unlock(sc);
    }
    
    /* Disable all interrupts */
    IWX_WRITE(sc, IWX_CSR_MSIX_FH_INT_MASK_AD, ~0);
    IWX_WRITE(sc, IWX_CSR_MSIX_HW_INT_MASK_AD, ~0);
    
    /* Map fallback-queue (command/mgmt) to a single vector */
    IWX_WRITE_1(sc, IWX_CSR_MSIX_RX_IVAR(0),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    /* Map RSS queue (data) to the same vector */
    IWX_WRITE_1(sc, IWX_CSR_MSIX_RX_IVAR(1),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    
    /* Enable the RX queues cause interrupts */
    IWX_CLRBITS(sc, IWX_CSR_MSIX_FH_INT_MASK_AD,
                IWX_MSIX_FH_INT_CAUSES_Q0 | IWX_MSIX_FH_INT_CAUSES_Q1);
    
    /* Map non-RX causes to the same vector */
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_D2S_CH0_NUM),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_D2S_CH1_NUM),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_S2D),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_FH_ERR),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_ALIVE),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_WAKEUP),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_IML),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_CT_KILL),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_RF_KILL),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_PERIODIC),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ) {
        IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_SW_ERR_V2),
                    vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    } else {
        IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_SW_ERR),
                    vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    }
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_SCD),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_FH_TX),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_HW_ERR),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    IWX_WRITE_1(sc, IWX_CSR_MSIX_IVAR(IWX_MSIX_IVAR_CAUSE_REG_HAP),
                vector | IWX_MSIX_NON_AUTO_CLEAR_CAUSE);
    
    /* Enable non-RX causes interrupts */
    IWX_CLRBITS(sc, IWX_CSR_MSIX_FH_INT_MASK_AD,
                IWX_MSIX_FH_INT_CAUSES_D2S_CH0_NUM |
                IWX_MSIX_FH_INT_CAUSES_D2S_CH1_NUM |
                IWX_MSIX_FH_INT_CAUSES_S2D |
                IWX_MSIX_FH_INT_CAUSES_FH_ERR);
    IWX_CLRBITS(sc, IWX_CSR_MSIX_HW_INT_MASK_AD,
                IWX_MSIX_HW_INT_CAUSES_REG_ALIVE |
                IWX_MSIX_HW_INT_CAUSES_REG_WAKEUP |
                IWX_MSIX_HW_INT_CAUSES_REG_IML |
                IWX_MSIX_HW_INT_CAUSES_REG_CT_KILL |
                IWX_MSIX_HW_INT_CAUSES_REG_RF_KILL |
                IWX_MSIX_HW_INT_CAUSES_REG_PERIODIC |
                IWX_MSIX_HW_INT_CAUSES_REG_SCD |
                IWX_MSIX_HW_INT_CAUSES_REG_FH_TX |
                IWX_MSIX_HW_INT_CAUSES_REG_HW_ERR |
                IWX_MSIX_HW_INT_CAUSES_REG_HAP);
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ)
        IWX_CLRBITS(sc, IWX_CSR_MSIX_HW_INT_MASK_AD,
                    IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR_V2);
    else
        IWX_CLRBITS(sc, IWX_CSR_MSIX_HW_INT_MASK_AD,
                    IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR);
}

int ItlIwx::
iwx_start_hw(struct iwx_softc *sc)
{
#ifdef AIRPORT_VTD
    if (dmaDetaching)
        return ENXIO;
    sc->sc_pcitag->setBusMasterEnable(true);
#endif
    XYLog("%s\n", __FUNCTION__);
    int err;
    
    err = iwx_prepare_card_hw(sc);
    if (err)
        return err;
    
    iwx_clear_persistence_bit(sc);
    
    /* Reset the entire device */
    iwx_sw_reset(sc);
    err = iwx_prepare_card_hw(sc);
    if (err)
        return err;
    
    if (sc->sc_device_family == IWX_DEVICE_FAMILY_22000 && sc->sc_integrated) {
        IWX_SETBITS(sc, IWX_CSR_GP_CNTRL,
                    IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
        DELAY(20);
        if (!iwx_poll_bit(sc, IWX_CSR_GP_CNTRL,
                          IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY,
                          IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY, 25000)) {
            XYLog("%s: timeout waiting for clock stabilization\n",
                  DEVNAME(sc));
            return ETIMEDOUT;
        }
        
        iwx_force_power_gating(sc);
        
        /* Reset the entire device */
        iwx_sw_reset(sc);
        err = iwx_prepare_card_hw(sc);
        if (err)
            return err;
    }
    
    err = iwx_apm_init(sc);
    if (err)
        return err;
    
    iwx_init_msix_hw(sc);
    
    iwx_enable_rfkill_int(sc);
    iwx_check_rfkill(sc);
    
    return 0;
}


void ItlIwx::
iwx_stop_device(struct iwx_softc *sc)
{
    if (!getMainWorkLoop()->inGate()) {
        getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
                ItlIwx *that = (ItlIwx *)arg0;
                that->iwx_stop_device((struct iwx_softc *)arg1);
                return kIOReturnSuccess;
            }, this, sc);
        return;
    }

#ifdef AIRPORT_VTD
    dmaEpoch++;
#endif
    XYLog("%s\n", __FUNCTION__);
    int qid, err;

    iwx_disable_interrupts(sc);
    sc->sc_flags &= ~IWX_FLAG_USE_ICT;

    iwx_disable_rx_dma(sc);
#ifndef AIRPORT_VTD
    iwx_reset_rx_ring(sc, &sc->rxq);
    for (qid = 0; qid < nitems(sc->txq); qid++)
        iwx_reset_tx_ring(sc, &sc->txq[qid]);
#endif

    /* Make sure (redundant) we've released our request to stay awake */
    IWX_CLRBITS(sc, IWX_CSR_GP_CNTRL,
                sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ ?
                IWX_CSR_GP_CNTRL_REG_FLAG_BZ_MAC_ACCESS_REQ :
                IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ);
    if (sc->sc_nic_locks > 0)
        XYLog("%s: %d active NIC locks forcefully cleared\n",
              DEVNAME(sc), sc->sc_nic_locks);
    sc->sc_nic_locks = 0;

    /* Stop the device, and put it in low power state */
    iwx_apm_stop(sc);

    /* Reset the on-board processor. */
    iwx_sw_reset(sc);
#ifdef AIRPORT_VTD
    sc->sc_pcitag->setBusMasterEnable(false);
    iwx_reset_rx_ring(sc, &sc->rxq);
    for (qid = 0; qid < nitems(sc->txq); qid++)
        iwx_reset_tx_ring(sc, &sc->txq[qid]);
#endif

    err = iwx_prepare_card_hw(sc);
    if (err)
        XYLog("%s: unable to retake hardware ownership after reset (error %d)\n",
              DEVNAME(sc), err);

    /*
     * Upon stop, the IVAR table gets erased, so msi-x won't
     * work. This causes a bug in RF-KILL flows, since the interrupt
     * that enables radio won't fire on the correct irq, and the
     * driver won't be able to handle the interrupt.
     * Configure the IVAR table again after reset.
     */
    iwx_conf_msix_hw(sc, 1);

    /*
     * Upon stop, the APM issues an interrupt if HW RF kill is set.
     * Clear the interrupt again.
     */
    iwx_disable_interrupts(sc);

    /* Even though we stop the HW we still want the RF kill interrupt. */
    iwx_enable_rfkill_int(sc);
    iwx_check_rfkill(sc);

    iwx_ctxt_info_free_paging(sc);
    /* free gen3 devices related firmware DMA resource */
    iwx_dma_contig_free(&sc->prph_info_dma);
    iwx_dma_contig_free(&sc->prph_scratch_dma);
    iwx_dma_contig_free(&sc->iml_dma);
    iwx_free_pnvm_dma(sc);
    sc->sc_mld_link_active = 0;
    sc->sc_mld_phy_active = 0;
    sc->sc_mld_active_links = 0;
    sc->sc_mld_primary_link = 0;
    sc->sc_mld_active_sta_mask = 0;
    sc->sc_mld_emlsr_active = 0;
    sc->sc_mld_txq_tidmask = 0;
#ifdef AIRPORT_VTD
    sc->sc_dmat->reclaim();
#endif
}

void ItlIwx::
iwx_nic_config(struct iwx_softc *sc)
{
    uint8_t radio_cfg_type, radio_cfg_step, radio_cfg_dash;
    uint32_t mask, val, reg_val = 0;
    
    radio_cfg_type = (sc->sc_fw_phy_config & IWX_FW_PHY_CFG_RADIO_TYPE) >>
    IWX_FW_PHY_CFG_RADIO_TYPE_POS;
    radio_cfg_step = (sc->sc_fw_phy_config & IWX_FW_PHY_CFG_RADIO_STEP) >>
    IWX_FW_PHY_CFG_RADIO_STEP_POS;
    radio_cfg_dash = (sc->sc_fw_phy_config & IWX_FW_PHY_CFG_RADIO_DASH) >>
    IWX_FW_PHY_CFG_RADIO_DASH_POS;
    
    reg_val |= IWX_CSR_HW_REV_STEP(sc->sc_hw_rev) <<
    IWX_CSR_HW_IF_CONFIG_REG_POS_MAC_STEP;
    reg_val |= IWX_CSR_HW_REV_DASH(sc->sc_hw_rev) <<
    IWX_CSR_HW_IF_CONFIG_REG_POS_MAC_DASH;
    
    /* radio configuration */
    reg_val |= radio_cfg_type << IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_TYPE;
    reg_val |= radio_cfg_step << IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_STEP;
    reg_val |= radio_cfg_dash << IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_DASH;
    
    mask = IWX_CSR_HW_IF_CONFIG_REG_MSK_MAC_DASH |
    IWX_CSR_HW_IF_CONFIG_REG_MSK_MAC_STEP |
    IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_STEP |
    IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_DASH |
    IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_TYPE |
    IWX_CSR_HW_IF_CONFIG_REG_BIT_RADIO_SI |
    IWX_CSR_HW_IF_CONFIG_REG_BIT_MAC_SI;
    
    val = IWX_READ(sc, IWX_CSR_HW_IF_CONFIG_REG);
    val &= ~mask;
    val |= reg_val;
    IWX_WRITE(sc, IWX_CSR_HW_IF_CONFIG_REG, val);
    
    XYLog("%s Radio type=0x%x-0x%x-0x%x\n", __FUNCTION__, radio_cfg_type,
          radio_cfg_step, radio_cfg_dash);
}

int ItlIwx::
iwx_nic_rx_init(struct iwx_softc *sc)
{
    IWX_WRITE_1(sc, IWX_CSR_INT_COALESCING, IWX_HOST_INT_TIMEOUT_DEF);
    
    /*
     * We don't configure the RFH; the firmware will do that.
     * Rx descriptors are set when firmware sends an ALIVE interrupt.
     */
    return 0;
}

int ItlIwx::
iwx_nic_init(struct iwx_softc *sc)
{
    int err;
    
    err = iwx_apm_init(sc);
    if (err)
        return err;
    iwx_nic_config(sc);
    
    err = iwx_nic_rx_init(sc);
    if (err)
        return err;
    
    IWX_SETBITS(sc, IWX_CSR_MAC_SHADOW_REG_CTRL, 0x800fffff);
    
    return 0;
}

/* Map ieee80211_edca_ac categories to firmware Tx FIFO. */
const uint8_t iwx_ac_to_tx_fifo[] = {
    IWX_GEN2_EDCA_TX_FIFO_BE,
    IWX_GEN2_EDCA_TX_FIFO_BK,
    IWX_GEN2_EDCA_TX_FIFO_VI,
    IWX_GEN2_EDCA_TX_FIFO_VO,
};

int ItlIwx::
iwx_enable_txq(struct iwx_softc *sc, int sta_id, int qid, int tid,
               int num_slots)
{
    
    XYLog("%s\n", __FUNCTION__);
    struct iwx_tx_queue_cfg_cmd cmd;
    struct iwx_rx_packet *pkt;
    struct iwx_tx_queue_cfg_rsp *resp;
    struct iwx_host_cmd hcmd = {
        .id = IWX_SCD_QUEUE_CFG,
        .flags = IWX_CMD_WANT_RESP,
        .resp_pkt_len = sizeof(*pkt) + sizeof(*resp),
    };
    struct iwx_tx_ring *ring = &sc->txq[qid];
    int err, fwqid;
    uint32_t wr_idx;
    size_t resp_len;
    
    iwx_reset_tx_ring(sc, ring);
    if (sc->sc_use_mld_api) {
        uint16_t assigned, pointer;
        err = iwx_mld_queue_cmd(sc, 1U << sta_id, tid, 0, num_slots,
            ring->desc_dma.paddr, ring->bc_tbl.paddr, &assigned, &pointer);
        if (err)
            return err;
        if (assigned != qid || pointer != ring->cur) {
            XYLog("MLD management queue mismatch: qid %u/%d write %u/%d\n",
                assigned, qid, pointer, ring->cur);
            return EIO;
        }
        return 0;
    }

    memset(&cmd, 0, sizeof(cmd));
    cmd.sta_id = sta_id;
    cmd.tid = tid;
    cmd.flags = htole16(IWX_TX_QUEUE_CFG_ENABLE_QUEUE);
    cmd.cb_size = htole32(IWX_TFD_QUEUE_CB_SIZE(num_slots));
    cmd.byte_cnt_addr = htole64(ring->bc_tbl.paddr);
    cmd.tfdq_addr = htole64(ring->desc_dma.paddr);
    
    hcmd.data[0] = &cmd;
    hcmd.len[0] = sizeof(cmd);
    
    err = iwx_send_cmd(sc, &hcmd);
    if (err)
        return err;
    
    pkt = hcmd.resp_pkt;
    if (!pkt || (pkt->hdr.group_id & IWX_CMD_FAILED_MSK)) {
        DPRINTF(("SCD_QUEUE_CFG command failed\n"));
        err = EIO;
        goto out;
    }
    
    resp_len = iwx_rx_packet_payload_len(pkt);
    if (resp_len != sizeof(*resp)) {
        DPRINTF(("SCD_QUEUE_CFG returned %zu bytes, expected %zu bytes\n", resp_len, sizeof(*resp)));
        err = EIO;
        goto out;
    }
    
    resp = (struct iwx_tx_queue_cfg_rsp *)pkt->data;
    fwqid = le16toh(resp->queue_number);
    wr_idx = le16toh(resp->write_pointer);
    
    /* Unlike iwlwifi, we do not support dynamic queue ID assignment. */
    if (fwqid != qid) {
        DPRINTF(("requested qid %d but %d was assigned\n", qid, fwqid));
        err = EIO;
        goto out;
    }
    
    if (wr_idx != ring->cur) {
        DPRINTF(("fw write index is %d but ring is %d\n", wr_idx, ring->cur));
        err = EIO;
        goto out;
    }
out:
    iwx_free_resp(sc, &hcmd);
    return err;
}

int ItlIwx::
iwx_tvqm_alloc_txq(struct iwx_softc *sc, int tid, int ssn)
{
    int queue, generation = sc->sc_generation;
    if (sc->sc_use_mld_api &&
        sc->sc_tid_data[tid].qid != IWX_INVALID_QUEUE)
        return sc->sc_tid_data[tid].qid;

    //TODO: Here is a bug, for gen3 devices which support 256 frame aggregate into 1 A-MPDU like ax210, if the TfDs count larger than 256 than it would trigger system freeze on macOS, don't know why but Linux can do this. Still need to dig deep into the code or optimize the DMA memory allocation, here I just limit the size to 256 as the temporary solution.
#ifdef notyet
    int size = sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210 ? IWX_MIN_256_BA_QUEUE_SIZE_GEN3 : IWX_DEFAULT_QUEUE_SIZE;
#else
    int size = IWX_DEFAULT_QUEUE_SIZE;
#endif
    
    do {
        queue = iwx_tvqm_enable_txq(sc, tid, ssn, size);
        if (generation != sc->sc_generation)
            return -ENXIO;
#ifdef AIRPORT_VTD
        if (queue < 0 && queue != -ENOMEM)
            return queue;
#endif
        if (queue < 0)
            XYLog("Failed allocating TXQ of size %d for sta %d tid %d, ret: %d\n",
                  size, IWX_STATION_ID, tid, queue);
        size /= 2;
    } while (queue < 0 && size >= 16);
    
    if (queue < 0)
        return queue;
    sc->sc_tid_data[tid].qid = queue;
    return queue;
}

int ItlIwx::
iwx_tvqm_enable_txq(struct iwx_softc *sc, int tid, int ssn, uint32_t size, int sta_id)
{
#ifdef AIRPORT_VTD
    if (!getMainWorkLoop()->inGate()) {
        struct Request { iwx_softc *sc; int tid; int ssn; uint32_t size; int sta_id; } request = {sc, tid, ssn, size, sta_id};
        return getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
                auto request = static_cast<Request *>(arg1);
                return static_cast<ItlIwx *>(arg0)->iwx_tvqm_enable_txq(
                    request->sc, request->tid, request->ssn, request->size, request->sta_id);
            }, this, &request);
    }
    if (dmaDetaching || !size || size > IWX_MIN_256_BA_QUEUE_SIZE_GEN3 || (size & (size - 1)))
        return -EINVAL;
    uint64_t epoch = dmaEpoch;
#endif
    int err = -1;
#ifdef AIRPORT_VTD
    bool submitted = false;
#endif
    int i = 0;
    bus_addr_t paddr;
    int fwqid;
    uint32_t wr_idx;
    size_t resp_len;
    struct iwx_tx_queue_cfg_cmd cmd = {
        .flags = htole16(IWX_TX_QUEUE_CFG_ENABLE_QUEUE),
        .sta_id = (uint8_t)sta_id,
        .tid = (uint8_t)tid,
    };
    struct iwx_rx_packet *pkt;
    struct iwx_tx_queue_cfg_rsp *resp;
    struct iwx_host_cmd hcmd = {
        .id = IWX_SCD_QUEUE_CFG,
        .flags = IWX_CMD_WANT_RESP,
        .resp_pkt_len = sizeof(*pkt) + sizeof(*resp),
    };
#ifdef AIRPORT_VTD
    auto ring = new iwx_tx_ring();
    if (!ring)
        return -ENOMEM;
#else
    struct iwx_tx_ring *ring = &sc->sc_tvqm_ring;
#endif
    
    memset(ring, 0, sizeof(*ring));
    ring->qid = IWX_INVALID_QUEUE;
    iwx_tx_ring_init(sc, ring, size);
    /* Allocate TX descriptors (256-byte aligned). */
    err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->desc_dma, ring->ring_count * sizeof (struct iwx_tfh_tfd), 256);
    if (err) {
        XYLog("%s: could not allocate TX ring DMA memory\n",
              DEVNAME(sc));
        err = -ENOMEM;
        goto fail;
    }
    ring->desc = (struct iwx_tfh_tfd*)ring->desc_dma.vaddr;
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->bc_tbl,
                                   sizeof(struct iwx_gen3_bc_tbl), 0);
    else
        err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->bc_tbl,
                                   sizeof(struct iwx_agn_scd_bc_tbl), 0);
    if (err) {
        XYLog("%s: could not allocate byte count table DMA memory\n",
              DEVNAME(sc));
        err = -ENOMEM;
        goto fail;
    }

    err = iwx_dma_contig_alloc(sc->sc_dmat, &ring->cmd_dma, ring->ring_count * sizeof(struct iwx_device_cmd), IWX_FIRST_TB_SIZE_ALIGN);
    if (err) {
        XYLog("%s: could not allocate cmd DMA memory\n", DEVNAME(sc));
        err = -ENOMEM;
        goto fail;
    }
    ring->cmd = (struct iwx_device_cmd*)ring->cmd_dma.vaddr;

    paddr = ring->cmd_dma.paddr;
    for (i = 0; i < ring->ring_count; i++) {
        struct iwx_tx_data *data = &ring->data[i];

        data->cmd_paddr = paddr;
        paddr += sizeof(struct iwx_device_cmd);
        err = bus_dmamap_create(sc->sc_dmat, MCLBYTES,
                                IWX_TFH_NUM_TBS - 2, MCLBYTES, 0, BUS_DMA_NOWAIT,
                                &data->map);
        if (err) {
            XYLog("%s: could not create TX buf DMA map\n",
                  DEVNAME(sc));
            err = -EIO;
            goto fail;
        }
    }
    if (sc->sc_use_mld_api) {
        uint16_t assigned, pointer;
#ifdef AIRPORT_VTD
        submitted = true;
#endif
        err = iwx_mld_queue_cmd(sc, sta_id == IWX_STATION_ID ? sc->sc_mld_active_sta_mask :
            1U << sta_id, tid, 0, ring->ring_count,
            ring->desc_dma.paddr, ring->bc_tbl.paddr, &assigned, &pointer);

#ifdef AIRPORT_VTD
        if (epoch != dmaEpoch)
            err = ENXIO;
#endif
        if (err) {
            err = -err;
            goto fail;
        }
        fwqid = assigned;
        wr_idx = pointer;
        goto queue_assigned;
    }
    cmd.cb_size = htole32(IWX_TFD_QUEUE_CB_SIZE(ring->ring_count));
    cmd.byte_cnt_addr = htole64(ring->bc_tbl.paddr);
    cmd.tfdq_addr = htole64(ring->desc_dma.paddr);

    hcmd.data[0] = &cmd;
    hcmd.len[0] = sizeof(cmd);

#ifdef AIRPORT_VTD
    submitted = true;
#endif
    err = iwx_send_cmd(sc, &hcmd);
#ifdef AIRPORT_VTD
    if (epoch != dmaEpoch)
        err = ENXIO;
#endif
    if (err) {
        err = -err;
        goto fail;
    }

    pkt = hcmd.resp_pkt;
    if (!pkt || (pkt->hdr.group_id & IWX_CMD_FAILED_MSK)) {
        XYLog("SCD_QUEUE_CFG command failed\n");
        err = -EIO;
        goto fail;
    }

    resp_len = iwx_rx_packet_payload_len(pkt);
    if (resp_len != sizeof(*resp)) {
        XYLog("SCD_QUEUE_CFG returned %zu bytes, expected %zu bytes\n", resp_len, sizeof(*resp));
        err = -EIO;
        goto fail;
    }

    resp = (struct iwx_tx_queue_cfg_rsp *)pkt->data;
    fwqid = le16toh(resp->queue_number);
    wr_idx = le16toh(resp->write_pointer);
queue_assigned:
    if (fwqid >= ARRAY_SIZE(sc->txq)) {
        XYLog("queue index %d unsupported", fwqid);
        err = -EIO;
        goto fail;
    }
#ifdef AIRPORT_VTD
    if (fwqid <= sc->first_data_qid || sc->txq[fwqid].queued || wr_idx >= getTxQueueSize()) {
        err = -EIO;
        goto fail;
    }
#endif
    ring->cur = wr_idx;
    ring->tail = IWX_AGG_SSN_TO_TXQ_IDX(wr_idx, ring->ring_count);
    ring->qid = fwqid;
    iwx_reset_tx_ring(sc, &sc->txq[fwqid]);
    iwx_free_tx_ring(sc, &sc->txq[fwqid]);
    memcpy(&sc->txq[fwqid], ring, sizeof(*ring));
#ifdef AIRPORT_VTD
    delete ring;
#endif
    iwx_free_resp(sc, &hcmd);
    return fwqid;
fail:
#ifdef AIRPORT_VTD
    if (submitted)
        sc->sc_dmat->deferRecycling();
#endif
    iwx_free_resp(sc, &hcmd);
#ifndef AIRPORT_VTD
    iwx_reset_tx_ring(sc, ring);
#endif
    iwx_free_tx_ring(sc, ring);
#ifdef AIRPORT_VTD
    delete ring;
#endif
    return err;
}

void ItlIwx::
iwx_post_alive(struct iwx_softc *sc)
{
    
    XYLog("%s\n", __FUNCTION__);
    iwx_ict_reset(sc);
    
    /*
     * Re-enable all the interrupts, including the RF-Kill one, now that
     * the firmware is alive.
     */
    iwx_enable_interrupts(sc);
}

/*
 * For the high priority TE use a time event type that has similar priority to
 * the FW's action scan priority.
 */
#define IWX_ROC_TE_TYPE_NORMAL IWX_TE_P2P_DEVICE_DISCOVERABLE
#define IWX_ROC_TE_TYPE_MGMT_TX IWX_TE_P2P_CLIENT_ASSOC

int ItlIwx::
iwx_send_time_event_cmd(struct iwx_softc *sc,
                        const struct iwx_time_event_cmd *cmd)
{
    struct iwx_rx_packet *pkt;
    struct iwx_time_event_resp *resp;
    struct iwx_host_cmd hcmd = {
        .id = IWX_TIME_EVENT_CMD,
        .flags = IWX_CMD_WANT_RESP,
        .resp_pkt_len = sizeof(*pkt) + sizeof(*resp),
    };
    uint32_t resp_len;
    int err;
    
    hcmd.data[0] = cmd;
    hcmd.len[0] = sizeof(*cmd);
    err = iwx_send_cmd(sc, &hcmd);
    if (err)
        return err;
    
    pkt = hcmd.resp_pkt;
    if (!pkt || (pkt->hdr.group_id & IWX_CMD_FAILED_MSK)) {
        err = EIO;
        goto out;
    }
    
    resp_len = iwx_rx_packet_payload_len(pkt);
    if (resp_len != sizeof(*resp)) {
        err = EIO;
        goto out;
    }
    
    resp = (struct iwx_time_event_resp *)pkt->data;
    if (le32toh(resp->status) == 0)
        sc->sc_time_event_uid = le32toh(resp->unique_id);
    else
        err = EIO;
out:
    iwx_free_resp(sc, &hcmd);
    return err;
}

void ItlIwx::
iwx_protect_session(struct iwx_softc *sc, struct iwx_node *in,
                    uint32_t duration, uint32_t max_delay)
{
    struct iwx_time_event_cmd time_cmd;
    
    /* Do nothing if a time event is already scheduled. */
    if (sc->sc_flags & IWX_FLAG_TE_ACTIVE)
        return;
    
    memset(&time_cmd, 0, sizeof(time_cmd));
    
    time_cmd.action = htole32(IWX_FW_CTXT_ACTION_ADD);
    time_cmd.id_and_color =
    htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id, in->in_color));
    time_cmd.id = htole32(IWX_TE_BSS_STA_AGGRESSIVE_ASSOC);
    
    time_cmd.apply_time = htole32(0);
    
    time_cmd.max_frags = IWX_TE_V2_FRAG_NONE;
    time_cmd.max_delay = htole32(max_delay);
    /* TODO: why do we need to interval = bi if it is not periodic? */
    time_cmd.interval = htole32(1);
    time_cmd.duration = htole32(duration);
    time_cmd.repeat = 1;
    time_cmd.policy
    = htole16(IWX_TE_V2_NOTIF_HOST_EVENT_START |
              IWX_TE_V2_NOTIF_HOST_EVENT_END |
              IWX_T2_V2_START_IMMEDIATELY);
    
    if (iwx_send_time_event_cmd(sc, &time_cmd) == 0)
        sc->sc_flags |= IWX_FLAG_TE_ACTIVE;
    
    DELAY(100);
}

int ItlIwx::
iwx_schedule_protect_session(struct iwx_softc *sc, struct iwx_node *in,
                    uint32_t duration)
{
    struct iwx_session_prot_cmd cmd = {
        .id_and_color =
            htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id, in->in_color)),
        .action = htole32(IWX_FW_CTXT_ACTION_ADD),
        .duration_tu = htole32(sc->sc_use_mld_api ? duration : duration * IEEE80211_DUR_TU),
    };
    int err;
    
    cmd.conf_id = IWX_SESSION_PROTECT_CONF_ASSOC;
    
    DPRINTFN(1, ("Add new session protection, duration %d TU\n",
             htole32(cmd.duration_tu)));
    
    err = iwx_send_cmd_pdu(sc, iwx_cmd_id(IWX_SESSION_PROTECTION_CMD, IWX_MAC_CONF_GROUP, 0), 0, sizeof(cmd), &cmd);
    if (err)
        XYLog("Couldn't send the SESSION_PROTECTION_CMD %d\n", err);
    return err;
}

int ItlIwx::
iwx_cancel_session_protection(struct iwx_softc *sc, struct iwx_node *in)
{
    struct iwx_session_prot_cmd cmd = {
        .id_and_color =
            htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id, in->in_color)),
        .action = htole32(IWX_FW_CTXT_ACTION_REMOVE),
        .conf_id = IWX_SESSION_PROTECT_CONF_ASSOC,
    };
    int err;
    
    DPRINTFN(1, ("Remove session protection\n"));
    
    err = iwx_send_cmd_pdu(sc, iwx_cmd_id(IWX_SESSION_PROTECTION_CMD, IWX_MAC_CONF_GROUP, 0), 0, sizeof(cmd), &cmd);
    if (err)
        XYLog("Couldn't send the Cancel SESSION_PROTECTION_CMD %d\n", err);
    return err;
}

void ItlIwx::
iwx_unprotect_session(struct iwx_softc *sc, struct iwx_node *in)
{
    struct iwx_time_event_cmd time_cmd;
    
    /* Do nothing if the time event has already ended. */
    if ((sc->sc_flags & IWX_FLAG_TE_ACTIVE) == 0)
        return;
    
    memset(&time_cmd, 0, sizeof(time_cmd));
    
    time_cmd.action = htole32(IWX_FW_CTXT_ACTION_REMOVE);
    time_cmd.id_and_color =
    htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id, in->in_color));
    time_cmd.id = htole32(sc->sc_time_event_uid);
    
    if (iwx_send_time_event_cmd(sc, &time_cmd) == 0)
        sc->sc_flags &= ~IWX_FLAG_TE_ACTIVE;
    
    DELAY(100);
}

/*
 * NVM read access and content parsing.  We do not support
 * external NVM or writing NVM.
 */

uint8_t ItlIwx::
iwx_fw_valid_tx_ant(struct iwx_softc *sc)
{
    uint8_t tx_ant;
    
    tx_ant = ((sc->sc_fw_phy_config & IWX_FW_PHY_CFG_TX_CHAIN)
              >> IWX_FW_PHY_CFG_TX_CHAIN_POS);
    
    if (sc->sc_nvm.valid_tx_ant)
        tx_ant &= sc->sc_nvm.valid_tx_ant;
    
    return tx_ant;
}

uint8_t ItlIwx::
iwx_fw_valid_rx_ant(struct iwx_softc *sc)
{
    uint8_t rx_ant;
    
    rx_ant = ((sc->sc_fw_phy_config & IWX_FW_PHY_CFG_RX_CHAIN)
              >> IWX_FW_PHY_CFG_RX_CHAIN_POS);
    
    if (sc->sc_nvm.valid_rx_ant)
        rx_ant &= sc->sc_nvm.valid_rx_ant;
    
    return rx_ant;
}

// Intel iwl_get_reg_capa / iwl_nvm_get_regdom_bw_flags, MCC response ABI.
static uint8_t
iwx_mcc_channel_restrictions(uint32_t cap, uint8_t version, bool is_2ghz)
{
    bool allow40, allow80, allow160, allow320 = false;
    bool disable_he, disable_eht = false;
    uint8_t restrictions = 0;

    if (version >= 8) {
        allow40 = true;
        allow80 = cap & (1U << 4);
        allow160 = cap & (1U << 3);
        allow320 = cap & (1U << 16);
        disable_he = cap & (1U << 13);
        disable_eht = cap & (1U << 8);
    } else if (version >= 6) {
        allow40 = cap & (1U << 8);
        allow80 = cap & (1U << 4);
        allow160 = cap & (1U << 3);
        disable_he = cap & (1U << 10);
    } else {
        allow40 = !(cap & (1U << 7));
        allow80 = cap & (1U << 3);
        allow160 = cap & (1U << 2);
        disable_he = cap & (1U << 10);
    }
    if (!is_2ghz) {
        if (!allow40) restrictions |= IEEE80211_CHAN_NO_40MHZ;
        if (!allow80) restrictions |= IEEE80211_CHAN_NO_80MHZ;
        if (!allow160) restrictions |= IEEE80211_CHAN_NO_160MHZ;
        if (!allow320) restrictions |= IEEE80211_CHAN_NO_320MHZ;
    }
    if (disable_he) restrictions |= IEEE80211_CHAN_NO_HE;
    if (disable_eht) restrictions |= IEEE80211_CHAN_NO_EHT;
    return restrictions;
}

void ItlIwx::
iwx_init_channel_map(struct iwx_softc *sc, uint16_t *channel_profile_v3,
uint32_t *channel_profile_v4, int nchan_profile, const char *source)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_nvm_data *data = &sc->sc_nvm;
    int ch_idx;
    struct ieee80211_channel *channel;
    uint32_t ch_flags;
    int is_5ghz, is_6ghz;
    int flags, hw_value;
    int nchan;
    const uint8_t *nvm_channels;
    int force6GHz = 0;

    PE_parse_boot_argn("-itlwm_6ghz", &force6GHz, sizeof(force6GHz));
    int rawValidChannels = 0;
    int raw6GHzChannels = 0;
    int raw6GHzValidChannels = 0;

    if (sc->sc_uhb_supported &&
        isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_BAND_IN_RX_DATA) &&
        isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER)) {
        nchan = nitems(iwx_nvm_channels_uhb);
        nvm_channels = iwx_nvm_channels_uhb;
    } else {
        nchan = nitems(iwx_nvm_channels_8000);
        nvm_channels = iwx_nvm_channels_8000;
    }

    data->vht160_supported = false;
    for (ch_idx = 0; ch_idx < nchan; ch_idx++) {
        if (ch_idx >= nchan_profile) {
            ch_flags = 0;
        } else if (channel_profile_v4)
            ch_flags = le32_to_cpup(channel_profile_v4 + ch_idx);
        else
            ch_flags = le16_to_cpup(channel_profile_v3 + ch_idx);

        is_6ghz = ch_idx >= IWX_NUM_2GHZ_CHANNELS + 37;
        is_5ghz = ch_idx >= IWX_NUM_2GHZ_CHANNELS && !is_6ghz;
        if (is_5ghz && !data->sku_cap_band_52GHz_enable)
            ch_flags &= ~IWX_NVM_CHANNEL_VALID;
        /*
         * Some firmware builds hand back a profile with no 6 GHz entries at
         * all even though the UHB table has them and LAR is approved. With
         * -itlwm_6ghz the 6 GHz slots are taken as usable from the NVM
         * table instead of from the profile.
         */
        if (is_6ghz && sc->sc_uhb_supported && force6GHz)
            /*
             * Valid only, deliberately not ACTIVE: the channel shows up in
             * the supported-channel list, but scans stay off it because this
             * firmware does not hand out a 6 GHz profile to scan with.
             */
            ch_flags |= IWX_NVM_CHANNEL_VALID |
                IWX_NVM_CHANNEL_40MHZ | IWX_NVM_CHANNEL_80MHZ |
                IWX_NVM_CHANNEL_160MHZ;
        if (ch_flags & IWX_NVM_CHANNEL_VALID)
            rawValidChannels++;
        if (is_6ghz) {
            raw6GHzChannels++;
            if (ch_flags & IWX_NVM_CHANNEL_VALID)
                raw6GHzValidChannels++;
        }

        hw_value = nvm_channels[ch_idx];
        channel = &ic->ic_channels[is_6ghz ?
            181 + (hw_value + 3) / 4 : hw_value];

        if (!(ch_flags & IWX_NVM_CHANNEL_VALID)) {
            channel->ic_freq = 0;
            channel->ic_flags = 0;
            channel->ic_reg_flags = 0;
            continue;
        }

        channel->ic_reg_flags = is_6ghz ? 0 : IEEE80211_CHAN_NO_320MHZ;
        if (!(ch_flags & IWX_NVM_CHANNEL_40MHZ))
            channel->ic_reg_flags |= IEEE80211_CHAN_NO_40MHZ;
        if (!(ch_flags & IWX_NVM_CHANNEL_80MHZ))
            channel->ic_reg_flags |= IEEE80211_CHAN_NO_80MHZ;
        if (!(ch_flags & IWX_NVM_CHANNEL_160MHZ))
            channel->ic_reg_flags |= IEEE80211_CHAN_NO_160MHZ;
        else
            data->vht160_supported = true;

        if (is_6ghz) {
            flags = IEEE80211_CHAN_6GHZ;
            channel->ic_flags = IEEE80211_CHAN_OFDM | IEEE80211_CHAN_6GHZ;
        } else if (!is_5ghz) {
            flags = IEEE80211_CHAN_2GHZ;
            channel->ic_flags
                = IEEE80211_CHAN_CCK
                | IEEE80211_CHAN_OFDM
                | IEEE80211_CHAN_DYN
                | IEEE80211_CHAN_2GHZ;
        } else {
            flags = IEEE80211_CHAN_5GHZ;
            channel->ic_flags =
                IEEE80211_CHAN_A;
        }

        if (!(ch_flags & IWX_NVM_CHANNEL_ACTIVE))
            channel->ic_flags |= IEEE80211_CHAN_PASSIVE;

        /*
         * ieee80211_setmode() keeps only VHT|HT channels once the driver is in
         * 11AC/11AX mode, which happens as soon as an HE AP is joined, and
         * iwx_mcc_response() re-runs it after every channel-profile update.
         * 6 GHz channels carry OFDM|6GHZ and, when the NVM allows 40 MHz,
         * HT40 - never HT20 or VHT - so without this they silently leave
         * ic_chan_active and stop being scanned or reported.
         */
        if (is_6ghz || data->sku_cap_11n_enable)
            channel->ic_flags |= IEEE80211_CHAN_HT20;

        if (is_6ghz && (ch_flags & IWX_NVM_CHANNEL_40MHZ)) {
            channel->ic_flags |= IEEE80211_CHAN_HT40U | IEEE80211_CHAN_HT40D;
        } else if (!is_5ghz && (ch_flags & IWX_NVM_CHANNEL_40MHZ)) {
            if (hw_value <= IWX_LAST_2GHZ_HT_PLUS) {
                channel->ic_flags |= IEEE80211_CHAN_HT40U;
            }
            if (hw_value >= IWX_FIRST_2GHZ_HT_MINUS) {
                channel->ic_flags |= IEEE80211_CHAN_HT40D;
            }
        } else if (!is_6ghz && ch_flags & IWX_NVM_CHANNEL_40MHZ) {
            if ((ch_idx - IWX_NUM_2GHZ_CHANNELS) % 2 == 0) {
                channel->ic_flags |= IEEE80211_CHAN_HT40U;
            } else {
                channel->ic_flags |= IEEE80211_CHAN_HT40D;
            }
        }

        if (!is_6ghz && data->sku_cap_11ac_enable) {
            if (ch_flags & IWX_NVM_CHANNEL_80MHZ) {
                channel->ic_flags |= IEEE80211_CHAN_VHT80;
            }
            if (ch_flags & IWX_NVM_CHANNEL_160MHZ) {
                channel->ic_flags |= IEEE80211_CHAN_VHT160;
            }
        }

        if (ch_flags & IWX_NVM_CHANNEL_DFS) {
            channel->ic_flags |= IEEE80211_CHAN_DFS;
        }

        channel->ic_freq = ieee80211_ieee2mhz(hw_value, flags);
        
        DPRINTFN(3, ("Ch. %d Flags %x [%sGHz] - No traffic\n",
              hw_value,
              channel->ic_flags,
              IEEE80211_IS_CHAN_6GHZ(channel) ? "6" :
              (!IEEE80211_IS_CHAN_2GHZ(channel)) ? "5.2" : "2.4"));
    }

    int valid6GHzChannels = 0;
    int active6GHzChannels = 0;
    for (int i = 0; i <= IEEE80211_CHAN_MAX; i++) {
        struct ieee80211_channel *c = &ic->ic_channels[i];
        if (c->ic_freq != 0 && IEEE80211_IS_CHAN_6GHZ(c)) {
            valid6GHzChannels++;
            if (isset(ic->ic_chan_active, i))
                active6GHzChannels++;
        }
    }

    OSNumber *number;
#define IWX_PUBLISH_NUMBER(key, value)                          \
    do {                                                        \
        number = OSNumber::withNumber((uint64_t)(value), 32);   \
        if (number != NULL) {                                   \
            sc->sc_pcitag->setProperty(key, number);            \
            number->release();                                  \
        }                                                       \
    } while (0)

    IWX_PUBLISH_NUMBER("AirportItlwm-UHBSupported", sc->sc_uhb_supported);
    IWX_PUBLISH_NUMBER("AirportItlwm-WiFi6Plus", sc->sc_wifi6_plus_enabled);
    IWX_PUBLISH_NUMBER("AirportItlwm-ApiBandInRxData",
        isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_BAND_IN_RX_DATA));
    IWX_PUBLISH_NUMBER("AirportItlwm-ApiScanExtChanVer",
        isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER));
    IWX_PUBLISH_NUMBER("AirportItlwm-Valid6GHzChannels", valid6GHzChannels);
    IWX_PUBLISH_NUMBER("AirportItlwm-Active6GHzChannels", active6GHzChannels);
    IWX_PUBLISH_NUMBER("AirportItlwm-NVMChannelCount", nchan);
    IWX_PUBLISH_NUMBER("AirportItlwm-ProfileChannelCount", nchan_profile);
    IWX_PUBLISH_NUMBER("AirportItlwm-RawValidChannels", rawValidChannels);
    IWX_PUBLISH_NUMBER("AirportItlwm-Raw6GHzChannels", raw6GHzChannels);
    IWX_PUBLISH_NUMBER("AirportItlwm-Raw6GHzValidChannels", raw6GHzValidChannels);
#undef IWX_PUBLISH_NUMBER
    sc->sc_pcitag->setProperty("AirportItlwm-ChannelMapSource", source);
}

int ItlIwx::
iwx_mimo_enabled(struct iwx_softc *sc)
{
   struct ieee80211com *ic = &sc->sc_ic;

   return !sc->sc_nvm.sku_cap_mimo_disable &&
       (ic->ic_userflags & IEEE80211_F_NOMIMO) == 0;
}

void ItlIwx::
iwx_setup_ht_rates(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    uint8_t rx_ant;
    
    /* TX is supported with the same MCS as RX. */
    ic->ic_tx_mcs_set = IEEE80211_TX_MCS_SET_DEFINED;
    
    memset(ic->ic_sup_mcs, 0, sizeof(ic->ic_sup_mcs));
    ic->ic_sup_mcs[0] = 0xff;        /* MCS 0-7 */
    
    if (!iwx_mimo_enabled(sc))
        return;
    
    rx_ant = iwx_fw_valid_rx_ant(sc);
    if ((rx_ant & IWX_ANT_AB) == IWX_ANT_AB ||
        (rx_ant & IWX_ANT_BC) == IWX_ANT_BC)
        ic->ic_sup_mcs[1] = 0xff;    /* MCS 8-15 */
}

void ItlIwx::
iwx_init_reorder_buffer(struct iwx_reorder_buffer *reorder_buf,
                        uint16_t ssn, uint16_t buf_size)
{
    reorder_buf->head_sn = ssn;
    reorder_buf->num_stored = 0;
    reorder_buf->buf_size = buf_size;
    reorder_buf->last_amsdu = 0;
    reorder_buf->last_sub_index = 0;
    reorder_buf->removed = 0;
    reorder_buf->valid = 0;
    reorder_buf->consec_oldsn_drops = 0;
    reorder_buf->consec_oldsn_ampdu_gp2 = 0;
    reorder_buf->consec_oldsn_prev_drop = 0;
}

void ItlIwx::
iwx_clear_reorder_buffer(struct iwx_softc *sc, struct iwx_rxba_data *rxba)
{
    int i;
    struct iwx_reorder_buffer *reorder_buf = &rxba->reorder_buf;
    struct iwx_reorder_buf_entry *entry;
    
    for (i = 0; i < reorder_buf->buf_size; i++) {
        entry = &rxba->entries[i];
        ml_purge(&entry->frames);
        timerclear(&entry->reorder_time);
    }
    
    reorder_buf->removed = 1;
    timeout_del(&reorder_buf->reorder_timer);
    timeout_free(&reorder_buf->reorder_timer);
    timerclear(&rxba->last_rx);
    timeout_del(&rxba->session_timer);
    timeout_free(&rxba->session_timer);
    rxba->baid = IWX_RX_REORDER_DATA_INVALID_BAID;
}

#define RX_REORDER_BUF_TIMEOUT_MQ_USEC (100000ULL)

void ItlIwx::
iwx_rx_ba_session_expired(void *arg)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_rxba_data *rxba = (struct iwx_rxba_data *)arg;
    struct iwx_softc *sc = rxba->sc;
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = ic->ic_bss;
    struct timeval now, timeout, expiry;
    int s;
    
    s = splnet();
    if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0 &&
        ic->ic_state == IEEE80211_S_RUN &&
        rxba->baid != IWX_RX_REORDER_DATA_INVALID_BAID) {
        getmicrouptime(&now);
        USEC_TO_TIMEVAL(RX_REORDER_BUF_TIMEOUT_MQ_USEC, &timeout);
        timeradd(&rxba->last_rx, &timeout, &expiry);
        if (timercmp(&now, &expiry, <)) {
            timeout_add_usec(&rxba->session_timer, rxba->timeout);
        } else {
            ic->ic_stats.is_ht_rx_ba_timeout++;
            ieee80211_delba_request(ic, ni,
                                    IEEE80211_REASON_TIMEOUT, 0, rxba->tid);
        }
    }
    splx(s);
}

void ItlIwx::
iwx_reorder_timer_expired(void *arg)
{
    XYLog("%s\n", __FUNCTION__);
    struct mbuf_list ml = MBUF_LIST_INITIALIZER();
    struct iwx_reorder_buffer *buf = (struct iwx_reorder_buffer *)arg;
    struct iwx_rxba_data *rxba = iwx_rxba_data_from_reorder_buf(buf);
    struct iwx_reorder_buf_entry *entries = &rxba->entries[0];
    struct iwx_softc *sc = rxba->sc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = ic->ic_bss;
    int i, s;
    uint16_t sn = 0, index = 0;
    int expired = 0;
    int cont = 0;
    struct timeval now, timeout, expiry;
    
    if (!buf->num_stored || buf->removed)
        return;
    
    s = splnet();
    getmicrouptime(&now);
    USEC_TO_TIMEVAL(RX_REORDER_BUF_TIMEOUT_MQ_USEC, &timeout);
    
    for (i = 0; i < buf->buf_size ; i++) {
        index = (buf->head_sn + i) % buf->buf_size;
        
        if (ml_empty(&entries[index].frames)) {
            /*
             * If there is a hole and the next frame didn't expire
             * we want to break and not advance SN.
             */
            cont = 0;
            continue;
        }
        timeradd(&entries[index].reorder_time, &timeout, &expiry);
        if (!cont && timercmp(&now, &expiry, <))
            break;
        
        expired = 1;
        /* continue until next hole after this expired frame */
        cont = 1;
        sn = (buf->head_sn + (i + 1)) & 0xfff;
    }
    
    if (expired) {
        /* SN is set to the last expired frame + 1 */
        that->iwx_release_frames(sc, ni, rxba, buf, sn, &ml);
        if_input(&sc->sc_ic.ic_if, &ml);
        ic->ic_stats.is_ht_rx_ba_window_gap_timeout++;
    } else {
        /*
         * If no frame expired and there are stored frames, index is now
         * pointing to the first unexpired frame - modify reorder timeout
         * accordingly.
         */
        timeout_add_usec(&buf->reorder_timer,
                         RX_REORDER_BUF_TIMEOUT_MQ_USEC);
    }
    
    splx(s);
}

static inline uint8_t iwx_num_of_ant(uint8_t mask)
{
    return  !!((mask) & IWX_ANT_A) +
        !!((mask) & IWX_ANT_B) +
        !!((mask) & IWX_ANT_C);
}

void ItlIwx::
iwx_setup_vht_rates(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    uint8_t rx_ant, tx_ant;
    unsigned int max_ampdu_exponent = IEEE80211_VHTCAP_MAX_AMPDU_1024K;
    
    if (ic->ic_userflags & IEEE80211_F_NOVHT)
        return;
    
    /* enable 11ac support */
    ic->ic_flags |= IEEE80211_F_VHTON;
    
    rx_ant = iwx_num_of_ant(iwx_fw_valid_rx_ant(sc));
    tx_ant = iwx_num_of_ant(iwx_fw_valid_tx_ant(sc));
    
    ic->ic_vhtcaps = IEEE80211_VHTCAP_SHORT_GI_80 |
    IEEE80211_VHTCAP_RXSTBC_1 |
    IEEE80211_VHTCAP_SU_BEAMFORMEE_CAPABLE | 
    3 << IEEE80211_VHTCAP_BEAMFORMEE_STS_SHIFT |
    max_ampdu_exponent << IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_SHIFT |
    IEEE80211_VHTCAP_MU_BEAMFORMEE_CAPABLE;
    
    if (sc->sc_nvm.vht160_supported)
        ic->ic_vhtcaps |= IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_160MHZ |
                IEEE80211_VHTCAP_SHORT_GI_160;
    
    if (!iwx_mimo_enabled(sc)) {
        rx_ant = 1;
        tx_ant = 1;
    }
    
    ic->ic_vhtcaps |= IEEE80211_VHTCAP_RXLDPC;
    if (tx_ant > 1)
        ic->ic_vhtcaps |= IEEE80211_VHTCAP_TXSTBC;
    else
        ic->ic_vhtcaps |= IEEE80211_VHTCAP_TX_ANTENNA_PATTERN;
    
    ic->ic_vht_rx_mcs_map =
        htole16(IEEE80211_VHT_MCS_SUPPORT_0_9 << 0 |
                IEEE80211_VHT_MCS_SUPPORT_0_9 << 2 |
                IEEE80211_VHT_MCS_NOT_SUPPORTED << 4 |
                IEEE80211_VHT_MCS_NOT_SUPPORTED << 6 |
                IEEE80211_VHT_MCS_NOT_SUPPORTED << 8 |
                IEEE80211_VHT_MCS_NOT_SUPPORTED << 10 |
                IEEE80211_VHT_MCS_NOT_SUPPORTED << 12 |
                IEEE80211_VHT_MCS_NOT_SUPPORTED << 14);
    if (rx_ant == 1) {
        ic->ic_vhtcaps |= IEEE80211_VHTCAP_RX_ANTENNA_PATTERN;
        /* this works because NOT_SUPPORTED == 3 */
        ic->ic_vht_rx_mcs_map |=
            htole16(IEEE80211_VHT_MCS_NOT_SUPPORTED << 2);
    }
    ic->ic_vht_tx_mcs_map = ic->ic_vht_rx_mcs_map;

    ic->ic_vht_tx_highest |=
        htole16(IEEE80211_VHT_EXT_NSS_BW_CAPABLE);
    ic->ic_vht_rx_highest = 0;
    
    memset(ic->ic_vht_sup_mcs, 0, sizeof(ic->ic_vht_sup_mcs));
    ic->ic_vht_sup_mcs[0] = 0x03FF;        /* MCS 0-9 */
    
    if (!iwx_mimo_enabled(sc))
        return;
    
    ic->ic_vht_sup_mcs[1] = 0x03FF;         /* MCS 0-9 */
}

void ItlIwx::
iwx_setup_he_rates(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    ic->ic_eht_cap_valid = 0;

    memset(&ic->ic_eht_cap_elem, 0, sizeof(ic->ic_eht_cap_elem));
    memset(&ic->ic_eht_mcs_nss_supp, 0, sizeof(ic->ic_eht_mcs_nss_supp));
    /*
     * A UHB (6 GHz capable) part always advertises EHT: macOS only lists
     * 802.11be once the interface reports EHT capabilities, and the block
     * further down runs only for the MLD command set. This has to sit after
     * the two memsets above, otherwise the caps are zeroed again and only the
     * valid flag survives.
     */
    if (sc->sc_uhb_supported &&
        isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_BAND_IN_RX_DATA)) {
        ic->ic_eht_cap_elem.mac_cap_info[0] =
            IEEE80211_EHT_MAC_CAP0_OM_CONTROL;
        ic->ic_eht_cap_elem.phy_cap_info[0] =
            IEEE80211_EHT_PHY_CAP0_242_TONE_RU_GT20MHZ |
            IEEE80211_EHT_PHY_CAP0_NDP_4_EHT_LFT_32_GI |
            IEEE80211_EHT_PHY_CAP0_320MHZ_IN_6GHZ;
        ic->ic_eht_cap_elem.phy_cap_info[5] =
            IEEE80211_EHT_PHY_CAP5_COMMON_NOMINAL_PKT_PAD_16US << 4;
        memset(&ic->ic_eht_mcs_nss_supp, 0x22,
            sizeof(ic->ic_eht_mcs_nss_supp));
        ic->ic_eht_cap_valid = 1;
    }
    ic->ic_flags &= ~IEEE80211_F_HEON;
    memset(&ic->ic_he_cap_elem, 0, sizeof(ic->ic_he_cap_elem));
    memset(&ic->ic_he_mcs_nss_supp, 0xff, sizeof(ic->ic_he_mcs_nss_supp));
    memset(ic->ic_ppe_thres, 0, sizeof(ic->ic_ppe_thres));
    uint8_t version = 0;
    bool mld_he_api = false;
    ic->ic_mld_emlsr_supported = false;
    if (sc->sc_use_mld_api) {
        uint8_t mac_version = iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP,
            IWX_MLD_MAC_CONFIG_CMD);
        uint8_t link_version = iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP,
            IWX_MLD_LINK_CONFIG_CMD);
        uint8_t sta_version = iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP,
            IWX_MLD_STA_CONFIG_CMD);
        mld_he_api = iwx_mld_mac_ver_supported(mac_version) &&
            iwx_mld_link_ver_supported(link_version) &&
            iwx_mld_sta_ver_supported(sta_version);
    } else {
        version = iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP,
            IWX_STA_HE_CTXT_CMD);
    }
    /* Preinit builds modecaps before media_init enables HT. Requiring HTON
     * here would omit 11ax from the initial capability table permanently.
     * Negotiation still requires HT and QoS on the associated node. */
    if ((sc->sc_use_mld_api ? !mld_he_api :
            (version != 1 && version != 2)) ||
        !sc->sc_nvm.sku_cap_11ax_enable ||
        !(ic->ic_userflags & IEEE80211_F_HEON) ||
        (ic->ic_userflags & IEEE80211_F_NOVHT))
        return;
    unsigned rx = iwx_num_of_ant(iwx_fw_valid_rx_ant(sc));
    unsigned tx = iwx_num_of_ant(iwx_fw_valid_tx_ant(sc));
    if (!rx || !tx)
        return;
    if (!iwx_mimo_enabled(sc))
        rx = tx = 1;
    /* Conservative station profile: no TWT, OMI, multi-TID or fragmentation. */
    ic->ic_he_cap_elem.mac_cap_info[0] = IEEE80211_HE_MAC_CAP0_HTC_HE;
    ic->ic_he_cap_elem.mac_cap_info[1] = IEEE80211_HE_MAC_CAP1_TF_MAC_PAD_DUR_16US;
    ic->ic_he_cap_elem.mac_cap_info[2] = IEEE80211_HE_MAC_CAP2_32BIT_BA_BITMAP;
    ic->ic_he_cap_elem.mac_cap_info[4] = IEEE80211_HE_MAC_CAP4_AMDSU_IN_AMPDU;
    if (ic->ic_htcaps & IEEE80211_HTCAP_CBW20_40)
        ic->ic_he_cap_elem.phy_cap_info[0] |= IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_IN_2G;
    if (sc->sc_nvm.sku_cap_band_52GHz_enable)
        ic->ic_he_cap_elem.phy_cap_info[0] |= IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G;
    ic->ic_he_cap_elem.phy_cap_info[1] = IEEE80211_HE_PHY_CAP1_DEVICE_CLASS_A |
        IEEE80211_HE_PHY_CAP1_LDPC_CODING_IN_PAYLOAD;
    ic->ic_he_cap_elem.phy_cap_info[2] = IEEE80211_HE_PHY_CAP2_NDP_4x_LTF_AND_3_2US;
    ic->ic_he_cap_elem.phy_cap_info[7] = IEEE80211_HE_PHY_CAP7_HE_SU_MU_PPDU_4XLTF_AND_08_US_GI;
    /* Require 16us padding without advertising an optional PPE field. */
    ic->ic_he_cap_elem.phy_cap_info[9] = IEEE80211_HE_PHY_CAP9_NOMIMAL_PKT_PADDING_16US |
        IEEE80211_HE_PHY_CAP9_RX_FULL_BW_SU_USING_MU_WITH_COMP_SIGB |
        IEEE80211_HE_PHY_CAP9_RX_FULL_BW_SU_USING_MU_WITH_NON_COMP_SIGB;
    ic->ic_he_mcs_nss_supp.rx_mcs_80 = htole16(rx > 1 ? 0xfffa : 0xfffe);
    ic->ic_he_mcs_nss_supp.tx_mcs_80 = htole16(tx > 1 ? 0xfffa : 0xfffe);
    if (sc->sc_nvm.vht160_supported) {
        ic->ic_he_cap_elem.phy_cap_info[0] |= IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G;
        ic->ic_he_mcs_nss_supp.rx_mcs_160 = ic->ic_he_mcs_nss_supp.rx_mcs_80;
        ic->ic_he_mcs_nss_supp.tx_mcs_160 = ic->ic_he_mcs_nss_supp.tx_mcs_80;
    }
    ic->ic_flags |= IEEE80211_F_HEON;
    {
        /* EHT advertisement is opt-in on STA v3 (core 102+) via the
         * itlwm_eht=1 boot argument. Default stays HE-only: the v29-derived
         * EHT peer/association path has not been exercised against a real
         * 802.11be AP, so v3 is excluded unless explicitly requested. */
        int eht_boot = 0;
        PE_parse_boot_argn("itlwm_eht", &eht_boot, sizeof(eht_boot));
        uint8_t sta_ver_eht = iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP,
            IWX_MLD_STA_CONFIG_CMD);
        if (sc->sc_use_mld_api &&
            sc->sc_device_family == IWX_DEVICE_FAMILY_BZ &&
            CSR_HW_RFID_TYPE(sc->sc_hw_rf_id) >= IWL_CFG_RF_TYPE_FM &&
            (sta_ver_eht == 2 || sta_ver_eht == 1 ||
             sta_ver_eht == IWX_FW_CMD_VER_UNKNOWN ||
             (sta_ver_eht == 3 && eht_boot == 1)) &&
            (iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP,
                IWX_TLC_MNG_CONFIG_CMD) == 6 ||
             iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP,
                IWX_TLC_MNG_CONFIG_CMD) == 4)) {
        ic->ic_eht_cap_elem.mac_cap_info[0] =
            IEEE80211_EHT_MAC_CAP0_OM_CONTROL;
        ic->ic_eht_cap_elem.phy_cap_info[0] =
            IEEE80211_EHT_PHY_CAP0_242_TONE_RU_GT20MHZ |
            IEEE80211_EHT_PHY_CAP0_NDP_4_EHT_LFT_32_GI;
        unsigned linkSpeed = (pci_conf_read(sc->sc_pct, sc->sc_pcitag,
            sc->sc_cap_off + PCI_PCIE_LCSR) >> 16) & 0x0f;
        bool reduced = IwxBE::reducedCapability(sc->sc_hw_rf_id, sc->sku_id[0]);
        if (sc->sc_uhb_supported &&
            IwxBE::supports320(sc->sc_hw_rf_id, sc->sku_id[0],
                sc->sc_integrated, linkSpeed) &&
            isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_BAND_IN_RX_DATA) &&
            isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER))
            ic->ic_eht_cap_elem.phy_cap_info[0] |=
                IEEE80211_EHT_PHY_CAP0_320MHZ_IN_6GHZ;
        ic->ic_eht_cap_elem.phy_cap_info[5] =
            IEEE80211_EHT_PHY_CAP5_COMMON_NOMINAL_PKT_PAD_16US << 4;
        uint8_t eht_mcs_nss = (uint8_t)((MIN(tx, 15U) << 4) |
            MIN(rx, 15U));
        memset(&ic->ic_eht_mcs_nss_supp, eht_mcs_nss,
            sizeof(ic->ic_eht_mcs_nss_supp));
        if (reduced) {
            memset(&ic->ic_eht_mcs_nss_supp.bw._320, 0,
                sizeof(ic->ic_eht_mcs_nss_supp.bw._320));
            ic->ic_eht_mcs_nss_supp.bw._80.rx_tx_mcs13_max_nss = 0;
            ic->ic_eht_mcs_nss_supp.bw._160.rx_tx_mcs13_max_nss = 0;
        }
        ic->ic_eht_cap_valid = 1;
        uint8_t mac_cfg_version = iwx_lookup_cmd_ver(sc,
            IWX_MAC_CONF_GROUP, IWX_MLD_MAC_CONFIG_CMD);
        uint8_t link_cfg_version = iwx_lookup_cmd_ver(sc,
            IWX_MAC_CONF_GROUP, IWX_MLD_LINK_CONFIG_CMD);
        uint8_t queue_cfg_version = iwx_lookup_cmd_ver(sc,
            IWX_DATA_PATH_GROUP, IWX_MLD_SCD_QUEUE_CONFIG_CMD);
        uint8_t baid_cfg_version = iwx_lookup_cmd_ver(sc,
            IWX_DATA_PATH_GROUP, IWX_MLD_RX_BAID_CONFIG_CMD);
        uint8_t mode_notif_version = iwx_lookup_notif_ver(sc,
            IWX_DATA_PATH_GROUP, IWX_EMLSR_MODE_NOTIF);
        uint8_t trans_fail_version = iwx_lookup_notif_ver(sc,
            IWX_MAC_CONF_GROUP, IWX_EMLSR_TRANS_FAIL_NOTIF);
        ic->ic_mld_emlsr_supported =
            ic->ic_feature_emlsr &&
            mac_cfg_version == 2 &&
            (link_cfg_version == 1 || link_cfg_version == 2 ||
                link_cfg_version == IWX_FW_CMD_VER_UNKNOWN) &&
            queue_cfg_version == 3 && baid_cfg_version == 2 &&
            (mode_notif_version == 1 || mode_notif_version == 2) &&
            trans_fail_version == 1;
    }
    }
    XYLog("Experimental HE enabled: api=%s version=%u rx80=%04x tx80=%04x width-bits=%02x eht=%d\n",
        sc->sc_use_mld_api ? "MLD" : "legacy", version,
        le16toh(ic->ic_he_mcs_nss_supp.rx_mcs_80),
        le16toh(ic->ic_he_mcs_nss_supp.tx_mcs_80), ic->ic_he_cap_elem.phy_cap_info[0],
        ic->ic_eht_cap_valid);
}

#define IWX_MAX_RX_BA_SESSIONS 16

int ItlIwx::
iwx_sta_rx_agg(struct iwx_softc *sc, struct ieee80211_node *ni, uint8_t tid,
               uint16_t ssn, uint16_t winsize, int timeout_val, int start)
{
    XYLog("%s start=%d tid=%d ssn=%d winsize=%d\n", __FUNCTION__, start, tid, ssn, winsize);
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_add_sta_cmd cmd;
    struct iwx_node *in = (struct iwx_node *)ni;
    int err, s, generation = sc->sc_generation;
    uint32_t status;
    uint32_t sta_mask = sc->sc_use_mld_api ? sc->sc_mld_active_sta_mask :
        (1U << IWX_STATION_ID);
    struct iwx_rxba_data *rxba = NULL;
    uint8_t baid = 0;
    
    s = splnet();
    
    if (start && (winsize == 0 || winsize > IEEE80211_RX_BA_MAX_WINSZ)) {
        splx(s);
        return EINVAL;
    }
    if (start && sc->sc_rx_ba_sessions >= IWX_MAX_RX_BA_SESSIONS) {
        ieee80211_addba_req_refuse(ic, ni, tid);
        splx(s);
        return ENOSPC;
    }
    
    memset(&cmd, 0, sizeof(cmd));
    
    cmd.sta_id = IWX_STATION_ID;
    cmd.mac_id_n_color
    = htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id, in->in_color));
    cmd.add_modify = IWX_STA_MODE_MODIFY;
    
    if (start) {
        cmd.add_immediate_ba_tid = (uint8_t)tid;
        cmd.add_immediate_ba_ssn = htole16(ssn);
        cmd.rx_ba_window = htole16(winsize);
    } else {
        cmd.remove_immediate_ba_tid = (uint8_t)tid;
    }
    cmd.modify_mask = start ? IWX_STA_MODIFY_ADD_BA_TID :
    IWX_STA_MODIFY_REMOVE_BA_TID;
    
    status = IWX_ADD_STA_SUCCESS;
    if (sc->sc_use_mld_api) {
        if (iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP, IWX_MLD_RX_BAID_CONFIG_CMD) != 2) {
            splx(s);
            return ENOTSUP;
        }
        struct iwx_mld_rx_baid_cfg_cmd ba_cmd = {};
        ba_cmd.action = htole32(start ? IWX_MLD_RX_BAID_ADD :
            IWX_MLD_RX_BAID_REMOVE);
        if (!sta_mask) {
            splx(s);
            return ENXIO;
        }
        if (start) {
            ba_cmd.alloc.sta_id_mask = htole32(sta_mask);
            ba_cmd.alloc.tid = tid;
            ba_cmd.alloc.ssn = htole16(ssn);
            ba_cmd.alloc.win_size = htole16(winsize);
        } else {
            ba_cmd.remove.sta_id_mask = htole32(sta_mask);
            ba_cmd.remove.tid = htole32(tid);
        }
        uint32_t new_baid = UINT32_MAX;
        err = iwx_send_cmd_pdu_status(sc,
            IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_MLD_RX_BAID_CONFIG_CMD),
            sizeof(ba_cmd), &ba_cmd, &new_baid);
        if (!err && start) {
            if (new_baid >= nitems(sc->sc_rxba_data))
                err = ERANGE;
            else
                status |= IWX_ADD_STA_BAID_VALID_MASK | (new_baid << IWX_ADD_STA_BAID_SHIFT);
        }
    } else {
        err = iwx_send_cmd_pdu_status(sc, IWX_ADD_STA, sizeof(cmd), &cmd, &status);
    }

    if (generation != sc->sc_generation) {
        splx(s);
        return ENXIO;
    }
    if (err || (status & IWX_ADD_STA_STATUS_MASK) != IWX_ADD_STA_SUCCESS) {
        if (start)
            ieee80211_addba_req_refuse(ic, ni, tid);
        splx(s);
        return err ? err : EIO;
    }
    
    /* Deaggregation is done in hardware. */
    if (start) {
        if (!(status & IWX_ADD_STA_BAID_VALID_MASK)) {
            ieee80211_addba_req_refuse(ic, ni, tid);
            splx(s);
            return EIO;
        }
        baid = (status & IWX_ADD_STA_BAID_MASK) >>
        IWX_ADD_STA_BAID_SHIFT;
        if (baid == IWX_RX_REORDER_DATA_INVALID_BAID ||
            baid >= nitems(sc->sc_rxba_data)) {
            ieee80211_addba_req_refuse(ic, ni, tid);
            splx(s);
            return EIO;
        }
        rxba = &sc->sc_rxba_data[baid];
        if (rxba->baid != IWX_RX_REORDER_DATA_INVALID_BAID) {
            ieee80211_addba_req_refuse(ic, ni, tid);
            splx(s);
            return EIO;
        }
        rxba->sta_mask = sta_mask;
        rxba->tid = tid;
        rxba->baid = baid;
        rxba->timeout = timeout_val;
        getmicrouptime(&rxba->last_rx);
        timeout_set(&rxba->session_timer, iwx_rx_ba_session_expired,
                    rxba);
        timeout_set(&rxba->reorder_buf.reorder_timer,
                    iwx_reorder_timer_expired, &rxba->reorder_buf);
        iwx_init_reorder_buffer(&rxba->reorder_buf, ssn,
                                winsize);
        if (timeout_val != 0) {
            struct ieee80211_rx_ba *ba;
            timeout_add_usec(&rxba->session_timer,
                             timeout_val);
            /* XXX disable net80211's BA timeout handler */
            ba = &ni->ni_rx_ba[tid];
            ba->ba_timeout_val = 0;
        }
    } else {
        int i;
        for (i = 0; i < nitems(sc->sc_rxba_data); i++) {
            rxba = &sc->sc_rxba_data[i];
            if (rxba->baid ==
                IWX_RX_REORDER_DATA_INVALID_BAID)
                continue;
            if (rxba->tid != tid)
                continue;
            iwx_clear_reorder_buffer(sc, rxba);
            break;
        }
    }
    
    if (start) {
        sc->sc_rx_ba_sessions++;
        ieee80211_addba_req_accept(ic, ni, tid);
    } else if (sc->sc_rx_ba_sessions > 0)
        sc->sc_rx_ba_sessions--;

    splx(s);
    return 0;
}

void ItlIwx::
iwx_mac_ctxt_task(void *arg)
{
    struct iwx_softc *sc = (struct iwx_softc *)arg;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    if (!that->getMainWorkLoop()->inGate()) {
        that->getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *, void *, void *) -> IOReturn {
                iwx_mac_ctxt_task(arg0);
                return kIOReturnSuccess;
            }, arg);
        return;
    }
    struct ieee80211com *ic = &sc->sc_ic;

    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    int err, s = splnet();
    
    if (sc->sc_flags & IWX_FLAG_SHUTDOWN ||
        ic->ic_state != IEEE80211_S_RUN ||
        in->in_phyctxt == NULL) {
        //        refcnt_rele_wake(&sc->task_refs);
        splx(s);
        return;
    }
    
    if (sc->sc_use_mld_api) {
        struct iwx_mld_link_config_cmd cmd;
        int changes = IWX_MLD_LINK_CONTEXT_MODIFY_RATES_INFO |
            IWX_MLD_LINK_CONTEXT_MODIFY_PROTECT_FLAGS |
            IWX_MLD_LINK_CONTEXT_MODIFY_QOS_PARAMS |
            IWX_MLD_LINK_CONTEXT_MODIFY_BEACON_TIMING;
        if (in->in_ni.ni_flags & IEEE80211_NODE_HE)
            changes |= IWX_MLD_LINK_CONTEXT_MODIFY_HE_PARAMS;
        if (in->in_ni.ni_flags & IEEE80211_NODE_EHTOP)
            changes |= IWX_MLD_LINK_CONTEXT_MODIFY_EHT_PARAMS;
        memset(&cmd, 0, sizeof(cmd));
        that->iwx_mld_modify_link_fill(sc, in, &cmd, changes,
            !!(sc->sc_mld_active_links & 1));
        err = that->iwx_mld_send_link_cmd(sc, &cmd);
    } else
        err = that->iwx_config_he_sta(sc, &in->in_ni);
    if (err) {
        XYLog("%s context update failed: %d\n",
            sc->sc_use_mld_api ? "MLD link" : "HE", err);
        splx(s);
        return;
    }
    err = that->iwx_mac_ctxt_cmd(sc, in, IWX_FW_CTXT_ACTION_MODIFY, 1);
    if (err) {
        printf("%s: failed to update MAC\n", DEVNAME(sc));
        splx(s);
        return;
    }
    
    if (!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD))
        that->iwx_unprotect_session(sc, in);
    
    //    refcnt_rele_wake(&sc->task_refs);
    splx(s);
}

void ItlIwx::
iwx_chan_ctxt_task(void *arg)
{
    struct iwx_softc *sc = (struct iwx_softc *)arg;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    if (!that->getMainWorkLoop()->inGate()) {
        that->getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *, void *, void *) -> IOReturn {
                iwx_chan_ctxt_task(arg0);
                return kIOReturnSuccess;
            }, arg);
        return;
    }
    struct ieee80211com *ic = &sc->sc_ic;

    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    int chains = that->iwx_mimo_enabled(sc) ? 2 : 1;
    int err, s = splnet();
    
    if (sc->sc_flags & IWX_FLAG_SHUTDOWN ||
        ic->ic_state != IEEE80211_S_RUN ||
        in->in_phyctxt == NULL) {
        //        refcnt_rele_wake(&sc->task_refs);
        splx(s);
        return;
    }
    
    err = that->iwx_phy_ctxt_update(sc, in->in_phyctxt,
                                    in->in_phyctxt->channel, chains, chains, 0);
    if (err) {
        XYLog("%s: failed to update PHY (error %d)\n",
              __FUNCTION__, err);
        //        refcnt_rele_wake(&sc->task_refs);
        splx(s);
        return;
    }
    err = that->iwx_rs_init(sc, in, true);
    if (err) {
        XYLog("%s: could not update rate scaling (error %d)\n",
              __FUNCTION__, err);
        //        refcnt_rele_wake(&sc->task_refs);
        splx(s);
        return;
    }
    
    //    refcnt_rele_wake(&sc->task_refs);
    splx(s);
}

void ItlIwx::
iwx_update_chw(struct ieee80211com *ic)
{
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (ic->ic_state == IEEE80211_S_RUN && (sc->sc_flags & IWX_FLAG_STA_ACTIVE))
        that->iwx_add_task(sc, systq, &sc->chan_ctxt_task);
}

void ItlIwx::
iwx_updateprot(struct ieee80211com *ic)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (ic->ic_state == IEEE80211_S_RUN && (sc->sc_flags & IWX_FLAG_STA_ACTIVE))
        that->iwx_add_task(sc, systq, &sc->mac_ctxt_task);
}

void ItlIwx::
iwx_updateslot(struct ieee80211com *ic)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (ic->ic_state == IEEE80211_S_RUN && (sc->sc_flags & IWX_FLAG_STA_ACTIVE))
        that->iwx_add_task(sc, systq, &sc->mac_ctxt_task);
}

void ItlIwx::
iwx_updateedca(struct ieee80211com *ic)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (ic->ic_state == IEEE80211_S_RUN && (sc->sc_flags & IWX_FLAG_STA_ACTIVE))
        that->iwx_add_task(sc, systq, &sc->mac_ctxt_task);
}

void ItlIwx::
iwx_updatedtim(struct ieee80211com *ic)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (ic->ic_state == IEEE80211_S_RUN && (sc->sc_flags & IWX_FLAG_STA_ACTIVE))
        that->iwx_add_task(sc, systq, &sc->mac_ctxt_task);
}

void ItlIwx::
iwx_ba_task(void *arg)
{
    struct iwx_softc *sc = (struct iwx_softc *)arg;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    if (!that->getMainWorkLoop()->inGate()) {
        that->getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *, void *, void *) -> IOReturn {
                iwx_ba_task(arg0);
                return kIOReturnSuccess;
            }, arg);
        return;
    }
    struct ieee80211com *ic = &sc->sc_ic;

    struct ieee80211_node *ni = ic->ic_bss;
    struct ieee80211_tx_ba *ba;
    struct iwx_tx_ring *ring;
    int s = splnet();
    int generation = sc->sc_generation;
    int err = 0;
    int qid = 0;
    int tid;
    
        if (sc->sc_flags & IWX_FLAG_SHUTDOWN || ic->ic_state != IEEE80211_S_RUN ||
        sc->ns_nstate != IEEE80211_S_RUN) {
        //        refcnt_rele_wake(&sc->task_refs);
        splx(s);
        return;
    }

    for (tid = 0; tid < IWX_MAX_TID_COUNT; tid++) {
        if (sc->sc_flags & IWX_FLAG_SHUTDOWN || ic->ic_state != IEEE80211_S_RUN ||
            sc->ns_nstate != IEEE80211_S_RUN)
            break;
        if (sc->ba_rx.start_tidmask & (1 << tid)) {
            struct ieee80211_rx_ba *ba = &ni->ni_rx_ba[tid];
            XYLog("%s ba_rx_start tid=%d, ssn=%d\n", __FUNCTION__, tid, ba->ba_winstart);
            that->iwx_sta_rx_agg(sc, ni, tid, ba->ba_winstart,
                                 ba->ba_winsize, ba->ba_timeout_val, 1);
            if (generation != sc->sc_generation) {
                splx(s);
                return;
            }
            sc->ba_rx.start_tidmask &= ~(1 << tid);
        } else if (sc->ba_rx.stop_tidmask & (1 << tid)) {
            that->iwx_sta_rx_agg(sc, ni, tid, 0, 0, 0, 0);
            if (generation != sc->sc_generation) {
                splx(s);
                return;
            }
            sc->ba_rx.stop_tidmask &= ~(1 << tid);
        }
    }
    
    for (tid = 0; tid < IWX_MAX_TID_COUNT; tid++) {
        if (sc->sc_flags & IWX_FLAG_SHUTDOWN || ic->ic_state != IEEE80211_S_RUN ||
            sc->ns_nstate != IEEE80211_S_RUN)
            break;
        if (sc->ba_tx.start_tidmask & (1 << tid)) {
            err = 0;
            ba = &ni->ni_tx_ba[tid];
            XYLog("%s ba_tx_start tid=%d, ssn=%d\n", __FUNCTION__, tid, ba->ba_winstart);
            if (!that->iwx_nic_lock(sc)) {
                err = -1;
                goto out;
            }
            if ((qid = that->iwx_tvqm_alloc_txq(sc, tid, ba->ba_winstart)) < 0) {
                err = -1;
                goto out;
            }
            ring = &sc->txq[qid];
            /* MLD reuses a data queue; keep the negotiated per-TID SSN. */
            if (!sc->sc_use_mld_api)
                ba->ba_winstart = IWX_AGG_SSN_TO_TXQ_IDX(ring->cur, ring->ring_count);
            ba->ba_winend = (ba->ba_winstart + ba->ba_winsize - 1) & 0xfff;
            ba->ba_timeout_val = 0;
            ieee80211_addba_resp_accept(ic, ni, tid);
            XYLog("%s tx queue alloc succeed qid=%d ssn=%d\n", __FUNCTION__, qid, ba->ba_winstart);
        out:
            if (generation != sc->sc_generation) {
                splx(s);
                return;
            }
            that->iwx_nic_unlock(sc);
            if (err)
                ieee80211_addba_resp_refuse(ic, ni, tid,
                                            IEEE80211_STATUS_UNSPECIFIED);
            sc->ba_tx.start_tidmask &= ~(1 << tid);
        }
    }
    
    //    refcnt_rele_wake(&sc->task_refs);
    splx(s);
}

/*
 * This function is called by upper layer when an ADDBA request is received
 * from another STA and before the ADDBA response is sent.
 */
int ItlIwx::
iwx_ampdu_rx_start(struct ieee80211com *ic, struct ieee80211_node *ni,
                   uint8_t tid)
{
    struct iwx_softc *sc = (struct iwx_softc *)IC2IFP(ic)->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (sc->sc_rx_ba_sessions >= IWX_MAX_RX_BA_SESSIONS ||
        tid >= IWX_MAX_TID_COUNT)
        return ENOSPC;
    
    if (ic->ic_state != IEEE80211_S_RUN)
        return ENOSPC;
    
    if (sc->ba_rx.start_tidmask & (1 << tid))
        return EBUSY;

    sc->ba_rx.start_tidmask |= (1 << tid);
    that->iwx_add_task(sc, systq, &sc->ba_task);
    
    return EBUSY;
}

/*
 * This function is called by upper layer on teardown of an HT-immediate
 * Block Ack agreement (eg. upon receipt of a DELBA frame).
 */
void ItlIwx::
iwx_ampdu_rx_stop(struct ieee80211com *ic, struct ieee80211_node *ni,
                  uint8_t tid)
{
    struct iwx_softc *sc = (struct iwx_softc *)IC2IFP(ic)->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (tid >= IWX_MAX_TID_COUNT || sc->ba_rx.stop_tidmask & (1 << tid))
        return;
    
    if (ic->ic_state != IEEE80211_S_RUN)
        return;

    sc->ba_rx.stop_tidmask |= (1 << tid);
    that->iwx_add_task(sc, systq, &sc->ba_task);
}

int ItlIwx::
iwx_ampdu_tx_start(struct ieee80211com *ic, struct ieee80211_node *ni, uint8_t tid)
{
    struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);

    XYLog("%s tid=%d ssn=%d\n", __FUNCTION__, tid, ba->ba_winstart);

    if (tid < 0 || tid >= IWX_MAX_TID_COUNT) {
        XYLog("%s tx agg refused. tid=%d\n", __FUNCTION__, tid);
        return ENOSPC;
    }
    
    if (sc->ba_tx.start_tidmask & (1 << tid)) {
        XYLog("%s tid %d is pending to agg\n", __FUNCTION__, tid);
        return EBUSY;
    }

    sc->ba_tx.start_tidmask |= (1 << tid);
    that->iwx_add_task(sc, systq, &sc->ba_task);
    return EBUSY;
}

void ItlIwx::
iwx_ampdu_tx_stop(struct ieee80211com *ic, struct ieee80211_node *ni, uint8_t tid)
{
    struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
    struct iwx_softc *sc = (struct iwx_softc *)IC2IFP(ic)->if_softc;

    XYLog("%s tid=%d\n", __FUNCTION__, tid);

    if (ba->ba_state != IEEE80211_BA_AGREED) {
        return;
    }

    if (!sc->sc_use_mld_api)
        sc->sc_tid_data[tid].qid = IWX_INVALID_QUEUE;
    ic->ic_stats.is_ht_tx_ba_agreements--;
}

static void iwx_flip_hw_address(uint32_t mac_addr0, uint32_t mac_addr1, uint8_t *dest)
{
    const u8 *hw_addr;

    hw_addr = (const u8 *)&mac_addr0;
    dest[0] = hw_addr[3];
    dest[1] = hw_addr[2];
    dest[2] = hw_addr[1];
    dest[3] = hw_addr[0];

    hw_addr = (const u8 *)&mac_addr1;
    dest[4] = hw_addr[1];
    dest[5] = hw_addr[0];
}

int ItlIwx::
iwx_set_mac_addr_from_csr(struct iwx_softc *sc, struct iwx_nvm_data *data)
{
    uint32_t mac_addr0, mac_addr1;
    

    if (!iwx_nic_lock(sc))
        return EBUSY;
    
    mac_addr0 = htole32(IWX_READ(sc, IWX_CSR_MAC_ADDR0_STRAP(sc)));
    mac_addr1 = htole32(IWX_READ(sc, IWX_CSR_MAC_ADDR1_STRAP(sc)));
    
    iwx_flip_hw_address(mac_addr0, mac_addr1, data->hw_addr);
    
    /*
     * If the OEM fused a valid address, use it instead of the one in the
     * OTP
     */
    if (iwx_is_valid_mac_addr(data->hw_addr))
        goto done;
    
    mac_addr0 = htole32(IWX_READ(sc, IWX_CSR_MAC_ADDR0_OTP(sc)));
    mac_addr1 = htole32(IWX_READ(sc, IWX_CSR_MAC_ADDR1_OTP(sc)));
    
    iwx_flip_hw_address(mac_addr0, mac_addr1, data->hw_addr);
    
done:
    
    iwx_nic_unlock(sc);
    return 0;
}

int ItlIwx::
iwx_is_valid_mac_addr(const uint8_t *addr)
{
    return (memcmp(etherbroadcastaddr, addr, sizeof(etherbroadcastaddr)) != 0 &&
            memcmp(etheranyaddr, addr, sizeof(etheranyaddr)) != 0 &&
            !ETHER_IS_MULTICAST(addr));
}

int ItlIwx::
iwx_nvm_get(struct iwx_softc *sc)
{
    struct iwx_nvm_get_info cmd = {};
    struct iwx_nvm_data *nvm = &sc->sc_nvm;
    struct iwx_host_cmd hcmd = {
        .flags = IWX_CMD_WANT_RESP | IWX_CMD_SEND_IN_RFKILL,
        .data = { &cmd, },
        .len = { sizeof(cmd) },
        .id = IWX_WIDE_ID(IWX_REGULATORY_AND_NVM_GROUP,
                          IWX_NVM_GET_INFO)
    };
    int err;
    uint32_t mac_flags;
    /*
     * All the values in iwx_nvm_get_info_rsp v4 are the same as
     * in v3, except for the channel profile part of the
     * regulatory.  So we can just access the new struct, with the
     * exception of the latter.
     */
    struct iwx_nvm_get_info_rsp *rsp;
    struct iwx_nvm_get_info_rsp_v3 *rsp_v3;
    int v4 = isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_REGULATORY_NVM_INFO);
    /*
     * REGULATORY_NVM_GET_INFO_RSP_API_S_VER_5 (core 102+) is v4 with five
     * more channel profiles (IWX_NUM_CHANNELS_V5 = 115); nothing else moved.
     */
    int v5 = iwx_lookup_notif_ver(sc, IWX_REGULATORY_AND_NVM_GROUP,
        IWX_NVM_GET_INFO) == 5;
    int valid_mac_addr;
    size_t resp_len = v5 ? sizeof(*rsp) + (IWX_NUM_CHANNELS_V5 - IWX_NUM_CHANNELS) *
        sizeof(rsp->regulatory.channel_profile[0]) : (v4 ? sizeof(*rsp) : sizeof(*rsp_v3));

    
    hcmd.resp_pkt_len = sizeof(struct iwx_rx_packet) + resp_len;
    err = iwx_send_cmd(sc, &hcmd);
    if (err)
        return err;

    size_t actual_resp_len = iwx_rx_packet_payload_len(hcmd.resp_pkt);
    
    if (actual_resp_len != resp_len) {
        err = EIO;
        goto out;
    }
    
    memset(nvm, 0, sizeof(*nvm));
    
    err = iwx_set_mac_addr_from_csr(sc, nvm);
    if (err)
        goto out;
    valid_mac_addr = iwx_is_valid_mac_addr(nvm->hw_addr);
    if (!valid_mac_addr) {
        XYLog("%s: no valid mac address was found\n", DEVNAME(sc));
        err = EINVAL;
        goto out;
    }
    
    rsp = (struct iwx_nvm_get_info_rsp *)hcmd.resp_pkt->data;
    
    /* Initialize general data */
    nvm->nvm_version = le16toh(rsp->general.nvm_version);
    nvm->n_hw_addrs = rsp->general.n_hw_addrs;
    
    /* Initialize MAC sku data */
    mac_flags = le32toh(rsp->mac_sku.mac_sku_flags);
    nvm->sku_cap_11ac_enable =
    !!(mac_flags & IWX_NVM_MAC_SKU_FLAGS_802_11AC_ENABLED);
    nvm->sku_cap_11n_enable =
    !!(mac_flags & IWX_NVM_MAC_SKU_FLAGS_802_11N_ENABLED);
    nvm->sku_cap_11ax_enable =
    !!(mac_flags & IWX_NVM_MAC_SKU_FLAGS_802_11AX_ENABLED);
    nvm->sku_cap_band_24GHz_enable =
    !!(mac_flags & IWX_NVM_MAC_SKU_FLAGS_BAND_2_4_ENABLED);
    nvm->sku_cap_band_52GHz_enable =
    !!(mac_flags & IWX_NVM_MAC_SKU_FLAGS_BAND_5_2_ENABLED);
    nvm->sku_cap_mimo_disable =
    !!(mac_flags & IWX_NVM_MAC_SKU_FLAGS_MIMO_DISABLED);

    {
        OSNumber *nvmNumber;
#define IWX_PUBLISH_NVM_NUMBER(key, value)                      \
        do {                                                    \
            nvmNumber = OSNumber::withNumber((uint64_t)(value), 32); \
            if (nvmNumber != NULL) {                            \
                sc->sc_pcitag->setProperty(key, nvmNumber);     \
                nvmNumber->release();                           \
            }                                                   \
        } while (0)
        IWX_PUBLISH_NVM_NUMBER("AirportItlwm-NVMVersion", nvm->nvm_version);
        IWX_PUBLISH_NVM_NUMBER("AirportItlwm-MACSKUFlags", mac_flags);
#undef IWX_PUBLISH_NVM_NUMBER
    }

    /* Initialize PHY sku data */
    nvm->valid_tx_ant = (uint8_t)le32toh(rsp->phy_sku.tx_chains);
    nvm->valid_rx_ant = (uint8_t)le32toh(rsp->phy_sku.rx_chains);
    
    if (le32toh(rsp->regulatory.lar_enabled) &&
        isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_LAR_SUPPORT)) {
        nvm->lar_enabled = 1;
    }
    
    if (v4) {
        iwx_init_channel_map(sc, NULL,
                             rsp->regulatory.channel_profile,
                             v5 ? IWX_NUM_CHANNELS_V5 : IWX_NUM_CHANNELS, "nvm");
    } else {
        rsp_v3 = (struct iwx_nvm_get_info_rsp_v3 *)rsp;
        iwx_init_channel_map(sc, rsp_v3->regulatory.channel_profile,
                             NULL, IWX_NUM_CHANNELS_V1, "nvm");
    }
out:
    iwx_free_resp(sc, &hcmd);
    return err;
}

int ItlIwx::
iwx_wait_notification(struct iwx_softc *sc, int *value, int bits, uint32_t milliseconds)
{
    int generation = sc->sc_generation;
    AbsoluteTime deadline;
    clock_interval_to_deadline(milliseconds, kMillisecondScale,
        reinterpret_cast<uint64_t *>(&deadline));
    while (generation == sc->sc_generation && (*value & bits) != bits) {
        int result = getMainCommandGate()->commandSleep(value, deadline, THREAD_UNINT);
        if (generation != sc->sc_generation)
            return ENXIO;
        if (result != THREAD_AWAKENED && (*value & bits) != bits)
            return (result == THREAD_TIMED_OUT) ? EWOULDBLOCK : EINTR;
    }
    return generation == sc->sc_generation ? 0 : ENXIO;
}

int ItlIwx::
iwx_load_firmware(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_fw_sects *fws;
    int err;

    sc->sc_uc.uc_intr = 0;
    sc->sc_uc.uc_ok = 0;
    
    fws = &sc->sc_fw.fw_sects[IWX_UCODE_TYPE_REGULAR];
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89LoadFwStage", "context-info-init");
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        err = iwx_ctxt_info_gen3_init(sc, fws);
    else
        err = iwx_ctxt_info_init(sc, fws);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89LoadFwError", err, 32);
    if (err) {
        XYLog("%s: could not init context info\n", DEVNAME(sc));
        return err;
    }

    sc->sc_pcitag->setProperty("AirportItlwm-Fw89LoadFwStage", "wait-ucode");
    err = iwx_wait_notification(sc, &sc->sc_uc.uc_intr, 1, 2000);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89LoadFwError", err, 32);
    if (err == ENXIO)
        return err;
    if (!err && !sc->sc_uc.uc_ok)
        err = EIO;
    if (err || !sc->sc_uc.uc_ok) {
#ifdef AIRPORT_VTD
        sc->sc_dmat->deferRecycling();
#endif
        if (iwx_nic_lock(sc)) {
            XYLog("SecBoot CPU1 Status: 0x%x, CPU2 Status: 0x%x\n",
                  iwx_read_umac_prph(sc, IWX_UMAG_SB_CPU_1_STATUS),
                  iwx_read_umac_prph(sc, IWX_UMAG_SB_CPU_2_STATUS));
            XYLog("UMAC PC: 0x%x\n",
                  iwx_read_umac_prph(sc,
                                     IWX_UREG_UMAC_CURRENT_PC));
            XYLog("LMAC PC: 0x%x\n",
                  iwx_read_umac_prph(sc,
                                     IWX_UREG_LMAC1_CURRENT_PC));
            iwx_nic_unlock(sc);
        }
        iwx_ctxt_info_free_paging(sc);
        XYLog("%s: could not load firmware\n", DEVNAME(sc));
    }
    
    iwx_ctxt_info_free_fw_img(sc);
    
    iwx_dma_contig_free(&sc->iml_dma);
    
    if (err)
        return err;
    
    XYLog("%s: load firmware ok\n", DEVNAME(sc));
    
    return err;
}

int ItlIwx::
iwx_start_fw(struct iwx_softc *sc)
{
    
    XYLog("%s\n", __FUNCTION__);
    int err;
    
    err = iwx_prepare_card_hw(sc);
    if (err) {
        XYLog("%s: could not initialize hardware\n", DEVNAME(sc));
        return err;
    }
    
    iwx_enable_rfkill_int(sc);
    
    IWX_WRITE(sc, IWX_CSR_INT, 0xFFFFFFFF);
    
    iwx_disable_interrupts(sc);
    
    /* make sure rfkill handshake bits are cleared */
    IWX_WRITE(sc, IWX_CSR_UCODE_DRV_GP1_CLR, IWX_CSR_UCODE_SW_BIT_RFKILL);
    IWX_WRITE(sc, IWX_CSR_UCODE_DRV_GP1_CLR,
              IWX_CSR_UCODE_DRV_GP1_BIT_CMD_BLOCKED);
    
    /* clear (again), then enable firwmare load interrupt */
    IWX_WRITE(sc, IWX_CSR_INT, ~0);
    
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StartFwStage", "nic-init");
    err = iwx_nic_init(sc);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StartFwError", err, 32);
    if (err) {
        XYLog("%s: unable to init nic\n", DEVNAME(sc));
        return err;
    }

    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StartFwStage", "load-firmware");
    err = iwx_load_firmware(sc);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StartFwError", err, 32);
    return err;
}

int ItlIwx::
iwx_send_tx_ant_cfg(struct iwx_softc *sc, uint8_t valid_tx_ant)
{
    struct iwx_tx_ant_cfg_cmd tx_ant_cmd = {
        .valid = htole32(valid_tx_ant),
    };
    
    XYLog("%s select valid tx ant: %u\n", __FUNCTION__, valid_tx_ant);
    return iwx_send_cmd_pdu(sc, IWX_TX_ANT_CONFIGURATION_CMD,
                            0, sizeof(tx_ant_cmd), &tx_ant_cmd);
}

int ItlIwx::
iwx_send_phy_cfg_cmd(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_phy_cfg_cmd_v3 phy_cfg_cmd;
    uint8_t cmdver;
    
    phy_cfg_cmd.phy_cfg = htole32(sc->sc_fw_phy_config);
    phy_cfg_cmd.calib_control.event_trigger =
    sc->sc_default_calib[IWX_UCODE_TYPE_REGULAR].event_trigger;
    phy_cfg_cmd.calib_control.flow_trigger =
    sc->sc_default_calib[IWX_UCODE_TYPE_REGULAR].flow_trigger;
    
    cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_PHY_CONFIGURATION_CMD);
    
    return iwx_send_cmd_pdu(sc, IWX_PHY_CONFIGURATION_CMD, 0,
                            (cmdver == 3) ? sizeof(struct iwx_phy_cfg_cmd_v3) :
                            sizeof(struct iwx_phy_cfg_cmd_v1), &phy_cfg_cmd);
}

int ItlIwx::
iwx_send_dqa_cmd(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_dqa_enable_cmd dqa_cmd = {
        .cmd_queue = htole32(IWX_DQA_CMD_QUEUE),
    };
    uint32_t cmd_id;
    
    cmd_id = iwx_cmd_id(IWX_DQA_ENABLE_CMD, IWX_DATA_PATH_GROUP, 0);
    return iwx_send_cmd_pdu(sc, cmd_id, 0, sizeof(dqa_cmd), &dqa_cmd);
}

int ItlIwx::
iwx_load_ucode_wait_alive(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    int err;
    
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89AliveStage", "read-firmware");
    err = iwx_read_firmware(sc);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89AliveError", err, 32);
    if (err)
        return err;

    sc->sc_pcitag->setProperty("AirportItlwm-Fw89AliveStage", "start-fw");
    err = iwx_start_fw(sc);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89AliveError", err, 32);
    if (err)
        return err;

    sc->sc_pcitag->setProperty("AirportItlwm-Fw89AliveStage", "load-pnvm");
    err = iwx_load_pnvm(sc);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89AliveError", err, 32);
    if (err)
        return err;

    sc->sc_pcitag->setProperty("AirportItlwm-Fw89AliveStage", "post-alive");
    iwx_post_alive(sc);
    
    return 0;
}

int ItlIwx::
iwx_run_init_mvm_ucode(struct iwx_softc *sc, int readnvm)
{
    XYLog("%s\n", __FUNCTION__);
    const int wait_flags = IWX_INIT_COMPLETE;
    struct iwx_nvm_access_complete_cmd nvm_complete = {};
    struct iwx_init_extended_cfg_cmd init_cfg = {
        .init_flags = htole32(IWX_INIT_NVM),
    };
    int err;

    if ((sc->sc_flags & IWX_FLAG_RFKILL) && !readnvm) {
        XYLog("%s: radio is disabled by hardware switch\n",
            DEVNAME(sc));
        return EPERM;
    }

    sc->sc_init_complete = 0;
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89Stage", "load-ucode-wait-alive");
    err = iwx_load_ucode_wait_alive(sc);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StageError", err, 32);
    if (err) {
        XYLog("%s: failed to load init firmware\n", DEVNAME(sc));
        return err;
    }
    
    if (sc->sc_tx_with_siso_diversity)
        init_cfg.init_flags |= htole32(IWX_INIT_PHY);

    /*
     * API 89 firmware (ty-a0-gf-a0-89 / ma-a0-gf-a0-89, core86) only implements
     * the MLD command set; the umac path this driver carries is written for
     * API 68. OpenBSD runs the same image on MA hardware with its MLD code.
     */
    if (sc->sc_fw_api == 89 && sc->sc_device_family < IWX_DEVICE_FAMILY_BZ &&
        !isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT)) {
        XYLogE("%s: firmware API 89 does not offer the MLD API\n", DEVNAME(sc));
        return ENOTSUP;
    }
    /* API89 firmware drops the legacy station API, so AX210 must use MLD too. */
    sc->sc_use_mld_api =
        (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ || sc->sc_fw_api == 89) &&
        isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT);
    sc->sc_pcitag->setProperty("AirportItlwm-FirmwareAPI", sc->sc_fw_api, 32);
    /* Ported from the Eric tree: MLD devices re-program the station once the
     * 4-way handshake settles MFP; legacy devices have no such hook. */
    sc->sc_ic.ic_authorize_sta = sc->sc_use_mld_api ? iwx_mld_authorize_sta : NULL;
#ifdef AIRPORT_VTD
    sc->sc_ic.ic_defer_eapol_key_input = sc->sc_use_mld_api ?
        iwx_defer_eapol_key_input : NULL;
#endif
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ && !sc->sc_use_mld_api) {
        XYLog("BE200 firmware does not advertise the required MLD API\n");
        return ENOTSUP;
    }

    if (sc->sc_use_mld_api) {
        struct ieee80211com *ic = &sc->sc_ic;
        int sec_key_ver = iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP,
            IWX_MLD_SEC_KEY_CMD);
        // Firmware command versions are available only after the ALIVE load.
        ic->ic_mld_gmac = sc->sc_use_mld_api && sec_key_ver == 1;
        ic->ic_beacon_prot = ic->ic_mld_gmac &&
            isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_BIGTK_SUPPORT);
        if (ic->ic_mld_gmac)
            ic->ic_caps |= IEEE80211_C_MFP;
        else
            ic->ic_caps &= ~IEEE80211_C_MFP;

        /* Probe: dump the looked-up command versions for the association
         * critical commands so an UNKNOWN(99) fallback is visible without
         * reading kernel logs. */
        {
            char vtab[384];
            int n = snprintf(vtab, sizeof(vtab),
                "mac_cfg=%u link_cfg=%u sta_cfg=%u sec_key=%u pm_table=%u "
                "add_sta=%u rx_baid=%u scd_q=%u",
                iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP, IWX_MLD_MAC_CONFIG_CMD),
                iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP, IWX_MLD_LINK_CONFIG_CMD),
                iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP, IWX_MLD_STA_CONFIG_CMD),
                sec_key_ver,
                iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP, IWX_MAC_PM_POWER_TABLE),
                iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_ADD_STA),
                iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP, IWX_MLD_RX_BAID_CONFIG_CMD),
                iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP, IWX_MLD_SCD_QUEUE_CONFIG_CMD));
            if (n > 0) {
                OSString *vs = OSString::withCString(vtab);
                if (vs != NULL) {
                    sc->sc_pcitag->setProperty("AirportItlwm-CmdVerTable", vs);
                    vs->release();
                }
            }
        }
    }

    /*
     * Send init config command to mark that we are sending NVM
     * access commands
     */
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89Stage", "init-extended-cfg");
    err = iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_SYSTEM_GROUP,
                                           IWX_INIT_EXTENDED_CFG_CMD), IWX_CMD_SEND_IN_RFKILL, sizeof(init_cfg), &init_cfg);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StageError", err, 32);
    if (err)
        return err;

    sc->sc_pcitag->setProperty("AirportItlwm-Fw89Stage", "nvm-access-complete");
    err = iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_REGULATORY_AND_NVM_GROUP,
                                           IWX_NVM_ACCESS_COMPLETE), IWX_CMD_SEND_IN_RFKILL, sizeof(nvm_complete), &nvm_complete);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StageError", err, 32);
    if (err)
        return err;

    /* INIT_COMPLETE can arrive before NVM_ACCESS_COMPLETE is acknowledged. */
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89Stage", "wait-init-complete");
    err = iwx_wait_notification(sc, &sc->sc_init_complete, wait_flags, 2000);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StageError", err, 32);
    if (err)
        return err;

    if (readnvm) {
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89Stage", "read-nvm");
        err = iwx_nvm_get(sc);
        sc->sc_pcitag->setProperty("AirportItlwm-Fw89StageError", err, 32);
        if (err) {
            XYLog("%s: failed to read nvm\n", DEVNAME(sc));
            return err;
        }
        if (IEEE80211_ADDR_EQ(etheranyaddr, sc->sc_ic.ic_myaddr))
            IEEE80211_ADDR_COPY(sc->sc_ic.ic_myaddr,
                sc->sc_nvm.hw_addr);
        
    }
    return 0;
}

int ItlIwx::
iwx_config_ltr(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_ltr_config_cmd cmd = {
        .flags = htole32(IWX_LTR_CFG_FLAG_FEATURE_ENABLE),
    };
    
    if (!sc->sc_ltr_enabled)
        return 0;
    
    return iwx_send_cmd_pdu(sc, IWX_LTR_CONFIG, 0, sizeof(cmd), &cmd);
}

void ItlIwx::
iwx_update_rx_desc(struct iwx_softc *sc, struct iwx_rx_ring *ring, int idx)
{
    struct iwx_rx_data *data = &ring->data[idx];
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
        struct iwx_rx_transfer_desc *bd = (struct iwx_rx_transfer_desc *)ring->desc;
        
        bd[idx].addr = htole64(data->map->dm_segs[0].location);
        bd[idx].rbid = htole16(idx & 0x0fff);
    } else
        ((uint64_t *)ring->desc)[idx] =
        htole64(data->map->dm_segs[0].location | (idx & 0x0fff));
    //    bus_dmamap_sync(sc->sc_dmat, ring->free_desc_dma.map,
    //        idx * sizeof(uint64_t), sizeof(uint64_t),
    //        BUS_DMASYNC_PREWRITE);
}

int ItlIwx::
iwx_rx_addbuf(struct iwx_softc *sc, int size, int idx)
{
    struct iwx_rx_ring *ring = &sc->rxq;
    struct iwx_rx_data *data = &ring->data[idx];
    mbuf_t m;
    int fatal = 0;
    
    m = getController()->allocatePacket(size);
    
    //    m = m_gethdr(M_DONTWAIT, MT_DATA);
    //    if (m == NULL)
    //        return ENOBUFS;
    //
    //    if (size <= MCLBYTES) {
    //        MCLGET(m, M_DONTWAIT);
    //    } else {
    //        MCLGETI(m, M_DONTWAIT, NULL, IWX_RBUF_SIZE);
    //    }
    //    if ((m->m_flags & M_EXT) == 0) {
    //        m_freem(m);
    //        return ENOBUFS;
    //    }
    //
    //    if (data->m != NULL) {
    //        bus_dmamap_unload(sc->sc_dmat, data->map);
    //        fatal = 1;
    //    }
    //
    //    m->m_len = m->m_pkthdr.len = m->m_ext.ext_size;
    //    err = bus_dmamap_load_mbuf(sc->sc_dmat, data->map, m,
    //        BUS_DMA_READ|BUS_DMA_NOWAIT);
    if (m == NULL) {
        XYLog("could not allocate RX mbuf\n");
        return ENOMEM;
    }
    data->map->dm_nsegs = bus_dmamap_packet(data->map, m, &data->map->dm_segs[0], 1, true);
    if (data->map->dm_nsegs == 0) {
        /* XXX */
        if (fatal)
            panic("%s: could not load RX mbuf", DEVNAME(sc));
        mbuf_freem(m);
        return ENOMEM;
    }
    data->m = m;
    //    bus_dmamap_sync(sc->sc_dmat, data->map, 0, size, BUS_DMASYNC_PREREAD);
    
    /* Update RX descriptor. */
    iwx_update_rx_desc(sc, ring, idx);
    
    return 0;
}

int ItlIwx::
iwx_rxmq_get_signal_strength(struct iwx_softc *sc,
                             struct iwx_rx_mpdu_desc *desc)
{
    int energy_a, energy_b;
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
        energy_a = desc->v3.energy_a;
        energy_b = desc->v3.energy_b;
    } else {
        energy_a = desc->v1.energy_a;
        energy_b = desc->v1.energy_b;
    }
    energy_a = energy_a ? -energy_a : -256;
    energy_b = energy_b ? -energy_b : -256;
    return MAX(energy_a, energy_b);
}

void ItlIwx::
iwx_rx_rx_phy_cmd(struct iwx_softc *sc, struct iwx_rx_packet *pkt,
                  struct iwx_rx_data *data)
{
    struct iwx_rx_phy_info *phy_info = (struct iwx_rx_phy_info *)pkt->data;
    
    //    bus_dmamap_sync(sc->sc_dmat, data->map, sizeof(*pkt),
    //        sizeof(*phy_info), BUS_DMASYNC_POSTREAD);
    
    memcpy(&sc->sc_last_phy_info, phy_info, sizeof(sc->sc_last_phy_info));
}

/*
 * Retrieve the average noise (in dBm) among receivers.
 */
int ItlIwx::
iwx_get_noise(const uint8_t *beacon_silence_rssi)
{
    int i, total, nbant, noise;
    
    total = nbant = noise = 0;
    for (i = 0; i < 3; i++) {
        noise = letoh32(beacon_silence_rssi[i]) & 0xff;
        if (noise) {
            total += noise;
            nbant++;
        }
    }
    
    /* There should be at least one antenna but check anyway. */
    return (nbant == 0) ? -127 : (total / nbant) - 107;
}

int ItlIwx::
iwx_ccmp_decap(struct iwx_softc *sc, mbuf_t m, struct ieee80211_node *ni,
    struct ieee80211_rxinfo *rxi)
{
   struct ieee80211com *ic = &sc->sc_ic;
   struct ieee80211_key *k;
   uint64_t pn, *prsc;

   /* find key for decryption */
   k = ieee80211_get_rxkey(ic, m, ni);
   if (k == NULL || k->k_cipher != IEEE80211_CIPHER_CCMP)
       return 1;

   if (ieee80211_ccmp_get_pn(&pn, &prsc, m, k) != 0)
       return 1;
    if (rxi->rxi_flags & IEEE80211_RXI_HWDEC_SAME_PN) {
        if (pn < *prsc) {
            ic->ic_stats.is_ccmp_replays++;
            return 1;
        }
    } else if (pn <= *prsc) {
       ic->ic_stats.is_ccmp_replays++;
       return 1;
   }
   /* Last seen packet number is updated in ieee80211_inputm(). */

   /*
    * Some firmware versions strip the MIC, and some don't. It is not
    * clear which of the capability flags could tell us what to expect.
    * For now, keep things simple and just leave the MIC in place if
    * it is present.
    *
    * The IV will be stripped by ieee80211_inputm().
    */
   return 0;
}

/* Called after MMIE selection and hardware MIC validation. */
static int
iwx_check_mgmt_replay(struct iwx_softc *sc, mbuf_t m, struct ieee80211_key *key)
{
    const uint8_t *mmie = (const uint8_t *)mbuf_data(m) + mbuf_len(m) -
        ieee80211_cipher_mmie_len(key->k_cipher);
    uint64_t ipn = LE_READ_6(mmie + 4);
    if (ipn <= key->k_mgmt_rsc) {
        sc->sc_ic.ic_stats.is_cmac_replays++;
        return 1;
    }
    key->k_mgmt_rsc = ipn;
    return 0;
}

int ItlIwx::
iwx_rx_hwdecrypt(struct iwx_softc *sc, mbuf_t m, uint32_t rx_pkt_status,
                 struct ieee80211_rxinfo *rxi)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct _ifnet *ifp = IC2IFP(ic);
    struct ieee80211_frame *wh;
    struct ieee80211_node *ni;
    struct ieee80211_key *key;
    int ret = 0;
    uint8_t type, subtype;
    
    wh = mtod(m, struct ieee80211_frame *);
    
    type = wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
    if (type == IEEE80211_FC0_TYPE_CTL)
        return 0;
    
    subtype = wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK;
    if (ieee80211_has_qos(wh) && (subtype & IEEE80211_FC0_SUBTYPE_NODATA))
        return 0;
    
    ni = ieee80211_find_rxnode(ic, wh);
    struct ieee80211_node *security_ni = ieee80211_mld_primary_node(ic, ni);
    if (type == IEEE80211_FC0_TYPE_MGT &&
        subtype == IEEE80211_FC0_SUBTYPE_BEACON &&
        (security_ni->ni_flags & IEEE80211_NODE_BEACON_PROT)) {
        key = ieee80211_get_rxkey(ic, m, ni);
        if (key != NULL) {
            if (!(key->k_flags & IEEE80211_KEY_BIGTK) ||
                key->k_len != ieee80211_cipher_keylen(key->k_cipher) ||
                (rx_pkt_status & IWX_RX_MPDU_RES_STATUS_SEC_ENC_MSK) ==
                    IWX_RX_MPDU_RES_STATUS_SEC_NO_ENC ||
                (rx_pkt_status & IWX_RX_MPDU_RES_STATUS_SEC_ENC_MSK) ==
                    IWX_RX_MPDU_RES_STATUS_SEC_ENC_ERR ||
                !(rx_pkt_status & IWX_RX_MPDU_RES_STATUS_KEY_VALID) ||
                !(rx_pkt_status & IWX_RX_MPDU_RES_STATUS_KEY_PARAM_OK) ||
                !(rx_pkt_status & IWX_RX_MPDU_RES_STATUS_MIC_OK) ||
                (rx_pkt_status & IWX_RX_MPDU_RES_STATUS_MNG_FRAME_REPLAY_ERR)) {
                ret = 1;
                goto out;
            }
            if (iwx_check_mgmt_replay(sc, m, key)) {
                ret = 1;
                goto out;
            }
            rxi->rxi_flags |= IEEE80211_RXI_HWDEC;
        }
    }
    if (type == IEEE80211_FC0_TYPE_MGT &&
        IEEE80211_IS_MULTICAST(wh->i_addr1) &&
        !(wh->i_fc[1] & IEEE80211_FC1_PROTECTED) &&
        (security_ni->ni_flags & IEEE80211_NODE_MFP) &&
        (security_ni->ni_flags & IEEE80211_NODE_RXMGMTPROT) &&
        (subtype == IEEE80211_FC0_SUBTYPE_DISASSOC ||
         subtype == IEEE80211_FC0_SUBTYPE_DEAUTH ||
         subtype == IEEE80211_FC0_SUBTYPE_ACTION) &&
        (security_ni->ni_rsngroupmgmtcipher == IEEE80211_CIPHER_BIP_GMAC_128 ||
         security_ni->ni_rsngroupmgmtcipher == IEEE80211_CIPHER_BIP_GMAC_256)) {
        key = ieee80211_get_rxkey(ic, m, ni);
        if (key == NULL || !(key->k_flags & IEEE80211_KEY_IGTK) ||
            key->k_cipher != security_ni->ni_rsngroupmgmtcipher ||
            key->k_len != ieee80211_cipher_keylen(key->k_cipher) ||
            (rx_pkt_status & IWX_RX_MPDU_RES_STATUS_SEC_ENC_MSK) ==
                IWX_RX_MPDU_RES_STATUS_SEC_NO_ENC ||
            (rx_pkt_status & IWX_RX_MPDU_RES_STATUS_SEC_ENC_MSK) ==
                IWX_RX_MPDU_RES_STATUS_SEC_ENC_ERR ||
            !(rx_pkt_status & IWX_RX_MPDU_RES_STATUS_KEY_VALID) ||
            !(rx_pkt_status & IWX_RX_MPDU_RES_STATUS_KEY_PARAM_OK) ||
            !(rx_pkt_status & IWX_RX_MPDU_RES_STATUS_MIC_OK) ||
            (rx_pkt_status & IWX_RX_MPDU_RES_STATUS_MNG_FRAME_REPLAY_ERR)) {
            ret = 1;
            goto out;
        }
        if (iwx_check_mgmt_replay(sc, m, key)) {
            ret = 1;
            goto out;
        }
        rxi->rxi_flags |= IEEE80211_RXI_HWDEC;
    }
    /* Handle hardware decryption. */
    if (((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) != IEEE80211_FC0_TYPE_CTL)
        && (wh->i_fc[1] & IEEE80211_FC1_PROTECTED) &&
        (security_ni->ni_flags & IEEE80211_NODE_RXPROT) &&
        ((!IEEE80211_IS_MULTICAST(wh->i_addr1) &&
          security_ni->ni_rsncipher == IEEE80211_CIPHER_CCMP) ||
         (IEEE80211_IS_MULTICAST(wh->i_addr1) &&
          security_ni->ni_rsngroupcipher == IEEE80211_CIPHER_CCMP))) {
        if ((rx_pkt_status & IWX_RX_MPDU_RES_STATUS_SEC_ENC_MSK) !=
            IWX_RX_MPDU_RES_STATUS_SEC_CCM_ENC) {
            ic->ic_stats.is_ccmp_dec_errs++;
            ret = 1;
            goto out;
        }
        /* Check whether decryption was successful or not. */
        if ((rx_pkt_status &
             (IWX_RX_MPDU_RES_STATUS_DEC_DONE |
              IWX_RX_MPDU_RES_STATUS_MIC_OK)) !=
            (IWX_RX_MPDU_RES_STATUS_DEC_DONE |
             IWX_RX_MPDU_RES_STATUS_MIC_OK)) {
            ic->ic_stats.is_ccmp_dec_errs++;
            ret = 1;
            goto out;
        }
        rxi->rxi_flags |= IEEE80211_RXI_HWDEC;
    }
out:
    if (ret)
        ifp->netStat->inputErrors++;
    ieee80211_release_node(ic, ni);
    return ret;
}

void ItlIwx::
iwx_rx_frame(struct iwx_softc *sc, mbuf_t m, int chanidx,
             uint32_t rx_pkt_status, int is_shortpre, int rate_n_flags,
             uint32_t device_timestamp, struct ieee80211_rxinfo *rxi,
             struct mbuf_list *ml)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_frame *wh;
    struct ieee80211_node *ni;
    struct _ifnet *ifp = IC2IFP(ic);
    
    if (chanidx < 0 || chanidx >= nitems(ic->ic_channels))
        chanidx = ieee80211_chan2ieee(ic, ic->ic_ibss_chan);
    
    wh = mtod(m, struct ieee80211_frame *);
    ni = ieee80211_find_rxnode(ic, wh);
    if ((rxi->rxi_flags & IEEE80211_RXI_HWDEC) &&
        (wh->i_fc[1] & IEEE80211_FC1_PROTECTED) &&
        iwx_ccmp_decap(sc, m, ni, rxi) != 0) {
        ifp->netStat->inputErrors++;
        mbuf_freem(m);
        ieee80211_release_node(ic, ni);
        return;
    }
    
#if NBPFILTER > 0
    if (sc->sc_drvbpf != NULL) {
        struct iwx_rx_radiotap_header *tap = &sc->sc_rxtap;
        uint16_t chan_flags;
        
        tap->wr_flags = 0;
        if (is_shortpre)
            tap->wr_flags |= IEEE80211_RADIOTAP_F_SHORTPRE;
        tap->wr_chan_freq =
        htole16(ic->ic_channels[chanidx].ic_freq);
        chan_flags = ic->ic_channels[chanidx].ic_flags;
        if (ic->ic_curmode != IEEE80211_MODE_11N)
            chan_flags &= ~IEEE80211_CHAN_HT;
        tap->wr_chan_flags = htole16(chan_flags);
        tap->wr_dbm_antsignal = (int8_t)rxi->rxi_rssi;
        tap->wr_dbm_antnoise = (int8_t)sc->sc_noise;
        tap->wr_tsft = device_timestamp;
        if (rate_n_flags & IWX_RATE_MCS_HT_MSK) {
            uint8_t mcs = (rate_n_flags &
                           (IWX_RATE_HT_MCS_RATE_CODE_MSK |
                            IWX_RATE_HT_MCS_NSS_MSK));
            tap->wr_rate = (0x80 | mcs);
        } else {
            uint8_t rate = (rate_n_flags &
                            IWX_RATE_LEGACY_RATE_MSK);
            switch (rate) {
                    /* CCK rates. */
                case  10: tap->wr_rate =   2; break;
                case  20: tap->wr_rate =   4; break;
                case  55: tap->wr_rate =  11; break;
                case 110: tap->wr_rate =  22; break;
                    /* OFDM rates. */
                case 0xd: tap->wr_rate =  12; break;
                case 0xf: tap->wr_rate =  18; break;
                case 0x5: tap->wr_rate =  24; break;
                case 0x7: tap->wr_rate =  36; break;
                case 0x9: tap->wr_rate =  48; break;
                case 0xb: tap->wr_rate =  72; break;
                case 0x1: tap->wr_rate =  96; break;
                case 0x3: tap->wr_rate = 108; break;
                    /* Unknown rate: should not happen. */
                default:  tap->wr_rate =   0;
            }
        }
        
        bpf_mtap_hdr(sc->sc_drvbpf, tap, sc->sc_rxtap_len,
                     m, BPF_DIRECTION_IN);
    }
#endif
    ieee80211_inputm(IC2IFP(ic), m, ni, rxi, ml);
    ieee80211_release_node(ic, ni);
}

void ItlIwx::
iwx_flip_address(uint8_t *addr)
{
    int i;
    uint8_t mac_addr[ETHER_ADDR_LEN];

    for (i = 0; i < ETHER_ADDR_LEN; i++)
        mac_addr[i] = addr[ETHER_ADDR_LEN - i - 1];
    IEEE80211_ADDR_COPY(addr, mac_addr);
}

/*
 * Drop duplicate 802.11 retransmissions
 * (IEEE 802.11-2012: 9.3.2.10 "Duplicate detection and recovery")
 * and handle pseudo-duplicate frames which result from deaggregation
 * of A-MSDU frames in hardware.
 */
int ItlIwx::
iwx_detect_duplicate(struct iwx_softc *sc, mbuf_t m,
    struct iwx_rx_mpdu_desc *desc, struct ieee80211_rxinfo *rxi)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    struct iwx_rxq_dup_data *dup_data = &in->dup_data;
    uint8_t tid = IWX_MAX_TID_COUNT, subframe_idx;
    struct ieee80211_frame *wh = mtod(m, struct ieee80211_frame *);
    uint8_t type = wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
    uint8_t subtype = wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK;
    int hasqos = ieee80211_has_qos(wh);
    uint16_t seq;

    if (type == IEEE80211_FC0_TYPE_CTL ||
        (hasqos && (subtype & IEEE80211_FC0_SUBTYPE_NODATA)) ||
        IEEE80211_IS_MULTICAST(wh->i_addr1))
        return 0;

    if (hasqos) {
        tid = (ieee80211_get_qos(wh) & IEEE80211_QOS_TID);
        if (tid > IWX_MAX_TID_COUNT)
            tid = IWX_MAX_TID_COUNT;
    }

    /* If this wasn't a part of an A-MSDU the sub-frame index will be 0 */
    subframe_idx = desc->amsdu_info &
        IWX_RX_MPDU_AMSDU_SUBFRAME_IDX_MASK;

    seq = letoh16(*(u_int16_t *)wh->i_seq) >> IEEE80211_SEQ_SEQ_SHIFT;
    if ((wh->i_fc[1] & IEEE80211_FC1_RETRY) &&
        dup_data->last_seq[tid] == seq &&
        dup_data->last_sub_frame[tid] >= subframe_idx) {
        ic->ic_stats.is_rx_dup++;
        return 1;
    }

    /*
     * Allow the same frame sequence number for all A-MSDU subframes
     * following the first subframe.
     * Otherwise these subframes would be discarded as replays.
     */
    if (dup_data->last_seq[tid] == seq &&
        subframe_idx > dup_data->last_sub_frame[tid] &&
        (desc->mac_flags2 & IWX_RX_MPDU_MFLG2_AMSDU)) {
        rxi->rxi_flags |= IEEE80211_RXI_SAME_SEQ;
    }

    dup_data->last_seq[tid] = seq;
    dup_data->last_sub_frame[tid] = subframe_idx;

    return 0;
}

/*
 * Returns true if sn2 - buffer_size < sn1 < sn2.
 * To be used only in order to compare reorder buffer head with NSSN.
 * We fully trust NSSN unless it is behind us due to reorder timeout.
 * Reorder timeout can only bring us up to buffer_size SNs ahead of NSSN.
 */
int ItlIwx::
iwx_is_sn_less(uint16_t sn1, uint16_t sn2, uint16_t buffer_size)
{
    return SEQ_LT(sn1, sn2) && !SEQ_LT(sn1, sn2 - buffer_size);
}

void ItlIwx::
iwx_release_frames(struct iwx_softc *sc, struct ieee80211_node *ni,
    struct iwx_rxba_data *rxba, struct iwx_reorder_buffer *reorder_buf,
    uint16_t nssn, struct mbuf_list *ml)
{
    struct iwx_reorder_buf_entry *entries = &rxba->entries[0];
    uint16_t ssn = reorder_buf->head_sn;
    const int generation = sc->sc_generation;
    const uint8_t baid = rxba->baid;

    /* ignore nssn smaller than head sn - this can happen due to timeout */
    if (iwx_is_sn_less(nssn, ssn, reorder_buf->buf_size))
        goto set_timer;

    while (iwx_is_sn_less(ssn, nssn, reorder_buf->buf_size)) {
        int index = ssn % reorder_buf->buf_size;
        mbuf_t m;
        int chanidx, is_shortpre;
        uint32_t rx_pkt_status, rate_n_flags, device_timestamp;
        struct ieee80211_rxinfo *rxi;

        /* This data is the same for all A-MSDU subframes. */
        chanidx = entries[index].chanidx;
        rx_pkt_status = entries[index].rx_pkt_status;
        is_shortpre = entries[index].is_shortpre;
        rate_n_flags = entries[index].rate_n_flags;
        device_timestamp = entries[index].device_timestamp;
        rxi = &entries[index].rxi;

        /*
         * Empty the list. Will have more than one frame for A-MSDU.
         * Empty list is valid as well since nssn indicates frames were
         * received.
         */
        while ((m = ml_dequeue(&entries[index].frames)) != NULL) {
            iwx_rx_frame(sc, m, chanidx, rx_pkt_status, is_shortpre,
                rate_n_flags, device_timestamp, rxi, ml);
            if (generation != sc->sc_generation || rxba->baid != baid ||
                reorder_buf->removed)
                return;
            reorder_buf->num_stored--;

            /*
             * Allow the same frame sequence number and CCMP PN for
             * all A-MSDU subframes following the first subframe.
             * Otherwise they would be discarded as replays.
             */
            rxi->rxi_flags |= IEEE80211_RXI_SAME_SEQ;
            rxi->rxi_flags |= IEEE80211_RXI_HWDEC_SAME_PN;
        }

        ssn = (ssn + 1) & 0xfff;
    }
    reorder_buf->head_sn = nssn;

set_timer:
    if (reorder_buf->num_stored && !reorder_buf->removed) {
        timeout_add_usec(&reorder_buf->reorder_timer,
            RX_REORDER_BUF_TIMEOUT_MQ_USEC);
    } else
        timeout_del(&reorder_buf->reorder_timer);
}

int ItlIwx::
iwx_oldsn_workaround(struct iwx_softc *sc, struct ieee80211_node *ni, int tid,
    struct iwx_reorder_buffer *buffer, uint32_t reorder_data, uint32_t gp2)
{
    struct ieee80211com *ic = &sc->sc_ic;

    if (gp2 != buffer->consec_oldsn_ampdu_gp2) {
        /* we have a new (A-)MPDU ... */

        /*
         * reset counter to 0 if we didn't have any oldsn in
         * the last A-MPDU (as detected by GP2 being identical)
         */
        if (!buffer->consec_oldsn_prev_drop)
            buffer->consec_oldsn_drops = 0;

        /* either way, update our tracking state */
        buffer->consec_oldsn_ampdu_gp2 = gp2;
    } else if (buffer->consec_oldsn_prev_drop) {
        /*
         * tracking state didn't change, and we had an old SN
         * indication before - do nothing in this case, we
         * already noted this one down and are waiting for the
         * next A-MPDU (by GP2)
         */
        return 0;
    }

    /* return unless this MPDU has old SN */
    if (!(reorder_data & IWX_RX_MPDU_REORDER_BA_OLD_SN))
        return 0;

    /* update state */
    buffer->consec_oldsn_prev_drop = 1;
    buffer->consec_oldsn_drops++;

    /* if limit is reached, send del BA and reset state */
    if (buffer->consec_oldsn_drops == IWX_AMPDU_CONSEC_DROPS_DELBA) {
        XYLog("reached %d old SN frames, stopping BA session on TID %d\n",
              IWX_AMPDU_CONSEC_DROPS_DELBA, tid);
        ieee80211_delba_request(ic, ni, IEEE80211_REASON_UNSPECIFIED,
            0, tid);
        buffer->consec_oldsn_prev_drop = 0;
        buffer->consec_oldsn_drops = 0;
        return 1;
    }

    return 0;
}

/*
 * Handle re-ordering of frames which were de-aggregated in hardware.
 * Returns 1 if the MPDU was consumed (buffered or dropped).
 * Returns 0 if the MPDU should be passed to upper layer.
 */
int ItlIwx::
iwx_rx_reorder(struct iwx_softc *sc, mbuf_t m, int chanidx,
    struct iwx_rx_mpdu_desc *desc, int is_shortpre, int rate_n_flags,
    uint32_t device_timestamp, struct ieee80211_rxinfo *rxi,
    struct mbuf_list *ml)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_frame *wh;
    struct ieee80211_node *ni;
    struct iwx_rxba_data *rxba;
    struct iwx_reorder_buffer *buffer;
    uint32_t reorder_data = le32toh(desc->reorder_data);
    int is_amsdu = (desc->mac_flags2 & IWX_RX_MPDU_MFLG2_AMSDU);
    int last_subframe =
        (desc->amsdu_info & IWX_RX_MPDU_AMSDU_LAST_SUBFRAME);
    uint8_t tid;
    uint8_t subframe_idx = (desc->amsdu_info &
        IWX_RX_MPDU_AMSDU_SUBFRAME_IDX_MASK);
    struct iwx_reorder_buf_entry *entries;
    int index;
    uint16_t nssn, sn;
    uint8_t baid, type, subtype;
    int hasqos;

    wh = mtod(m, struct ieee80211_frame *);
    hasqos = ieee80211_has_qos(wh);
    tid = hasqos ? ieee80211_get_qos(wh) & IEEE80211_QOS_TID : 0;

    type = wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
    subtype = wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK;

    /*
     * We are only interested in Block Ack requests and unicast QoS data.
     */
    if (IEEE80211_IS_MULTICAST(wh->i_addr1))
        return 0;
    if (hasqos) {
        if (subtype & IEEE80211_FC0_SUBTYPE_NODATA)
            return 0;
    } else {
        if (type != IEEE80211_FC0_TYPE_CTL ||
            subtype != IEEE80211_FC0_SUBTYPE_BAR)
            return 0;
    }

    baid = (reorder_data & IWX_RX_MPDU_REORDER_BAID_MASK) >>
    IWX_RX_MPDU_REORDER_BAID_SHIFT;
    if (baid == IWX_RX_REORDER_DATA_INVALID_BAID ||
        baid >= nitems(sc->sc_rxba_data))
        return 0;

    rxba = &sc->sc_rxba_data[baid];
    if (rxba->reorder_buf.buf_size == 0 || tid != rxba->tid ||
        rxba->sta_mask == 0)
        return 0;
    
    if (rxba->timeout != 0)
        getmicrouptime(&rxba->last_rx);

    /* Bypass A-MPDU re-ordering in net80211. */
    rxi->rxi_flags |= IEEE80211_RXI_AMPDU_DONE;

    nssn = reorder_data & IWX_RX_MPDU_REORDER_NSSN_MASK;
    sn = (reorder_data & IWX_RX_MPDU_REORDER_SN_MASK) >>
        IWX_RX_MPDU_REORDER_SN_SHIFT;

    buffer = &rxba->reorder_buf;
    entries = &rxba->entries[0];

    if (!buffer->valid) {
        if (reorder_data & IWX_RX_MPDU_REORDER_BA_OLD_SN)
            return 0;
        buffer->valid = 1;
    }

    ni = ieee80211_find_rxnode(ic, wh);
    if (type == IEEE80211_FC0_TYPE_CTL &&
        subtype == IEEE80211_FC0_SUBTYPE_BAR) {
        iwx_release_frames(sc, ni, rxba, buffer, nssn, ml);
        goto drop;
    }

    /*
     * If there was a significant jump in the nssn - adjust.
     * If the SN is smaller than the NSSN it might need to first go into
     * the reorder buffer, in which case we just release up to it and the
     * rest of the function will take care of storing it and releasing up to
     * the nssn.
     */
    if (!iwx_is_sn_less(nssn, buffer->head_sn + buffer->buf_size,
        buffer->buf_size) ||
        !SEQ_LT(sn, buffer->head_sn + buffer->buf_size)) {
        uint16_t min_sn = SEQ_LT(sn, nssn) ? sn : nssn;
        ic->ic_stats.is_ht_rx_frame_above_ba_winend++;
        iwx_release_frames(sc, ni, rxba, buffer, min_sn, ml);
    }

    if (iwx_oldsn_workaround(sc, ni, tid, buffer, reorder_data,
        device_timestamp)) {
         /* BA session will be torn down. */
        ic->ic_stats.is_ht_rx_ba_window_jump++;
        goto drop;

    }

    /* drop any outdated packets */
    if (SEQ_LT(sn, buffer->head_sn)) {
        ic->ic_stats.is_ht_rx_frame_below_ba_winstart++;
        goto drop;
    }

    /* release immediately if allowed by nssn and no stored frames */
    if (!buffer->num_stored && SEQ_LT(sn, nssn)) {
        if (iwx_is_sn_less(buffer->head_sn, nssn, buffer->buf_size) &&
           (!is_amsdu || last_subframe))
            buffer->head_sn = nssn;
        ieee80211_release_node(ic, ni);
        return 0;
    }

    /*
     * release immediately if there are no stored frames, and the sn is
     * equal to the head.
     * This can happen due to reorder timer, where NSSN is behind head_sn.
     * When we released everything, and we got the next frame in the
     * sequence, according to the NSSN we can't release immediately,
     * while technically there is no hole and we can move forward.
     */
    if (!buffer->num_stored && sn == buffer->head_sn) {
        if (!is_amsdu || last_subframe)
            buffer->head_sn = (buffer->head_sn + 1) & 0xfff;
        ieee80211_release_node(ic, ni);
        return 0;
    }

    index = sn % buffer->buf_size;

    /*
     * Check if we already stored this frame
     * As AMSDU is either received or not as whole, logic is simple:
     * If we have frames in that position in the buffer and the last frame
     * originated from AMSDU had a different SN then it is a retransmission.
     * If it is the same SN then if the subframe index is incrementing it
     * is the same AMSDU - otherwise it is a retransmission.
     */
    if (!ml_empty(&entries[index].frames)) {
        if (!is_amsdu) {
            ic->ic_stats.is_ht_rx_ba_no_buf++;
            goto drop;
        } else if (sn != buffer->last_amsdu ||
            buffer->last_sub_index >= subframe_idx) {
            ic->ic_stats.is_ht_rx_ba_no_buf++;
            goto drop;
        }
    } else {
        /* This data is the same for all A-MSDU subframes. */
        entries[index].chanidx = chanidx;
        entries[index].is_shortpre = is_shortpre;
        entries[index].rate_n_flags = rate_n_flags;
        entries[index].device_timestamp = device_timestamp;
        memcpy(&entries[index].rxi, rxi, sizeof(entries[index].rxi));
    }

    /* put in reorder buffer */
    ml_enqueue(&entries[index].frames, m);
    buffer->num_stored++;
    getmicrouptime(&entries[index].reorder_time);

    if (is_amsdu) {
        buffer->last_amsdu = sn;
        buffer->last_sub_index = subframe_idx;
    }

    /*
     * We cannot trust NSSN for AMSDU sub-frames that are not the last.
     * The reason is that NSSN advances on the first sub-frame, and may
     * cause the reorder buffer to advance before all the sub-frames arrive.
     * Example: reorder buffer contains SN 0 & 2, and we receive AMSDU with
     * SN 1. NSSN for first sub frame will be 3 with the result of driver
     * releasing SN 0,1, 2. When sub-frame 1 arrives - reorder buffer is
     * already ahead and it will be dropped.
     * If the last sub-frame is not on this queue - we will get frame
     * release notification with up to date NSSN.
     */
    if (!is_amsdu || last_subframe)
        iwx_release_frames(sc, ni, rxba, buffer, nssn, ml);

    ieee80211_release_node(ic, ni);
    return 1;

drop:
    mbuf_freem(m);
    ieee80211_release_node(ic, ni);
    return 1;
}

static void
iwx_trace_hotspot_rx(struct iwx_softc *sc, struct iwx_rx_mpdu_desc *desc,
    size_t desc_size, size_t packet_len)
{
    if (!sc->sc_pcitag->getProperty("AirportItlwm-HotspotScanRequest"))
        return;
    const uint8_t channel = sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210 ?
        desc->v3.channel : desc->v1.channel;
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_BAND_IN_RX_DATA) &&
        ((desc->mac_phy_idx & IWX_RX_MPDU_BAND_MASK) >> IWX_RX_MPDU_BAND_POS) != IWX_PHY_BAND_5)
        return;
    const size_t length = le16toh(desc->mpdu_len);
    if (channel != 149 || length < sizeof(struct ieee80211_frame) + 2 ||
        length > packet_len - desc_size)
        return;
    auto frame = reinterpret_cast<uint8_t *>(desc) + desc_size;
    auto wh = reinterpret_cast<struct ieee80211_frame *>(frame);
    const uint8_t subtype = wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK;
    if ((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) != IEEE80211_FC0_TYPE_MGT ||
        (subtype != IEEE80211_FC0_SUBTYPE_BEACON &&
         subtype != IEEE80211_FC0_SUBTYPE_PROBE_RESP &&
         subtype != IEEE80211_FC0_SUBTYPE_DISASSOC &&
         subtype != IEEE80211_FC0_SUBTYPE_DEAUTH))
        return;
    auto records = OSDynamicCast(OSDictionary,
        sc->sc_pcitag->getProperty("AirportItlwm-HotspotRx149"));
    if (!records) {
        records = OSDictionary::withCapacity(128);
        if (!records)
            return;
        sc->sc_pcitag->setProperty("AirportItlwm-HotspotRx149", records);
        records->release();
    }
    char key[40];
    snprintf(key, sizeof(key), "%02x%02x%02x%02x%02x%02x-%02x-%04x",
        wh->i_addr3[0], wh->i_addr3[1], wh->i_addr3[2], wh->i_addr3[3],
        wh->i_addr3[4], wh->i_addr3[5], subtype, le16toh(desc->status));
    // Preserve the first frame of each BSSID/subtype/status across firmware recovery.
    if (records->getObject(key) || records->getCount() >= 128)
        return;
    auto record = OSDictionary::withCapacity(8);
    if (!record)
        return;
    auto bytes = [&](const char *name, const void *data, unsigned size) {
        auto value = OSData::withBytes(data, size);
        if (value) {
            record->setObject(name, value);
            value->release();
        }
    };
    bytes("Frame", frame, (unsigned)length);
    bytes("RxDescriptor", desc, (unsigned)desc_size);
    bytes("BSSID", wh->i_addr3, 6);
    struct timeval now;
    getmicrouptime(&now);
    char state[144];
    snprintf(state, sizeof(state), "uptime_us=%llu gen=%d channel=149 subtype=0x%x status=0x%x",
        (unsigned long long)now.tv_sec * 1000000 + now.tv_usec, sc->sc_generation, subtype,
        le16toh(desc->status));
    auto text = OSString::withCString(state);
    if (text) {
        record->setObject("State", text);
        text->release();
    }
    auto request = sc->sc_pcitag->getProperty("AirportItlwm-HotspotScanState");
    if (request)
        record->setObject("ScanState", request);
    size_t offset = sizeof(struct ieee80211_frame) + 12 +
        ((desc->mac_flags2 & IWX_RX_MPDU_MFLG2_PAD) ? 2 : 0);
    const unsigned trailer = (desc->mac_flags1 & IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK) >>
        IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_SHIFT;
    const size_t end = length >= trailer ? length - trailer : 0;
    if (subtype == IEEE80211_FC0_SUBTYPE_DISASSOC || subtype == IEEE80211_FC0_SUBTYPE_DEAUTH)
        offset = end;
    auto apple = OSDictionary::withCapacity(4);
    while (offset + 2 <= end) {
        const size_t size = size_t(frame[offset + 1]) + 2;
        if (size > end - offset)
            break;
        if (frame[offset] == IEEE80211_ELEMID_SSID)
            bytes("SSID", frame + offset + 2, (unsigned)size - 2);
        if (apple && frame[offset] == IEEE80211_ELEMID_VENDOR && size >= 5 &&
            frame[offset + 2] == 0 &&
            ((frame[offset + 3] == 0x17 && frame[offset + 4] == 0xf2) ||
             (frame[offset + 3] == 0x03 && frame[offset + 4] == 0x93))) {
            char ieKey[16];
            snprintf(ieKey, sizeof(ieKey), "%u", (unsigned)offset);
            auto value = OSData::withBytes(frame + offset, (unsigned)size);
            if (value) {
                apple->setObject(ieKey, value);
                value->release();
            }
        }
        offset += size;
    }
    if (apple) {
        record->setObject("AppleIE", apple);
        apple->release();
    }
    auto updated = OSDictionary::withDictionary(records);
    if (updated) {
        updated->setObject(key, record);
        sc->sc_pcitag->setProperty("AirportItlwm-HotspotRx149", updated);
        updated->release();
    }
    record->release();
}

void ItlIwx::
iwx_rx_mpdu_mq(struct iwx_softc *sc, mbuf_t m, void *pktdata,
               size_t packet_len, struct mbuf_list *ml)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_rxinfo rxi;
    struct iwx_rx_mpdu_desc *desc;
    uint32_t len, hdrlen, rate_n_flags, device_timestamp;
    int rssi;
    uint8_t chanidx;
    uint16_t phy_info;
    size_t desc_size;
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        desc_size = sizeof(struct iwx_rx_mpdu_desc);
    else
        desc_size = IWX_RX_DESC_SIZE_V1;
    if (packet_len < desc_size) {
        iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_DESC_SIZE, nullptr, desc_size,
            packet_len, static_cast<const uint8_t *>(pktdata));
        IC2IFP(ic)->netStat->inputErrors++;
        mbuf_freem(m);
        return;
    }
    desc = (struct iwx_rx_mpdu_desc *)pktdata;
    iwx_trace_hotspot_rx(sc, desc, desc_size, packet_len);
    
    /*
     * AWDL diagnostics: did the firmware deliver anything addressed to
     * awdl0 at all? Counted on the raw frame, before every host check.
     */
    int awdlUc = 0;
    if (ic->ic_awdl_addr_gen && le16toh(desc->mpdu_len) >= sizeof(struct ieee80211_frame) &&
        le16toh(desc->mpdu_len) <= packet_len - desc_size) {
        const struct ieee80211_frame *awh =
            (const struct ieee80211_frame *)((const uint8_t *)pktdata + desc_size);
        if (IEEE80211_ADDR_EQ(awh->i_addr1, ic->ic_awdl_addr)) {
            uint8_t at = awh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
            awdlUc = 1;
            if (at == IEEE80211_FC0_TYPE_DATA)
                ic->ic_awdl_fw_uc_data++;
            else
                ic->ic_awdl_fw_uc_mgmt++;
            ic->ic_awdl_fw_uc_last_fc = (uint16_t)(awh->i_fc[0] | (awh->i_fc[1] << 8));
            ic->ic_awdl_fw_uc_last_chan = (uint8_t)(sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210 ?
                                                    desc->v3.channel : desc->v1.channel);
            if (!(desc->status & htole16(IWX_RX_MPDU_RES_STATUS_CRC_OK)))
                ic->ic_awdl_fw_uc_badcrc++;
        } else if (sc->sc_awdl_listen_active && IEEE80211_IS_MULTICAST(awh->i_addr1) &&
                   (awh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_MGT) {
            /* Which multicast-filter variant lets group-addressed frames through. */
            const unsigned v = sc->sc_awdl_mc_variant & 3;
            ic->ic_awdl_fw_mc_mgmt[v]++;
            if ((awh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK) == IEEE80211_FC0_SUBTYPE_ACTION &&
                le16toh(desc->mpdu_len) > sizeof(struct ieee80211_frame) &&
                ((const uint8_t *)awh)[sizeof(struct ieee80211_frame)] == 127)
                ic->ic_awdl_fw_mc_awdl[v]++;
        } else if ((awh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_DATA &&
                   !IEEE80211_IS_MULTICAST(awh->i_addr1) &&
                   !IEEE80211_ADDR_EQ(awh->i_addr1, ic->ic_myaddr)) {
            ic->ic_awdl_fw_foreign_data++;
        }
    }
    
    if (!(desc->status & htole16(IWX_RX_MPDU_RES_STATUS_CRC_OK)) ||
        !(desc->status & htole16(IWX_RX_MPDU_RES_STATUS_OVERRUN_OK))) {
        iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_CRC, desc, desc_size,
            packet_len, static_cast<const uint8_t *>(pktdata));
        mbuf_freem(m);
        IC2IFP(ic)->netStat->inputErrors++;
        return; /* drop */
    }
    
    len = le16toh(desc->mpdu_len);
    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        /* Allow control frames in monitor mode. */
        if (len < sizeof(struct ieee80211_frame_cts)) {
            iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_MON_SHORT, desc, desc_size,
                packet_len, static_cast<const uint8_t *>(pktdata));
            ic->ic_stats.is_rx_tooshort++;
            IC2IFP(ic)->netStat->inputErrors++;
            mbuf_freem(m);
            return;
        }
    } else if (len < sizeof(struct ieee80211_frame)) {
        /*
         * ACK/CTS/RTS/BA delivered because the P2P MAC passes control frames
         * (IN_CONTROL_AND_MGMT); they are not receive errors.
         */
        if ((((const uint8_t *)pktdata)[desc_size] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_CTL)
            ic->ic_stats.is_rx_ctl++;
        else {
            iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_MGT_SHORT, desc, desc_size,
                packet_len, static_cast<const uint8_t *>(pktdata));
            ic->ic_stats.is_rx_tooshort++;
            IC2IFP(ic)->netStat->inputErrors++;
        }
        mbuf_freem(m);
        return;
    }
    if (len > packet_len - desc_size) {
        iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_MPDU_BOUND, desc, desc_size,
            packet_len, static_cast<const uint8_t *>(pktdata));
        IC2IFP(ic)->netStat->inputErrors++;
        mbuf_freem(m);
        return;
    }
    
    //    m->m_data = pktdata + sizeof(*desc);
    //    m->m_pkthdr.len = m->m_len = len;
    mbuf_setdata(m, (uint8_t*)pktdata + desc_size, len);
    mbuf_pkthdr_setlen(m, len);
    mbuf_setlen(m, len);
    
    /* Match iwl_mvm_create_skb: remove the trailer retained by RADA. */
    if (ic->ic_opmode != IEEE80211_M_MONITOR) {
        const unsigned trailer =
            (desc->mac_flags1 & IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK) >>
                IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_SHIFT;
        if (len < ieee80211_get_hdrlen(mtod(m, struct ieee80211_frame *)) + trailer) {
            iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_TRAILER, desc, desc_size,
                packet_len, static_cast<const uint8_t *>(pktdata));
            IC2IFP(ic)->netStat->inputErrors++;
            mbuf_freem(m);
            return;
        }
        mbuf_adj(m, -int(trailer));
        len -= trailer;
    }

    /* Account for padding following the frame header. */
    if (desc->mac_flags2 & IWX_RX_MPDU_MFLG2_PAD) {
        struct ieee80211_frame *wh = mtod(m, struct ieee80211_frame *);
        int type = wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
        if (type == IEEE80211_FC0_TYPE_CTL) {
            switch (wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK) {
                case IEEE80211_FC0_SUBTYPE_CTS:
                    hdrlen = sizeof(struct ieee80211_frame_cts);
                    break;
                case IEEE80211_FC0_SUBTYPE_ACK:
                    hdrlen = sizeof(struct ieee80211_frame_ack);
                    break;
                default:
                    hdrlen = sizeof(struct ieee80211_frame_min);
                    break;
            }
        } else
            hdrlen = ieee80211_get_hdrlen(wh);
        
        if ((le16toh(desc->status) &
             IWX_RX_MPDU_RES_STATUS_SEC_ENC_MSK) ==
            IWX_RX_MPDU_RES_STATUS_SEC_CCM_ENC) {
            /* Padding is inserted after the IV. */
            hdrlen += IEEE80211_CCMP_HDRLEN;
        }
        
        if (hdrlen + 2 > len) {
            IC2IFP(ic)->netStat->inputErrors++;
            mbuf_freem(m);
            return;
        }
        memmove((uint8_t*)mbuf_data(m) + 2, mbuf_data(m), hdrlen);
        mbuf_adj(m, 2);
    }
    
    memset(&rxi, 0, sizeof(rxi));
    
    /*
     * Hardware de-aggregates A-MSDUs and copies the same MAC header
     * in place for each subframe. But it leaves the 'A-MSDU present'
     * bit set in the frame header. We need to clear this bit ourselves.
     * (XXX This workaround is not required on AX200/AX201 devices that
     * have been tested by me, but it's unclear when this problem was
     * fixed in the hardware. It definitely affects the 9k generation.
     * Leaving this in place for now since some 9k/AX200 hybrids seem
     * to exist that we may eventually add support for.)
     *
     * And we must allow the same CCMP PN for subframes following the
     * first subframe. Otherwise they would be discarded as replays.
     */
    if (desc->mac_flags2 & IWX_RX_MPDU_MFLG2_AMSDU) {
        struct ieee80211_frame *wh = mtod(m, struct ieee80211_frame *);
        uint8_t subframe_idx = (desc->amsdu_info &
                                IWX_RX_MPDU_AMSDU_SUBFRAME_IDX_MASK);
        if (subframe_idx > 0)
            rxi.rxi_flags |= IEEE80211_RXI_HWDEC_SAME_PN;
        if (ieee80211_has_qos(wh) && ieee80211_has_addr4(wh) &&
            mbuf_len(m) >= sizeof(struct ieee80211_qosframe_addr4)) {
            struct ieee80211_qosframe_addr4 *qwh4 = mtod(m,
                                                         struct ieee80211_qosframe_addr4 *);
            qwh4->i_qos[0] &= htole16(~IEEE80211_QOS_AMSDU);
        } else if (ieee80211_has_qos(wh) &&
                   mbuf_len(m) >= sizeof(struct ieee80211_qosframe)) {
            struct ieee80211_qosframe *qwh = mtod(m,
                                                  struct ieee80211_qosframe *);
            qwh->i_qos[0] &= htole16(~IEEE80211_QOS_AMSDU);
        }    
    }
    
    /*
     * Verify decryption before duplicate detection. The latter uses
     * the TID supplied in QoS frame headers and this TID is implicitly
     * verified as part of the CCMP nonce.
     */
    if (iwx_rx_hwdecrypt(sc, m, le16toh(desc->status), &rxi)) {
        iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_HWDECRYPT, desc, desc_size,
            packet_len, static_cast<const uint8_t *>(pktdata));
        if (awdlUc)
            ic->ic_awdl_fw_uc_drop_decrypt++;
        mbuf_freem(m);
        return;
    }
    
    /*
     * The duplicate cache belongs to the station's AP; frames for awdl0 come
     * from other transmitters, so their sequence numbers must not be checked
     * against it.
     */
    if (!awdlUc && iwx_detect_duplicate(sc, m, desc, &rxi)) {
        iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_DUP, desc, desc_size,
            packet_len, static_cast<const uint8_t *>(pktdata));
        mbuf_freem(m);
        return;
    }
    
    rssi = iwx_rxmq_get_signal_strength(sc, desc);
    rssi = (0 - IWX_MIN_DBM) + rssi;    /* normalize */
    rssi = MIN(rssi, ic->ic_max_rssi);    /* clip to max. 100% */
    
    rxi.rxi_rssi = rssi;
    
    phy_info = le16toh(desc->phy_info);
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
        rate_n_flags = le32toh(desc->v3.rate_n_flags);
        uint8_t channel_number = desc->v3.channel;
        uint32_t band = channel_number > 14 ? IEEE80211_CHAN_5GHZ :
            IEEE80211_CHAN_2GHZ;
        if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_BAND_IN_RX_DATA)) {
            switch ((desc->mac_phy_idx & IWX_RX_MPDU_BAND_MASK) >>
                IWX_RX_MPDU_BAND_POS) {
            case IWX_PHY_BAND_24:
                band = IEEE80211_CHAN_2GHZ;
                break;
            case IWX_PHY_BAND_5:
                band = IEEE80211_CHAN_5GHZ;
                break;
            case IWX_PHY_BAND_6:
                band = IEEE80211_CHAN_6GHZ;
                break;
            default:
                iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_BAND, desc, desc_size,
                    packet_len, static_cast<const uint8_t *>(pktdata));
                mbuf_freem(m);
                return;
            }
        }
        chanidx = ieee80211_ieee2chanidx(ic, channel_number, band);
        if (chanidx == 0) {
            iwx_record_rx_mpdu_drop(sc, IWX_RX_DROP_CHAN, desc, desc_size,
                packet_len, static_cast<const uint8_t *>(pktdata));
            mbuf_freem(m);
            return;
        }
        rxi.rxi_chan = channel_number;
        rxi.rxi_band = band;
        device_timestamp = desc->v3.gp2_on_air_rise;
        rxi.rxi_tstamp = (uint32_t)le64toh(desc->v3.tsf_on_air_rise);
    } else {
        rate_n_flags = le32toh(desc->v1.rate_n_flags);
        chanidx = desc->v1.channel;
        rxi.rxi_chan = chanidx;
        rxi.rxi_band = chanidx > 14 ? IEEE80211_CHAN_5GHZ :
            IEEE80211_CHAN_2GHZ;
        device_timestamp = desc->v1.gp2_on_air_rise;
        rxi.rxi_tstamp = (uint32_t)le64toh(desc->v1.tsf_on_air_rise);
    }
    
    if (sc->sc_aux_roc_running && sc->sc_awdl_listen_active) {
        /* Inside an aux ROC: did the radio move, and does anything come up? */
        uint8_t home = ic->ic_bss ? ieee80211_chan2ieee(ic, ic->ic_bss->ni_chan) : 0;
        if (chanidx == ic->ic_awdl_listen_chan)
            ic->ic_awdl_roc_rx_target++;
        else if (chanidx == home)
            ic->ic_awdl_roc_rx_home++;
        else
            ic->ic_awdl_roc_rx_other++;
        ic->ic_awdl_roc_rx_last_chan = (uint8_t)chanidx;
    }
    if (sc->sc_awdl_listen_active && chanidx == ic->ic_awdl_listen_chan &&
        mbuf_len(m) >= sizeof(struct ieee80211_frame)) {
        /* Shows whether the radio moved and which frames the scan filter passes. */
        const struct ieee80211_frame *lwh = mtod(m, const struct ieee80211_frame *);
        uint8_t ltype = lwh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
        uint8_t lsub = lwh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK;
        ic->ic_awdl_listen_rx_all++;
        if (ltype == IEEE80211_FC0_TYPE_MGT && lsub == IEEE80211_FC0_SUBTYPE_BEACON)
            ic->ic_awdl_listen_rx_beacon++;
        else if (ltype == IEEE80211_FC0_TYPE_MGT && lsub == IEEE80211_FC0_SUBTYPE_ACTION)
            ic->ic_awdl_listen_rx_action++;
        ic->ic_awdl_rx_fc[((ltype >> 2) << 4) | (lsub >> 4)]++;
        /* What kind of frame arrives at all: keep the header of the latest of each kind. */
        const int kind = (ltype == IEEE80211_FC0_TYPE_MGT && (lsub == IEEE80211_FC0_SUBTYPE_ACTION ||
            lsub == IEEE80211_FC0_SUBTYPE_ACTION_NOACK)) ? 0 :
            (ltype == IEEE80211_FC0_TYPE_MGT && lsub == IEEE80211_FC0_SUBTYPE_PROBE_REQ) ? 1 : 2;
        const size_t keep = MIN(mbuf_len(m), sizeof(ic->ic_awdl_rx_last_hdr[kind]));
        memcpy(ic->ic_awdl_rx_last_hdr[kind], lwh, keep);
        ic->ic_awdl_rx_last_len[kind] = (uint8_t)keep;
    }
    
    if (iwx_rx_reorder(sc, m, chanidx, desc,
                       (phy_info & IWX_RX_MPDU_PHY_SHORT_PREAMBLE),
                       rate_n_flags, device_timestamp, &rxi, ml))
        return;
    
    iwx_rx_frame(sc, m, chanidx, le16toh(desc->status),
                 (phy_info & IWX_RX_MPDU_PHY_SHORT_PREAMBLE),
                 rate_n_flags, device_timestamp, &rxi, ml);
}

static bool
iwx_tx_status_is_acked(uint16_t status)
{
    status &= IWX_TX_STATUS_MSK;
    return status == IWX_TX_STATUS_SUCCESS ||
        status == IWX_TX_STATUS_DIRECT_DONE;
}

void ItlIwx::
iwx_rx_tx_cmd_single(struct iwx_softc *sc, struct iwx_rx_packet *pkt,
                     struct iwx_tx_data *txd)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct _ifnet *ifp = IC2IFP(ic);
    struct iwx_tx_resp *tx_resp = (struct iwx_tx_resp *)pkt->data;
    uint16_t rawStatus = le16toh(tx_resp->status.status);
    int status = rawStatus & IWX_TX_STATUS_MSK;
    int txfail;
    
    KASSERT(tx_resp->frame_count == 1, "tx_resp->frame_count == 1");
    
    txfail = !iwx_tx_status_is_acked(rawStatus);
    
    if (txfail) {
        DPRINTFN(3, ("%s %d OUTPUT_ERROR type=%d status=%d\n", __FUNCTION__, __LINE__, txd->type, status));
        ifp->netStat->outputErrors++;
        if (txd->type == IEEE80211_FC0_TYPE_MGT)
            iwx_toggle_tx_ant(sc, &sc->sc_mgmt_last_antenna_idx);
    }
}

void
iwx_clear_tx_desc(struct iwx_softc *sc, struct iwx_tx_ring *ring, int idx)
{
    struct iwx_tfh_tfd *desc = &ring->desc[idx];
    uint8_t num_tbs = le16toh(desc->num_tbs) & 0x1f;
    int i;
    
    /* First TB is never cleared - it is bidirectional DMA data. */
    for (i = 1; i < num_tbs; i++) {
        struct iwx_tfh_tb *tb = &desc->tbs[i];
        memset(tb, 0, sizeof(*tb));
    }
    desc->num_tbs = 0;
    
//    bus_dmamap_sync(sc->sc_dmat, ring->desc_dma.map,
//                    (char *)(void *)desc - (char *)(void *)ring->desc_dma.vaddr,
//                    sizeof(*desc), BUS_DMASYNC_PREWRITE);
}

void ItlIwx::
iwx_txd_done(struct iwx_softc *sc, struct iwx_tx_data *txd)
{
    struct ieee80211com *ic = &sc->sc_ic;
    
    //    bus_dmamap_sync(sc->sc_dmat, txd->map, 0, txd->map->dm_mapsize,
    //        BUS_DMASYNC_POSTWRITE);
    //    bus_dmamap_unload(sc->sc_dmat, txd->map);
    mbuf_freem(txd->m);
    txd->m = NULL;
    
    KASSERT(txd->in, "txd->in");
    ieee80211_release_node(ic, &txd->in->in_ni);
    txd->in = NULL;
}

void ItlIwx::
iwx_clear_oactive(struct iwx_softc *sc, struct iwx_tx_ring *ring)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct _ifnet *ifp = &ic->ic_if;

    if (ring->queued < ring->low_mark) {
        sc->qfullmsk.clear(ring->qid);
        if (sc->qfullmsk.empty() && ifq_is_oactive(&ifp->if_snd)) {
            ifq_clr_oactive(&ifp->if_snd);
            (*ifp->if_start)(ifp);
        }
#ifdef __PRIVATE_SPI__
        ifp->iface->signalOutputThread();
#endif
    }
}

void ItlIwx::
iwx_rx_tx_ba_notif(struct iwx_softc *sc, struct iwx_rx_packet *pkt, struct iwx_rx_data *data)
{
    struct iwx_compressed_ba_notif *ba_res = (struct iwx_compressed_ba_notif *)pkt->data;
    uint16_t qid;
    int i;
    struct iwx_tx_ring *ring;

    const size_t length = iwx_rx_packet_payload_len(pkt);
    if (length < sizeof(*ba_res) ||
        le16toh(ba_res->tfd_cnt) > (length - sizeof(*ba_res)) / sizeof(ba_res->tfd[0]))
        return;
    if (ba_res->sta_id >= 32 ||
        (sc->sc_use_mld_api ?
            !(sc->sc_mld_sta_mask & (1U << ba_res->sta_id)) :
            ba_res->sta_id != IWX_STATION_ID))
        return;
    sc->sc_tx_timer = 0;

    if (le32toh(ba_res->flags) != IWX_BA_RESP_TX_BAR && le32toh(ba_res->flags) != IWX_BA_RESP_TX_AGG){
        DPRINTFN(3, ("BA_NOTIFICATION flags %x, sent:%d, acked:%d, tfd_cnt:%d, query_frame_cnt:%d, retry_cnt:%d\n",
              le32toh(ba_res->flags),
              le16toh(ba_res->txed),
              le16toh(ba_res->done),
                     le16toh(ba_res->tfd_cnt),
              ba_res->query_frame_cnt,
              ba_res->retry_cnt));
    }

    if (!le16toh(ba_res->tfd_cnt))
        return;

    /* Free per TID */
    for (i = 0; i < le16toh(ba_res->tfd_cnt); i++) {
        struct iwx_compressed_ba_tfd *ba_tfd = &ba_res->tfd[i];

        qid = le16toh(ba_tfd->q_num);
        if (qid >= nitems(sc->txq) || !sc->txq[qid].ring_count)
            continue;
        ring = &sc->txq[qid];

        sc->sc_tx_timer = 0;

        iwx_ampdu_txq_advance(sc, ring, IWX_AGG_SSN_TO_TXQ_IDX(le16toh(ba_tfd->tfd_index), ring->ring_count));
        iwx_clear_oactive(sc, ring);
    }
}

void ItlIwx::
iwx_ampdu_txq_advance(struct iwx_softc *sc, struct iwx_tx_ring *ring, int idx)
{
    if (!itlTxCompletionValid(ring->tail, ring->queued, idx, ring->ring_count))
        return;
    int queued = ring->queued;
    struct iwx_tx_data *txd;

    while (ring->tail != idx) {
        txd = &ring->data[ring->tail];
        if (txd->m != NULL) {
            iwx_txd_done(sc, txd);
            iwx_clear_tx_desc(sc, ring, ring->tail);
            ring->queued--;
        }
        ring->tail = (ring->tail + 1) % ring->ring_count;
    }
    if (ring->queued != queued)
        getMainCommandGate()->commandWakeup(&ring->queued);
}

#define IWX_AGG_TX_STATE_(x) case IWX_AGG_TX_STATE_ ## x: return #x
static const char *iwx_get_agg_tx_status(uint16_t status)
{
    switch (status & IWX_AGG_TX_STATE_STATUS_MSK) {
            IWX_AGG_TX_STATE_(TRANSMITTED);
            IWX_AGG_TX_STATE_(UNDERRUN);
            IWX_AGG_TX_STATE_(BT_PRIO);
            IWX_AGG_TX_STATE_(FEW_BYTES);
            IWX_AGG_TX_STATE_(ABORT);
            IWX_AGG_TX_STATE_(TX_ON_AIR_DROP);
            IWX_AGG_TX_STATE_(LAST_SENT_TRY_CNT);
            IWX_AGG_TX_STATE_(LAST_SENT_BT_KILL);
            IWX_AGG_TX_STATE_(SCD_QUERY);
            IWX_AGG_TX_STATE_(TEST_BAD_CRC32);
            IWX_AGG_TX_STATE_(RESPONSE);
            IWX_AGG_TX_STATE_(DUMP_TX);
            IWX_AGG_TX_STATE_(DELAY_TX);
    }

    return "UNKNOWN";
}

void ItlIwx::
iwx_rx_tx_cmd(struct iwx_softc *sc, struct iwx_rx_packet *pkt,
              struct iwx_rx_data *data)
{
    uint32_t ssn;
    int idx;
    int tid;
    struct iwx_tx_resp *tx_resp = (struct iwx_tx_resp *)pkt->data;
    const size_t length = iwx_rx_packet_payload_len(pkt);
    if (length < sizeof(*tx_resp) || !tx_resp->frame_count ||
        length < offsetof(struct iwx_tx_resp, status) +
        size_t(tx_resp->frame_count) * sizeof(tx_resp->status) + sizeof(ssn))
        return;
    int qid = le16toh(tx_resp->tx_queue);
    if (qid >= nitems(sc->txq) || !sc->txq[qid].ring_count)
        return;
    struct iwx_tx_ring *ring = &sc->txq[qid];
    struct iwx_tx_data *txd;

    bus_dmamap_sync(sc->sc_dmat, data->map, 0, IWX_RBUF_SIZE,
                    BUS_DMASYNC_POSTREAD);
    
    sc->sc_tx_timer = 0;

    if (tx_resp->frame_count > 1) {
        for (int i = 0; i < tx_resp->frame_count; i++) {
            uint16_t fstatus = le16_to_cpu((&tx_resp->status)[i].status);

            DPRINTFN(3, ("status %s (0x%04x), try-count (%d) qid (%d) seq (0x%x)\n",
                         iwx_get_agg_tx_status(fstatus),
                         fstatus & IWX_AGG_TX_STATE_STATUS_MSK,
                         (fstatus & IWX_AGG_TX_STATE_TRY_CNT_MSK) >>
                         IWX_AGG_TX_STATE_TRY_CNT_POS,
                         qid,
                         le16_to_cpu((&tx_resp->status)[i].sequence)));
        }
    } else {
        tid = tx_resp->ra_tid & 0x0f;
        memcpy(&ssn, &tx_resp->status + tx_resp->frame_count, sizeof(ssn));
        ssn = le32toh(ssn) & 0xfff;
        idx = IWX_AGG_SSN_TO_TXQ_IDX(ssn, ring->ring_count);
        if (!itlTxCompletionValid(ring->tail, ring->queued, idx, ring->ring_count))
            return;
        if (idx == ring->tail)
            return;
        txd = &ring->data[(idx + ring->ring_count - 1) % ring->ring_count];
        auto target = OSDynamicCast(OSData, sc->sc_pcitag->getProperty("AirportItlwm-HotspotScanSSID"));
        if (target && txd->m && txd->in && target->getLength() == txd->in->in_ni.ni_esslen &&
            memcmp(target->getBytesNoCopy(), txd->in->in_ni.ni_essid, target->getLength()) == 0 &&
            sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
            uint8_t payload[128];
            const unsigned size = (unsigned)MIN(mbuf_pkthdr_len(txd->m), sizeof(payload));
            mbuf_copydata(txd->m, 0, size, payload);
            const bool eapol = size >= 8 && payload[0] == 0xaa && payload[1] == 0xaa &&
                payload[6] == 0x88 && payload[7] == 0x8e;
            const unsigned ipHeader = size >= 9 ? (payload[8] & 15) * 4 : 0;
            const bool dhcp = size >= 8 + ipHeader + 4 && ipHeader >= 20 &&
                payload[0] == 0xaa && payload[1] == 0xaa && payload[6] == 8 && payload[7] == 0 &&
                payload[17] == 17 && payload[8 + ipHeader] == 0 && payload[9 + ipHeader] == 68 &&
                payload[10 + ipHeader] == 0 && payload[11 + ipHeader] == 67;
            auto records = OSDynamicCast(OSArray, sc->sc_pcitag->getProperty("AirportItlwm-HotspotTx"));
            if ((eapol || dhcp) && (!records || records->getCount() < 64)) {
                auto updated = records ? OSArray::withArray(records) : OSArray::withCapacity(64);
                auto record = OSDictionary::withCapacity(4);
                if (updated && record) {
                    auto command = &ring->cmd[(idx + ring->ring_count - 1) % ring->ring_count];
                    auto tx = reinterpret_cast<iwx_tx_cmd_gen3 *>(command->data);
                    auto wh = reinterpret_cast<ieee80211_frame *>(command->data + sizeof(*tx));
                    char state[256];
                    struct timeval now;
                    getmicrouptime(&now);
                    snprintf(state, sizeof(state),
                        "uptime=%ld.%06d gen=%d kind=%s qid=%d idx=%d status=0x%x acked=%u flags=0x%x offload=0x%x fc=%02x/%02x",
                        (long)now.tv_sec, (int)now.tv_usec, sc->sc_generation, eapol ? "eapol" : "dhcp",
                        qid, (idx + ring->ring_count - 1) % ring->ring_count,
                        le16toh(tx_resp->status.status), iwx_tx_status_is_acked(le16toh(tx_resp->status.status)),
                        le16toh(tx->flags), le32toh(tx->offload_assist), wh->i_fc[0], wh->i_fc[1]);
                    auto text = OSString::withCString(state);
                    if (text) {
                        record->setObject("State", text);
                        text->release();
                    }
                    auto bytes = [&](const char *key, const void *data, unsigned length) {
                        auto value = OSData::withBytes(data, length);
                        if (value) {
                            record->setObject(key, value);
                            value->release();
                        }
                    };
                    bytes("PayloadPrefix", payload, size);
                    bytes("TxCommand", tx, sizeof(*tx) + ieee80211_get_hdrlen(wh));
                    bytes("TxResponse", tx_resp, (unsigned)length);
                    updated->setObject(record);
                    sc->sc_pcitag->setProperty("AirportItlwm-HotspotTx", updated);
                }
                if (record) record->release();
                if (updated) updated->release();
            }
        }
        if (sc->sc_p2p_queue && qid == sc->sc_aux_roc_qid) {
            /* AWDL frames sent during a P2P listen dwell (iwx_awdl_tx). */
            int st = le16toh(tx_resp->status.status) & IWX_TX_STATUS_MSK;
            if (st == IWX_TX_STATUS_SUCCESS) {
                sc->sc_ic.ic_awdl_tx_ok++;
            } else {
                sc->sc_ic.ic_awdl_tx_fail++;
                sc->sc_ic.ic_awdl_tx_last_status = st;
            }
        }
        iwx_rx_tx_cmd_single(sc, pkt, txd);
        DPRINTFN(3, ("%s tid=%d ssn=%d idx=%d\n", __FUNCTION__, tid, ssn, idx));
        iwx_ampdu_txq_advance(sc, ring, idx);
        iwx_clear_oactive(sc, ring);
    }
}

void ItlIwx::
iwx_rx_bmiss(struct iwx_softc *sc, struct iwx_rx_packet *pkt,
             struct iwx_rx_data *data)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_missed_beacons_notif *mbn = (struct iwx_missed_beacons_notif *)pkt->data;
    uint32_t missed;
    
    if ((ic->ic_opmode != IEEE80211_M_STA) ||
        (ic->ic_state != IEEE80211_S_RUN))
        return;
    
    //    bus_dmamap_sync(sc->sc_dmat, data->map, sizeof(*pkt),
    //        sizeof(*mbn), BUS_DMASYNC_POSTREAD);
    
    missed = le32toh(mbn->consec_missed_beacons_since_last_rx);
    if (missed > ic->ic_bmissthres && ic->ic_mgt_timer == 0) {
        if (ic->ic_if.if_flags & IFF_DEBUG) {
            XYLog("%s: receiving no beacons from %s; checking if "
                  "this AP is still responding to probe requests\n",
                  DEVNAME(sc), ether_sprintf(ic->ic_bss->ni_macaddr));
            /* Dump driver status (TX and RX rings) while we're here. */
            XYLog("%s driver queue status:\n", __FUNCTION__);
            for (int i = 0; i < IWX_MAX_QUEUES; i++) {
                struct iwx_tx_ring *ring = &sc->txq[i];
                XYLog("  tx ring %2d: qid=%-2d cur=%-3d "
                      "queued=%-3d\n",
                      i, ring->qid, ring->cur, ring->queued);
            }
            XYLog("  rx ring: cur=%d\n", sc->rxq.cur);
            XYLog("  802.11 state %s\n",
                  ieee80211_state_name[sc->sc_ic.ic_state]);
        }
        /*
         * Rather than go directly to scan state, try to send a
         * directed probe request first. If that fails then the
         * state machine will drop us into scanning after timing
         * out waiting for a probe response.
         */
        IEEE80211_SEND_MGMT(ic, ic->ic_bss,
                            IEEE80211_FC0_SUBTYPE_PROBE_REQ, 0);
    }
    
}

int ItlIwx::
iwx_binding_cmd(struct iwx_softc *sc, struct iwx_node *in, uint32_t action)
{
    if (sc->sc_use_mld_api)
        return 0;
    struct iwx_binding_cmd cmd;
    struct iwx_phy_ctxt *phyctxt = in->in_phyctxt;
    uint32_t mac_id = IWX_FW_CMD_ID_AND_COLOR(in->in_id, in->in_color);
    int i, err, active = (sc->sc_flags & IWX_FLAG_BINDING_ACTIVE);
    uint32_t status;
    
    if (action == IWX_FW_CTXT_ACTION_ADD && active) {
        XYLog("binding already added\n");
        return 0;
    }
    if (action == IWX_FW_CTXT_ACTION_REMOVE && !active) {
        XYLog("binding already removed\n");
        return 0;
    }
    
    if (phyctxt == NULL) /* XXX race with iwx_stop() */
        return EINVAL;
    
    memset(&cmd, 0, sizeof(cmd));
    
    cmd.id_and_color
    = htole32(IWX_FW_CMD_ID_AND_COLOR(phyctxt->id, phyctxt->color));
    cmd.action = htole32(action);
    cmd.phy = htole32(IWX_FW_CMD_ID_AND_COLOR(phyctxt->id, phyctxt->color));
    
    cmd.macs[0] = htole32(mac_id);
    for (i = 1; i < IWX_MAX_MACS_IN_BINDING; i++)
        cmd.macs[i] = htole32(IWX_FW_CTXT_INVALID);
    
    if (IEEE80211_IS_CHAN_2GHZ(phyctxt->channel) ||
        !isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT))
        cmd.lmac_id = htole32(IWX_LMAC_24G_INDEX);
    else
        cmd.lmac_id = htole32(IWX_LMAC_5G_INDEX);
    
    status = 0;
    err = iwx_send_cmd_pdu_status(sc, IWX_BINDING_CONTEXT_CMD, sizeof(cmd),
                                  &cmd, &status);
    if (err == 0 && status != 0)
        err = EIO;
    
    return err;
}

static uint8_t
iwx_get_channel_width(struct ieee80211com *ic, struct ieee80211_channel *c)
{
    uint8_t ret = IWX_PHY_VHT_CHANNEL_MODE20;
    if (ic->ic_bss == NULL || ic->ic_state < IEEE80211_S_ASSOC) {
        return ret;
    }
    switch (ic->ic_bss->ni_chw) {
        case IEEE80211_CHAN_WIDTH_20_NOHT:
        case IEEE80211_CHAN_WIDTH_20:
            return IWX_PHY_VHT_CHANNEL_MODE20;
        case IEEE80211_CHAN_WIDTH_40:
            return IWX_PHY_VHT_CHANNEL_MODE40;
        case IEEE80211_CHAN_WIDTH_80:
            return IWX_PHY_VHT_CHANNEL_MODE80;
        case IEEE80211_CHAN_WIDTH_160:
            return IWX_PHY_VHT_CHANNEL_MODE160;
        case IEEE80211_CHAN_WIDTH_320:
            return IWX_PHY_VHT_CHANNEL_MODE320;
        default:
            XYLog("Invalid channel width=%u\n", ic->ic_bss->ni_chw);
            return ret;
    }
}

static uint8_t
iwx_get_ctrl_pos(struct ieee80211com *ic, struct ieee80211_channel *c)
{
    if (ic->ic_bss == NULL || ic->ic_state < IEEE80211_S_ASSOC || iwx_get_channel_width(ic, c) == IWX_PHY_VHT_CHANNEL_MODE20)
        return IWX_PHY_VHT_CTRL_POS_1_BELOW;

    uint16_t center_freq = ic->ic_bss->ni_eht_center_freq1 ?
        ic->ic_bss->ni_eht_center_freq1 :
        ic->ic_bss->ni_chan->ic_center_freq1;
    signed int offset = ic->ic_bss->ni_chan->ic_freq - center_freq;
    if (offset == 0)
        return IWX_PHY_VHT_CTRL_POS_1_BELOW;
    int distance = abs(offset);
    if (distance < 10 || distance > 150 || (distance - 10) % 20 != 0) {
        XYLog("Invalid channel definition freq=%d center=%d offset=%d\n",
            ic->ic_bss->ni_chan->ic_freq, center_freq, offset);
        return IWX_PHY_VHT_CTRL_POS_1_BELOW;
    }
    uint8_t position = (distance - 10) / 20;
    position = (position & 3) | ((position & 4) << 1);
    if (offset > 0)
        position |= IWX_PHY_VHT_CTRL_POS_1_ABOVE;
    return position;
}

static uint8_t
iwx_phy_context_width(struct ieee80211com *ic, struct iwx_phy_ctxt *ctxt)
{
    if (!ctxt->mld_config_valid)
        return iwx_get_channel_width(ic, ctxt->channel);
    switch (ctxt->mld_width) {
        case IEEE80211_CHAN_WIDTH_40:
            return IWX_PHY_VHT_CHANNEL_MODE40;
        case IEEE80211_CHAN_WIDTH_80:
            return IWX_PHY_VHT_CHANNEL_MODE80;
        case IEEE80211_CHAN_WIDTH_80P80:
        case IEEE80211_CHAN_WIDTH_160:
            return IWX_PHY_VHT_CHANNEL_MODE160;
        case IEEE80211_CHAN_WIDTH_320:
            return IWX_PHY_VHT_CHANNEL_MODE320;
        case IEEE80211_CHAN_WIDTH_20_NOHT:
        case IEEE80211_CHAN_WIDTH_20:
        default:
            return IWX_PHY_VHT_CHANNEL_MODE20;
    }
}

static uint8_t
iwx_phy_context_ctrl_pos(struct ieee80211com *ic, struct iwx_phy_ctxt *ctxt)
{
    struct ieee80211_channel *chan = ctxt->channel;
    uint16_t center_freq;
    int offset, distance;
    uint8_t position;

    if (!ctxt->mld_config_valid)
        return iwx_get_ctrl_pos(ic, chan);
    if (iwx_phy_context_width(ic, ctxt) == IWX_PHY_VHT_CHANNEL_MODE20)
        return IWX_PHY_VHT_CTRL_POS_1_BELOW;
    center_freq = ctxt->mld_center_freq ? ctxt->mld_center_freq :
        chan->ic_center_freq1;
    offset = chan->ic_freq - center_freq;
    if (offset == 0)
        return IWX_PHY_VHT_CTRL_POS_1_BELOW;
    distance = abs(offset);
    if (distance < 10 || distance > 150 || (distance - 10) % 20 != 0)
        return IWX_PHY_VHT_CTRL_POS_1_BELOW;
    position = (distance - 10) / 20;
    position = (position & 3) | ((position & 4) << 1);
    if (offset > 0)
        position |= IWX_PHY_VHT_CTRL_POS_1_ABOVE;
    return position;
}

int ItlIwx::
iwx_phy_ctxt_cmd_v3(struct iwx_softc *sc, struct iwx_phy_ctxt *ctxt,
    uint8_t chains_static, uint8_t chains_dynamic, uint32_t action,
    uint32_t apply_time)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_phy_context_cmd cmd;
    uint8_t active_cnt, idle_cnt;
    struct ieee80211_channel *chan = ctxt->channel;
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(ctxt->id,
                                                       ctxt->color));
    cmd.action = htole32(action);
    cmd.lmac_id = htole32(iwx_lmac_id(sc, chan));
    
    cmd.ci.band = IEEE80211_IS_CHAN_6GHZ(chan) ? IWX_PHY_BAND_6 :
        IEEE80211_IS_CHAN_2GHZ(chan) ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
    cmd.ci.channel = htole32(ieee80211_chan2number(ic, chan));
    cmd.ci.width = iwx_phy_context_width(ic, ctxt);
    cmd.ci.ctrl_pos = iwx_phy_context_ctrl_pos(ic, ctxt);

    XYLog("%s: 2ghz=%d, channel=%d, channel_width=%d pos=%d chains static=0x%x, dynamic=0x%x, "
          "rx_ant=0x%x, tx_ant=0x%x\n",
          __FUNCTION__,
          cmd.ci.band,
          cmd.ci.channel,
          cmd.ci.width,
          cmd.ci.ctrl_pos,
          chains_static,
          chains_dynamic,
          iwx_fw_valid_rx_ant(sc),
          iwx_fw_valid_tx_ant(sc));
    
    idle_cnt = chains_static;
    active_cnt = chains_dynamic;
    
    /* In scenarios where we only ever use a single-stream rates,
     * i.e. legacy 11b/g/a associations, single-stream APs or even
     * static SMPS, enable both chains to get diversity, improving
     * the case where we're far enough from the AP that attenuation
     * between the two antennas is sufficiently different to impact
     * performance.
     */
    if (active_cnt == 1 && iwx_num_of_ant(iwx_fw_valid_rx_ant(sc)) != 1) {
        idle_cnt = 2;
        active_cnt = 2;
    }
    
    cmd.rxchain_info = htole32(iwx_fw_valid_rx_ant(sc) <<
                               IWX_PHY_RX_CHAIN_VALID_POS);
    cmd.rxchain_info |= htole32(idle_cnt << IWX_PHY_RX_CHAIN_CNT_POS);
    cmd.rxchain_info |= htole32(active_cnt <<
                                IWX_PHY_RX_CHAIN_MIMO_CNT_POS);
    /* v4 reserves this word; v5 reuses it for optional SBB parameters. */
    if (iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD) >= 4)
        cmd.rxchain_info = 0;
    int err = iwx_send_cmd_pdu(sc, IWX_PHY_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
    if (err || action == IWX_FW_CTXT_ACTION_REMOVE ||
        iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP, 0x08) != 2)
        return err;
    struct {
        uint32_t phy_id;
        uint32_t rx_chain_info;
        uint32_t rlc_reserved;
        uint32_t sad[4];
        uint8_t flags;
        uint8_t reserved[3];
    } __packed rlc = {};
    rlc.phy_id = htole32(ctxt->id);
    rlc.rx_chain_info = htole32((iwx_fw_valid_rx_ant(sc) << IWX_PHY_RX_CHAIN_VALID_POS) |
        (idle_cnt << IWX_PHY_RX_CHAIN_CNT_POS) |
        (active_cnt << IWX_PHY_RX_CHAIN_MIMO_CNT_POS));
    return iwx_send_cmd_pdu(sc, iwx_cmd_id(0x08, IWX_DATA_PATH_GROUP, 2),
                          0, sizeof(rlc), &rlc);
}

int ItlIwx::
iwx_phy_ctxt_cmd_uhb(struct iwx_softc *sc, struct iwx_phy_ctxt *ctxt,
    uint8_t chains_static, uint8_t chains_dynamic, uint32_t action,
    uint32_t apply_time)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_phy_context_cmd_uhb cmd;
    uint8_t active_cnt, idle_cnt;
    struct ieee80211_channel *chan = ctxt->channel;
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(ctxt->id,
                                                       ctxt->color));
    cmd.action = htole32(action);
    cmd.apply_time = htole32(apply_time);
    
    cmd.ci.band = IEEE80211_IS_CHAN_6GHZ(chan) ? IWX_PHY_BAND_6 :
        IEEE80211_IS_CHAN_2GHZ(chan) ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
    cmd.ci.channel = htole32(ieee80211_chan2number(ic, chan));
    cmd.ci.width = iwx_phy_context_width(ic, ctxt);
    cmd.ci.ctrl_pos = iwx_phy_context_ctrl_pos(ic, ctxt);

    XYLog("%s: [%s:%s] 2ghz=%d, channel=%d, channel_width=%d pos=%d chains static=0x%x, dynamic=0x%x, "
          "rx_ant=0x%x, tx_ant=0x%x\n",
          __FUNCTION__,
          ic->ic_bss == NULL ? "" : (const char *)ic->ic_bss->ni_essid,
          ic->ic_bss == NULL ? "" : ether_sprintf(ic->ic_bss->ni_bssid),
          cmd.ci.band,
          cmd.ci.channel,
          cmd.ci.width,
          cmd.ci.ctrl_pos,
          chains_static,
          chains_dynamic,
          iwx_fw_valid_rx_ant(sc),
          iwx_fw_valid_tx_ant(sc));
    
    idle_cnt = chains_static;
    active_cnt = chains_dynamic;
    
    cmd.rxchain_info = htole32(iwx_fw_valid_rx_ant(sc) <<
                               IWX_PHY_RX_CHAIN_VALID_POS);
    cmd.rxchain_info |= htole32(idle_cnt << IWX_PHY_RX_CHAIN_CNT_POS);
    cmd.rxchain_info |= htole32(active_cnt <<
                                IWX_PHY_RX_CHAIN_MIMO_CNT_POS);
    cmd.txchain_info = htole32(iwx_fw_valid_tx_ant(sc));
    return iwx_send_cmd_pdu(sc, IWX_PHY_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
}

int ItlIwx::
iwx_phy_ctxt_cmd(struct iwx_softc *sc, struct iwx_phy_ctxt *ctxt,
                 uint8_t chains_static, uint8_t chains_dynamic, uint32_t action,
                 uint32_t apply_time)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_phy_context_cmd_v1 cmd;
    uint8_t active_cnt, idle_cnt;
    struct ieee80211_channel *chan = ctxt->channel;
    
    uint8_t phy_ver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD);
    /*
     * v3 through v6 share one 32-byte wire layout (v6 only adds puncture_mask in
     * the former rxchain word). Everything else here - the v1 layouts below - is
     * 40 bytes and asserts the core 107 firmware, which declares v6.
     */
    if (phy_ver >= 3 && phy_ver != IWX_FW_CMD_VER_UNKNOWN)
        return iwx_phy_ctxt_cmd_v3(sc, ctxt, chains_static,
                                   chains_dynamic, action, apply_time);
    
    /*
     * Intel increased the size of the fw_channel_info struct and neglected
     * to bump the phy_context_cmd struct, which contains an fw_channel_info
     * member in the middle.
     * To keep things simple we use a separate function to handle the larger
     * variant of the phy context command.
     */
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_ULTRA_HB_CHANNELS))
        return iwx_phy_ctxt_cmd_uhb(sc, ctxt, chains_static,
                                    chains_dynamic, action, apply_time);
    
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(ctxt->id,
                                                       ctxt->color));
    cmd.action = htole32(action);
    cmd.apply_time = htole32(apply_time);
    
    cmd.ci.band = IEEE80211_IS_CHAN_6GHZ(chan) ? IWX_PHY_BAND_6 :
        IEEE80211_IS_CHAN_2GHZ(chan) ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
    cmd.ci.channel = ieee80211_chan2number(ic, chan);
    cmd.ci.width = iwx_phy_context_width(ic, ctxt);
    cmd.ci.ctrl_pos = iwx_phy_context_ctrl_pos(ic, ctxt);
    
    idle_cnt = chains_static;
    active_cnt = chains_dynamic;
    cmd.rxchain_info = htole32(iwx_fw_valid_rx_ant(sc) <<
                               IWX_PHY_RX_CHAIN_VALID_POS);
    cmd.rxchain_info |= htole32(idle_cnt << IWX_PHY_RX_CHAIN_CNT_POS);
    cmd.rxchain_info |= htole32(active_cnt <<
                                IWX_PHY_RX_CHAIN_MIMO_CNT_POS);
    cmd.txchain_info = htole32(iwx_fw_valid_tx_ant(sc));
    
    return iwx_send_cmd_pdu(sc, IWX_PHY_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
}

/*
 * Every ENXIO out of the command path comes from one of these gates; the
 * diagnostic record names the gate so "device gone" and "wrong generation"
 * can be told apart.
 */
#define IWX_CMD_STAGE_NONE       0
#define IWX_CMD_STAGE_DETACHING  1
#define IWX_CMD_STAGE_SHUTDOWN   2
#define IWX_CMD_STAGE_HW_ERR     3
#define IWX_CMD_STAGE_RING_EMPTY 4
#define IWX_CMD_STAGE_DMA_EPOCH  5
#define IWX_CMD_STAGE_GENERATION 6
#define IWX_CMD_STAGE_GATE_ACTION 7

int ItlIwx::
iwx_send_cmd(struct iwx_softc *sc, struct iwx_host_cmd *hcmd)
{
    if (!getMainWorkLoop()->inGate()) {
        IOReturn gateError = getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *arg2, void *) -> IOReturn {
                ItlIwx *that = (ItlIwx *)arg0;
                return that->iwx_send_cmd((struct iwx_softc *)arg1, (struct iwx_host_cmd *)arg2);
            }, this, sc, hcmd);
        if (gateError) {
            sc->sc_cmd_error_stage = IWX_CMD_STAGE_GATE_ACTION;
            iwx_record_diagnostic(sc, "gate-action-error", __FUNCTION__,
                sc->sc_cmd_error_stage, gateError, hcmd->id);
            iwx_publish_diagnostics(sc);
        }
        return gateError;
    }

    int error = iwx_send_cmd_impl(sc, hcmd);
#ifdef AIRPORT_WCL
    if (error) {
        iwx_record_diagnostic(sc, "command-error", __FUNCTION__,
            sc->sc_cmd_error_stage, error, hcmd->id);
        iwx_publish_diagnostics(sc);
    }
#endif
    return error;
}

int ItlIwx::
iwx_send_cmd_impl(struct iwx_softc *sc, struct iwx_host_cmd *hcmd)
{
    struct iwx_tx_ring *ring = &sc->txq[IWX_DQA_CMD_QUEUE];
    struct iwx_tfh_tfd *desc;
    struct iwx_tx_data *txdata;
    struct iwx_device_cmd *cmd;
    mbuf_t m;

    sc->sc_cmd_error_stage = IWX_CMD_STAGE_NONE;
    bus_addr_t paddr;
    uint64_t addr;
    int err = 0, i, paylen, off;
    int idx, code, async, group_id;
    size_t hdrlen, datasz;
    uint8_t *data;
    int generation = sc->sc_generation;
#ifdef AIRPORT_VTD
    uint64_t epoch = dmaEpoch;
#endif
    unsigned int max_chunks = 1;
    IOPhysicalSegment seg;
    AbsoluteTime deadline;

    hcmd->resp_pkt = NULL;
#ifdef AIRPORT_VTD
    if (dmaDetaching) {
        sc->sc_cmd_error_stage = IWX_CMD_STAGE_DETACHING;
        return ENXIO;
    }
#endif
    if (sc->sc_flags & IWX_FLAG_SHUTDOWN) {
        sc->sc_cmd_error_stage = IWX_CMD_STAGE_SHUTDOWN;
        return ENXIO;
    }
    if (sc->sc_flags & IWX_FLAG_HW_ERR) {
        sc->sc_cmd_error_stage = IWX_CMD_STAGE_HW_ERR;
        return ENXIO;
    }
    if (ring->ring_count == 0) {
        sc->sc_cmd_error_stage = IWX_CMD_STAGE_RING_EMPTY;
        return ENXIO;
    }

    code = hcmd->id;
    async = hcmd->flags & IWX_CMD_ASYNC;
    idx = (ring->cur & (ring->ring_count - 1));
    desc = &ring->desc[idx];
    txdata = &ring->data[idx];
    /* A completed synchronous command owns its slot until its caller wakes. */
    if (ring->queued >= ring->ring_count - 1 ||
        (txdata->flags & (IWX_TXDATA_FLAG_CMD_PENDING | IWX_TXDATA_FLAG_CMD_WAITING)))
        return ENOSPC;
    if ((hcmd->flags & IWX_CMD_WANT_RESP) && async)
        return EINVAL;
    
    for (i = 0, paylen = 0; i < nitems(hcmd->len); i++) {
        paylen += hcmd->len[i];
    }
    
    /* If this command waits for a response, allocate response buffer. */
    hcmd->resp_pkt = NULL;
    if (hcmd->flags & IWX_CMD_WANT_RESP) {
        uint8_t *resp_buf;
        //        KASSERT(!async);
        //        KASSERT(hcmd->resp_pkt_len >= sizeof(struct iwx_rx_packet));
        //        KASSERT(hcmd->resp_pkt_len <= IWX_CMD_RESP_MAX);
        if (sc->sc_cmd_resp_pkt[idx] != NULL)
            return ENOSPC;
        resp_buf = (uint8_t *)malloc(hcmd->resp_pkt_len, 0,
                                     M_NOWAIT | M_ZERO);
        if (resp_buf == NULL)
            return ENOMEM;
        bzero(resp_buf, hcmd->resp_pkt_len);
        sc->sc_cmd_resp_pkt[idx] = resp_buf;
        sc->sc_cmd_resp_len[idx] = hcmd->resp_pkt_len;
    } else {
        sc->sc_cmd_resp_pkt[idx] = NULL;
    }

    /*
     * Route host commands according to the firmware's own command version
     * table (TLV 48), matching Linux iwlwifi behaviour.
     *
     * On gen2 transport (AX200/AX210) every host command is sent with the
     * 8-byte wide header (see iwlwifi pcie/tx-gen2.c: it always fills
     * iwl_cmd_header_wide; the 4-byte iwl_cmd_header is only used for data
     * TFD frames, never for host commands). This is true for both API 68 and
     * API 89 firmware.
     *
     * For a legacy group 0 command there are two cases:
     *  - the opcode has been migrated to the LONG_GROUP (a TLV48 entry
     *    exists, e.g. TX_ANT_CONFIGURATION_CMD -> v1): rewrite the id to
     *    group LONG_GROUP with the advertised version.
     *  - there is no TLV48 entry (e.g. MAC_CONTEXT_CMD): keep group_id = 0
     *    and version = 0 (the raw opcode) but STILL use the wide header.
     *
     * Sending any host command with the 4-byte narrow header makes API 89
     * reject it with BAD_COMMAND (data1 = opcode, e.g. 0x28 for
     * MAC_CONTEXT) and trigger a firmware recovery that aborts the join.
     * Rewriting a non-migrated group0 opcode into LONG_GROUP would instead
     * make the firmware resolve it to the current v23/v24 ABI and sysassert.
     */
    bool is_narrow = false;
    if (iwx_cmd_groupid(code) == 0) {
        uint8_t opcode = iwx_cmd_opcode(code);
        uint8_t migrated_ver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, opcode);
        if (migrated_ver != IWX_FW_CMD_VER_UNKNOWN) {
            code = iwx_cmd_id(opcode, IWX_LONG_GROUP, migrated_ver);
#ifdef AIRPORT_WCL
            iwx_record_diagnostic(sc, "cmd-route-wide", __FUNCTION__, __LINE__,
                                  0, code);
#endif
        } else {
            /*
             * No TLV48 command-version entry (e.g. MAC_CONTEXT_CMD).
             * Firmware API >= 50 rejects group 0 host commands with
             * BAD_COMMAND. Match the proven OpenBSD iwx_send_cmd() routing:
             * pretend the command lives in the LONG_GROUP at version 0
             * (IWX_WIDE_ID), still sent with the 8-byte wide header. The
             * response is matched by the IWX_WIDE_ID(LONG_GROUP, ...) cases
             * in the RX switch.
             */
            code = IWX_WIDE_ID(IWX_LONG_GROUP, code);
#ifdef AIRPORT_WCL
            iwx_record_diagnostic(sc, "cmd-route-group1-v0", __FUNCTION__,
                                  __LINE__, 0, code);
#endif
        }
    }

    if (is_narrow) {
        txdata->flags |= IWX_TXDATA_FLAG_CMD_IS_NARROW;
        group_id = 0;
        hdrlen = sizeof(cmd->hdr);
        datasz = sizeof(cmd->data);
    } else {
        txdata->flags &= ~IWX_TXDATA_FLAG_CMD_IS_NARROW;
        group_id = iwx_cmd_groupid(code);
        hdrlen = sizeof(cmd->hdr_wide);
        datasz = sizeof(cmd->data_wide);
    }

    /* Ordered host-command history: skip the SCAN_REQ flood, freeze on
     * MAC_CONTEXT so the exact prerequisite sequence is preserved. */
#ifdef AIRPORT_WCL
    {
        uint8_t op = iwx_cmd_opcode(code);
        bool is_mac = (op == IWX_MAC_CONTEXT_CMD);
        if (is_mac)
            sc->sc_cmdhist_frozen = 0; /* fresh capture for this join */
        if (!sc->sc_cmdhist_frozen && op != IWX_SCAN_REQ_UMAC) {
            uint32_t hseq = __sync_add_and_fetch(&sc->sc_cmdhist_seq, 1);
            struct iwx_cmdhist_slot *h =
                &sc->sc_cmdhist[(hseq - 1) % IWX_CMDHIST_N];
            h->id = code;
            h->paylen = (uint16_t)paylen;
            h->hdrtype = is_narrow ? 'N' : 'W';
            h->gen = sc->sc_generation;
            if (is_mac)
                sc->sc_cmdhist_frozen = 1;
        }
    }
#endif
    
    if (paylen > datasz) {
                /* Command is too large to fit in pre-allocated space. */
        size_t totlen = hdrlen + paylen;
        if (paylen > IWX_MAX_CMD_PAYLOAD_SIZE) {
            XYLog("%s: firmware command too long (%zd bytes)\n",
                  DEVNAME(sc), totlen);
            err = EINVAL;
            goto out;
        }
        m = NULL;
        mbuf_allocpacket(MBUF_DONTWAIT, totlen, &max_chunks, &m);
        if (m == NULL) {
            XYLog("%s: could not get fw cmd mbuf (%zd bytes)\n",
                  DEVNAME(sc), totlen);
            err = ENOMEM;
            goto out;
        }
        mbuf_setlen(m, totlen);
        mbuf_pkthdr_setlen(m, totlen);
        cmd = mtod(m, struct iwx_device_cmd *);
        txdata->map->dm_nsegs = bus_dmamap_packet(txdata->map, m, &seg, 1, false);
        if (txdata->map->dm_nsegs == 0) {
            XYLog("%s: could not load fw cmd mbuf (%zd bytes)\n",
                  DEVNAME(sc), totlen);
            mbuf_freem(m);
            err = EIO;
            goto out;
        }
//                XYLog("map fw cmd dm_nsegs=%d\n", txdata->map->dm_nsegs);
        txdata->m = m; /* mbuf will be freed in iwm_cmd_done() */
        paddr = seg.location;
    } else {
        cmd = &ring->cmd[idx];
        paddr = txdata->cmd_paddr;
    }
    
    if (is_narrow) {
        cmd->hdr.cmd = iwx_cmd_opcode(code);
        cmd->hdr.group_id = group_id;
        cmd->hdr.qid = ring->qid;
        cmd->hdr.idx = idx;
        data = cmd->data;
    } else {
        cmd->hdr_wide.cmd = iwx_cmd_opcode(code);
        cmd->hdr_wide.group_id = group_id;
        cmd->hdr_wide.qid = ring->qid;
        cmd->hdr_wide.idx = idx;
        cmd->hdr_wide.length = htole16(paylen);
        cmd->hdr_wide.reserved = htole16(0);
        cmd->hdr_wide.version = iwx_cmd_version(code);
        data = cmd->data_wide;
    }
    
    for (i = 0, off = 0; i < nitems(hcmd->data); i++) {
        if (hcmd->len[i] == 0)
            continue;
        memcpy(data + off, hcmd->data[i], hcmd->len[i]);
        off += hcmd->len[i];
    }
    KASSERT(off == paylen, "off == paylen");
    if (paylen > datasz && !bus_dmamap_write(txdata->map, txdata->m)) {
        mbuf_freem(txdata->m);
        txdata->m = nullptr;
        err = EIO;
        goto out;
    }

    
    desc->tbs[0].tb_len = htole16(MIN(hdrlen + paylen, IWX_FIRST_TB_SIZE));
    addr = htole64(paddr);
    memcpy(&desc->tbs[0].addr, &addr, sizeof(addr));
    if (hdrlen + paylen > IWX_FIRST_TB_SIZE) {
        desc->tbs[1].tb_len = htole16(hdrlen + paylen -
                                      IWX_FIRST_TB_SIZE);
        addr = htole64(paddr + IWX_FIRST_TB_SIZE);
        memcpy(&desc->tbs[1].addr, &addr, sizeof(addr));
        desc->num_tbs = htole16(2);
    } else
        desc->num_tbs = htole16(1);

    /* Dedicated MAC_CONTEXT capture: exact header+payload the FW receives. */
#ifdef AIRPORT_WCL
    if (iwx_cmd_opcode(code) == IWX_MAC_CONTEXT_CMD) {
        uint32_t capn = MIN(hdrlen + paylen, IWX_MACCTX_CAP_MAX);
        memcpy(sc->sc_macctx_cap, cmd, capn);
        sc->sc_macctx_cap_len = (uint16_t)(hdrlen + paylen);
        sc->sc_macctx_cap_hdrlen = (uint16_t)hdrlen;
        sc->sc_macctx_cap_tb0 = le16toh(desc->tbs[0].tb_len);
        sc->sc_macctx_cap_tb1 = (le16toh(desc->num_tbs) & 0x1f) >= 2 ?
            le16toh(desc->tbs[1].tb_len) : 0;
        sc->sc_macctx_cap_gen = sc->sc_generation;
        __sync_add_and_fetch(&sc->sc_macctx_cap_seq, 1);
    }
#endif
    
    
    //    if (paylen > datasz) {
    //        bus_dmamap_sync(sc->sc_dmat, txdata->map, 0,
    //            hdrlen + paylen, BUS_DMASYNC_PREWRITE);
    //    } else {
    //        bus_dmamap_sync(sc->sc_dmat, ring->cmd_dma.map,
    //            (char *)(void *)cmd - (char *)(void *)ring->cmd_dma.vaddr,
    //            hdrlen + paylen, BUS_DMASYNC_PREWRITE);
    //    }
    //    bus_dmamap_sync(sc->sc_dmat, ring->desc_dma.map,
    //        (char *)(void *)desc - (char *)(void *)ring->desc_dma.vaddr,
    //        sizeof (*desc), BUS_DMASYNC_PREWRITE);
    /* Kick command ring. */
    DPRINTF(("%s: Sending command (%.2x.%.2x), %d bytes at [%d]:%d%s\n",
        __func__, group_id, cmd->hdr.cmd, paylen, cmd->hdr.idx,
        cmd->hdr.qid, is_narrow ? " narrow" : ""));
    txdata->flags |= IWX_TXDATA_FLAG_CMD_PENDING;
    if (!async)
        txdata->flags |= IWX_TXDATA_FLAG_CMD_WAITING;
    ring->queued++;
    ring->cur = (ring->cur + 1) % getTxQueueSize();
    IWX_WRITE(sc, IWX_HBUS_TARG_WRPTR, ring->qid << 16 | ring->cur);
    
    if (!async) {
        clock_interval_to_deadline(1, kSecondScale,
            reinterpret_cast<uint64_t *>(&deadline));
        while (generation == sc->sc_generation &&
            (txdata->flags & IWX_TXDATA_FLAG_CMD_PENDING)) {
            int result = getMainCommandGate()->commandSleep(desc, deadline, THREAD_UNINT);
            if (result != THREAD_AWAKENED) {
                if (txdata->flags & IWX_TXDATA_FLAG_CMD_PENDING)
                    err = (result == THREAD_TIMED_OUT) ? EWOULDBLOCK : EINTR;
                break;
            }
        }
        /* Reset owns the old buffers, including after a timed-out sleep. */
#ifdef AIRPORT_VTD
        if (epoch != dmaEpoch) {
            sc->sc_cmd_error_stage = IWX_CMD_STAGE_DMA_EPOCH;
            return ENXIO;
        }
#endif
        if (generation != sc->sc_generation) {
            sc->sc_cmd_error_stage = IWX_CMD_STAGE_GENERATION;
            return ENXIO;
        }
        txdata->flags &= ~IWX_TXDATA_FLAG_CMD_WAITING;
        if (!err) {
            hcmd->resp_pkt = (struct iwx_rx_packet *)sc->sc_cmd_resp_pkt[idx];
            sc->sc_cmd_resp_pkt[idx] = NULL;
            sc->sc_cmd_resp_len[idx] = 0;
        }
    }
out:
    if (err) {
        ::free(sc->sc_cmd_resp_pkt[idx]);
        sc->sc_cmd_resp_pkt[idx] = NULL;
        sc->sc_cmd_resp_len[idx] = 0;
    }
    return err;
}

int ItlIwx::
iwx_send_cmd_pdu(struct iwx_softc *sc, uint32_t id, uint32_t flags,
                 uint16_t len, const void *data)
{
    struct iwx_host_cmd cmd = {
        .id = id,
        .len = { len, },
        .data = { data, },
        .flags = flags,
    };
    
    return iwx_send_cmd(sc, &cmd);
}

int ItlIwx::
iwx_send_cmd_status(struct iwx_softc *sc, struct iwx_host_cmd *cmd,
                    uint32_t *status)
{
    struct iwx_rx_packet *pkt;
    struct iwx_cmd_response *resp;
    int err, resp_len;
    
    KASSERT((cmd->flags & IWX_CMD_WANT_RESP) == 0, "(cmd->flags & IWX_CMD_WANT_RESP) == 0");
    cmd->flags |= IWX_CMD_WANT_RESP;
    cmd->resp_pkt_len = sizeof(*pkt) + sizeof(*resp);
    
    err = iwx_send_cmd(sc, cmd);
    if (err)
        return err;
    
    pkt = cmd->resp_pkt;
    if (pkt == NULL || (pkt->hdr.group_id & IWX_CMD_FAILED_MSK)) {
#ifdef AIRPORT_WCL
        iwx_record_diagnostic(sc, "command-response-failed", __FUNCTION__, __LINE__, EIO, cmd->id);
        iwx_publish_diagnostics(sc);
#endif
        iwx_free_resp(sc, cmd);
        return EIO;
    }
    
    resp_len = iwx_rx_packet_payload_len(pkt);
    if (resp_len != sizeof(*resp)) {
#ifdef AIRPORT_WCL
        iwx_record_diagnostic(sc, "command-response-length", __FUNCTION__, __LINE__, EIO, cmd->id);
        iwx_publish_diagnostics(sc);
#endif
        iwx_free_resp(sc, cmd);
        return EIO;
    }
    
    resp = (struct iwx_cmd_response *)pkt->data;
    *status = le32toh(resp->status);
    iwx_free_resp(sc, cmd);
    return err;
}

int ItlIwx::
iwx_send_cmd_pdu_status(struct iwx_softc *sc, uint32_t id, uint16_t len,
                        const void *data, uint32_t *status)
{
    struct iwx_host_cmd cmd = {
        .id = id,
        .len = { len, },
        .data = { data, },
    };
    
    return iwx_send_cmd_status(sc, &cmd, status);
}

void ItlIwx::
iwx_free_resp(struct iwx_softc *sc, struct iwx_host_cmd *hcmd)
{
    KASSERT((hcmd->flags & (IWX_CMD_WANT_RESP)) == IWX_CMD_WANT_RESP, "(hcmd->flags & (IWX_CMD_WANT_RESP)) == IWX_CMD_WANT_RESP");
    ::free(hcmd->resp_pkt);
    hcmd->resp_pkt = NULL;
}

void ItlIwx::
iwx_cmd_done(struct iwx_softc *sc, int qid, int idx, int code)
{
    struct iwx_tx_ring *ring = &sc->txq[IWX_DQA_CMD_QUEUE];
    struct iwx_tx_data *data;
    
    if (qid != IWX_DQA_CMD_QUEUE || idx < 0 || idx >= ring->ring_count) {
        return;    /* Not a command ack. */
    }
    
    data = &ring->data[idx];
    if (!(data->flags & IWX_TXDATA_FLAG_CMD_PENDING))
        return;
    data->flags &= ~IWX_TXDATA_FLAG_CMD_PENDING;
    
    if (data->m != NULL) {
        //        bus_dmamap_sync(sc->sc_dmat, data->map, 0,
        //            data->map->dm_mapsize, BUS_DMASYNC_POSTWRITE);
        //        bus_dmamap_unload(sc->sc_dmat, data->map);
        mbuf_freem(data->m);
        data->m = NULL;
    }
    getMainCommandGate()->commandWakeup(&ring->desc[idx]);
    
    DPRINTF(("%s: command 0x%x done\n", __func__, code));
    if (ring->queued == 0) {
        DPRINTF(("%s: unexpected firmware response to command 0x%x\n",
                 DEVNAME(sc), code));
    } else if (ring->queued > 0)
        ring->queued--;
}

uint32_t ItlIwx::
iwx_get_tx_ant(struct iwx_softc *sc, struct ieee80211_node *ni,
                               const struct iwx_rate *rinfo, int type, struct ieee80211_frame *wh)
{
    return ((1 << sc->sc_mgmt_last_antenna_idx) << IWX_RATE_MCS_ANT_POS);
}

void ItlIwx::
iwx_toggle_tx_ant(struct iwx_softc *sc, uint8_t *ant)
{
    uint8_t valid = iwx_fw_valid_tx_ant(sc);
    int i;
    uint8_t ind = *ant; 
    
    for (i = 0; i < IWX_RATE_MCS_ANT_NUM; i++) {
        ind = (ind + 1) % IWX_RATE_MCS_ANT_NUM;
        if (valid & (1 << ind)) {
            *ant = ind;
            break;
        }
    }
}

/*
 * Fill in various bit for management frames, and leave them
 * unfilled for data frames (firmware takes care of that).
 * Return the selected TX rate.
 */
const struct iwx_rate *ItlIwx::
iwx_tx_fill_cmd(struct iwx_softc *sc, struct iwx_node *in,
                struct ieee80211_frame *wh, uint32_t *flags, uint32_t *rate_n_flags)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = &in->in_ni;
    struct ieee80211_rateset *rs = &ni->ni_rates;
    const struct iwx_rate *rinfo;
    int type = wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
    int min_ridx = iwx_rval2ridx(ieee80211_min_basic_rate(ic));
    int ridx, rate_flags;
    uint8_t cmdver;
    uint8_t hwrate;

    *flags = 0;
    if (IEEE80211_IS_MULTICAST(wh->i_addr1) ||
        type != IEEE80211_FC0_TYPE_DATA) {
        /* for non-data, use the lowest supported rate */
        ridx = min_ridx;
        *flags |= IWX_TX_FLAGS_CMD_RATE;
    } else if (ic->ic_fixed_mcs != -1) {
        ridx = sc->sc_fixed_ridx;
        *flags |= IWX_TX_FLAGS_CMD_RATE;
    } else if (ic->ic_fixed_rate != -1) {
        ridx = sc->sc_fixed_ridx;
        *flags |= IWX_TX_FLAGS_CMD_RATE;
    } else if (ni->ni_flags & IEEE80211_NODE_HT) {
        ridx = iwx_mcs2ridx[ni->ni_txmcs];
        return &iwx_rates[ridx];
    } else {
        uint8_t rval;
        rval = (rs->rs_rates[ni->ni_txrate] & IEEE80211_RATE_VAL);
        ridx = iwx_rval2ridx(rval);
        if (ridx < min_ridx)
            ridx = min_ridx;
        return &iwx_rates[ridx];
    }
    
    rinfo = &iwx_rates[ridx];
    
    rate_flags = iwx_get_tx_ant(sc, ni, rinfo, type, wh);
    
    hwrate = rinfo->plcp;
    cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_TX_CMD);
    if (cmdver > 8 && cmdver != IWX_FW_CMD_VER_UNKNOWN) {
        if (IWX_RIDX_IS_CCK(ridx)) {
            rate_flags |= IWX_RATE_MCS_CCK_MSK;
            hwrate = ridx;
        } else {
            rate_flags |= IWX_RATE_MCS_LEGACY_OFDM_MSK;
            hwrate = iwx_rate2idx(iwx_ridx2rate(rs, ridx) & IEEE80211_RATE_VAL);
        }
    } else if (IWX_RIDX_IS_CCK(ridx))
        rate_flags |= IWX_RATE_MCS_CCK_MSK_V1;
    XYLog("%s hwrate: %d ridx: %d rate: %d minrate: %d\n", __FUNCTION__, hwrate, ridx, iwx_ridx2rate(rs, ridx) & IEEE80211_RATE_VAL, ieee80211_min_basic_rate(ic));
    *rate_n_flags = htole32(rate_flags | hwrate);
    
    return rinfo;
}

void ItlIwx::
iwx_tx_update_byte_tbl(struct iwx_softc *sc, struct iwx_tx_ring *txq, int idx, uint16_t byte_cnt,
                       uint16_t num_tbs)
{
    uint8_t filled_tfd_size, num_fetch_chunks;
    uint16_t len = byte_cnt;
    uint16_t bc_ent;
    
    filled_tfd_size = offsetof(struct iwx_tfh_tfd, tbs) +
    num_tbs * sizeof(struct iwx_tfh_tb);
    /*
     * filled_tfd_size contains the number of filled bytes in the TFD.
     * Dividing it by 64 will give the number of chunks to fetch
     * to SRAM- 0 for one chunk, 1 for 2 and so on.
     * If, for example, TFD contains only 3 TBs then 32 bytes
     * of the TFD are used, and only one chunk of 64 bytes should
     * be fetched
     */
    num_fetch_chunks = howmany(filled_tfd_size, 64) - 1;
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
        struct iwx_gen3_bc_tbl *scd_bc_tbl_gen3 = (struct iwx_gen3_bc_tbl *)txq->bc_tbl.vaddr;
        
        /* Starting from AX210, the HW expects bytes */
        bc_ent = htole16(len | (num_fetch_chunks << 14));
        scd_bc_tbl_gen3->tfd_offset[idx] = bc_ent;
    } else {
        struct iwx_agn_scd_bc_tbl *scd_bc_tbl = (struct iwx_agn_scd_bc_tbl *)txq->bc_tbl.vaddr;
        
        /* Before AX210, the HW expects DW */
        len = howmany(len, 4);
        bc_ent = htole16(len | (num_fetch_chunks << 12));
        scd_bc_tbl->tfd_offset[idx] = bc_ent;
    }
}

/*
 * A-MSDU subframe construction adapted from Linux net/mac80211/tx.c
 * ieee80211_amsdu_prepare_head()/ieee80211_amsdu_aggregate().
 * Copyright (C) 2018-2024 Intel Corporation. GPL-2.0-only.
 * Queue and buffer operations use the macOS mbuf/IOPacketQueue APIs.
 */
static int
iwx_amsdu_append(mbuf_t aggregate, size_t offset, const struct ether_header *eth,
    mbuf_t packet, size_t payload_offset, size_t payload_length, bool add_snap)
{
    struct ether_header subframe = *eth;
    subframe.ether_type = htons(payload_length + (add_snap ? LLC_SNAPFRAMELEN : 0));
    int err = mbuf_copyback(aggregate, offset, sizeof(subframe), &subframe, MBUF_DONTWAIT);
    if (err)
        return err;
    offset += sizeof(subframe);
    if (add_snap) {
        struct llc snap = {};
        snap.llc_dsap = snap.llc_ssap = LLC_SNAP_LSAP;
        snap.llc_control = LLC_UI;
        snap.llc_snap.ether_type = eth->ether_type;
        err = mbuf_copyback(aggregate, offset, LLC_SNAPFRAMELEN, &snap, MBUF_DONTWAIT);
        if (err)
            return err;
        offset += LLC_SNAPFRAMELEN;
    }
    uint8_t bytes[256];
    while (payload_length) {
        size_t length = MIN(sizeof(bytes), payload_length);
        err = mbuf_copydata(packet, payload_offset, length, bytes);
        if (!err)
            err = mbuf_copyback(aggregate, offset, length, bytes, MBUF_DONTWAIT);
        if (err)
            return err;
        offset += length;
        payload_offset += length;
        payload_length -= length;
    }
    return 0;
}

static bool
iwx_amsdu_ip_packet(mbuf_t packet, uint16_t type, size_t offset)
{
    size_t minimum = type == htons(ETHERTYPE_IP) ? 20 :
        type == htons(ETHERTYPE_IPV6) ? 40 : 0;
    mbuf_tso_request_flags_t tso = 0;
    uint32_t segment_size = 0;
    return minimum && mbuf_pkthdr_len(packet) >= offset + minimum &&
        mbuf_get_tso_requested(packet, &tso, &segment_size) == 0 && !tso;
}

static mbuf_t
iwx_tx_amsdu(struct iwx_softc *sc, mbuf_t packet, struct ieee80211_node *ni,
    struct iwx_node *tx_in, const struct ether_header *addresses, uint8_t tid,
    unsigned *subframes)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_frame *wh = mtod(packet, struct ieee80211_frame *);
    *subframes = 1;
    if (!(ic->ic_caps & IEEE80211_C_TX_AMSDU) || ic->ic_opmode != IEEE80211_M_STA ||
        ic->ic_state != IEEE80211_S_RUN || !ni->ni_port_valid ||
        tid >= IWX_MAX_TID_COUNT || !ieee80211_has_qos(wh) ||
        (wh->i_fc[1] & IEEE80211_FC1_DIR_MASK) != IEEE80211_FC1_DIR_TODS ||
        !(wh->i_fc[1] & IEEE80211_FC1_PROTECTED) ||
        (ieee80211_get_qos(wh) & (IEEE80211_QOS_AMSDU | IEEE80211_QOS_ACK_POLICY_NOACK)) ||
        ni->ni_tx_ba[tid].ba_state != IEEE80211_BA_AGREED ||
        !(ni->ni_tx_ba[tid].ba_params & IEEE80211_ADDBA_AMSDU) ||
        IEEE80211_IS_MULTICAST(addresses->ether_dhost))
        return packet;
    size_t hdrlen = ieee80211_get_hdrlen(wh);
    if (hdrlen != sizeof(struct ieee80211_qosframe))
        return packet;
    if (ni->ni_rsncipher != IEEE80211_CIPHER_CCMP)
        return packet;
    int s = splnet();
    uint16_t max_mpdu = tx_in->in_max_mpdu_len;
    uint16_t limit = tx_in->in_amsdu_size;
    bool enabled = tx_in->in_amsdu_generation == sc->sc_generation &&
        (tx_in->in_amsdu_tids & (1U << tid));
    splx(s);
    /* Leave room for the CCMP IV, MIC and FCS added by the existing TX path. */
    size_t overhead = hdrlen + 8 + 8 + 4;
    if (!enabled || limit < 2000 || max_mpdu <= overhead)
        return packet;
    limit = MIN(limit, max_mpdu - overhead);
    size_t body_length = mbuf_pkthdr_len(packet) - hdrlen;
    struct llc snap;
    if (mbuf_copydata(packet, hdrlen, LLC_SNAPFRAMELEN, &snap) != 0 ||
        snap.llc_dsap != LLC_SNAP_LSAP || snap.llc_ssap != LLC_SNAP_LSAP ||
        !iwx_amsdu_ip_packet(packet, snap.llc_snap.ether_type, hdrlen + LLC_SNAPFRAMELEN))
        return packet;
    size_t length = sizeof(struct ether_header) + body_length;
    if (length >= limit)
        return packet;
    struct ether_header first = *addresses;
    first.ether_type = snap.llc_snap.ether_type;
    mbuf_t aggregate = NULL;
    size_t allocation = hdrlen + limit;
    for (;;) {
        mbuf_t next = ifq_dequeue(&ic->ic_if.if_snd);
        if (!next)
            break;
        struct ether_header eth;
        size_t next_length = mbuf_pkthdr_len(next);
        size_t pad = (-length) & 3;
        bool compatible = next_length >= sizeof(eth) &&
            mbuf_copydata(next, 0, sizeof(eth), &eth) == 0 &&
            IEEE80211_ADDR_EQ(eth.ether_dhost, first.ether_dhost) &&
            IEEE80211_ADDR_EQ(eth.ether_shost, first.ether_shost) &&
            iwx_amsdu_ip_packet(next, eth.ether_type, sizeof(eth)) &&
            ieee80211_classify(ic, next) == tid;
        size_t subframe_length = next_length + LLC_SNAPFRAMELEN;
        if (!compatible || length + pad + subframe_length > limit) {
            ic->ic_if.if_snd.queue->lockPrepend(next);
            break;
        }
        if (!aggregate) {
            unsigned chunks = 1;
            if (mbuf_allocpacket(MBUF_DONTWAIT, allocation, &chunks, &aggregate) != 0) {
                ic->ic_if.if_snd.queue->lockPrepend(next);
                break;
            }
            mbuf_setlen(aggregate, allocation);
            mbuf_pkthdr_setlen(aggregate, allocation);
            mbuf_outbound_finalize(packet, first.ether_type == htons(ETHERTYPE_IP) ?
                AF_INET : AF_INET6, hdrlen + LLC_SNAPFRAMELEN);
            if (mbuf_copyback(aggregate, 0, hdrlen, mtod(packet, void *), MBUF_DONTWAIT) ||
                iwx_amsdu_append(aggregate, hdrlen, &first, packet, hdrlen, body_length, false)) {
                ic->ic_if.if_snd.queue->lockPrepend(next);
                mbuf_freem(aggregate);
                return packet;
            }
        }
        mbuf_outbound_finalize(next, eth.ether_type == htons(ETHERTYPE_IP) ?
            AF_INET : AF_INET6, sizeof(eth));
        const uint8_t padding[3] = {};
        if ((pad && mbuf_copyback(aggregate, hdrlen + length, pad, padding, MBUF_DONTWAIT)) ||
            iwx_amsdu_append(aggregate, hdrlen + length + pad, &eth, next,
                sizeof(eth), next_length - sizeof(eth), true)) {
            ic->ic_if.if_snd.queue->lockPrepend(next);
            break;
        }
#if NBPFILTER > 0
        if (ic->ic_if.if_bpf != NULL)
            bpf_mtap(ic->ic_if.if_bpf, next, BPF_DIRECTION_OUT);
#endif
        mbuf_freem(next);
        length += pad + subframe_length;
        ++*subframes;
    }
    if (*subframes == 1) {
        if (aggregate)
            mbuf_freem(aggregate);
        return packet;
    }
    mbuf_adj(aggregate, -int(allocation - (hdrlen + length)));
    struct ieee80211_qosframe *qwh = mtod(aggregate, struct ieee80211_qosframe *);
    uint16_t qos = ieee80211_get_qos((struct ieee80211_frame *)qwh);
    LE_WRITE_2(qwh->i_qos, qos | IEEE80211_QOS_AMSDU);
    /* Linux vif.cfg.ap_addr is the AP MLD address for an MLO association. */
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (ic->ic_wcl_peer_is_mlo)
        IEEE80211_ADDR_COPY(qwh->i_addr3, ni->ni_mld_addr);
    else
#endif
        IEEE80211_ADDR_COPY(qwh->i_addr3, qwh->i_addr1);
    mbuf_freem(packet);
    return aggregate;
}

int ItlIwx::
iwx_tx(struct iwx_softc *sc, mbuf_t m, struct ieee80211_node *ni, int ac)
{
    if (sc->sc_flags & (IWX_FLAG_SHUTDOWN | IWX_FLAG_HW_ERR | IWX_FLAG_RFKILL)) {
        mbuf_freem(m);
        return ENXIO;
    }
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ni;
    struct iwx_tx_ring *ring;
    struct iwx_tx_data *data;
    struct iwx_tfh_tfd *desc;
    struct iwx_device_cmd *cmd;
    struct iwx_tx_cmd_gen2 *tx_gen2;
    struct iwx_tx_cmd_gen3 *tx_gen3;
    struct iwx_node *tx_in = in;
    struct ieee80211_frame *wh;
    struct ether_header amsdu_addresses = {};
    unsigned amsdu_subframes = 1;
    struct ieee80211_key *k = NULL;
    const struct iwx_rate *rinfo;
    uint64_t paddr;
    u_int hdrlen;
    IOPhysicalSegment *seg;
    IOPhysicalSegment segs[IWX_TFH_NUM_TBS - 2];
    int nsegs = 0;
    uint32_t flags = 0, rate_n_flags = 0;
    uint16_t offload_assist = 0;
    uint16_t cmd_size = 0;
    uint16_t tb1_len;

    uint16_t num_tbs;
    uint8_t tid, type, subtype;
    int i, totlen;
    int qid = IWX_INVALID_QUEUE;
    int idx;
    wh = mtod(m, struct ieee80211_frame *);

    type = wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
    subtype = wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK;
    if (type == IEEE80211_FC0_TYPE_DATA &&
        (wh->i_fc[1] & IEEE80211_FC1_DIR_MASK) == IEEE80211_FC1_DIR_TODS) {
        IEEE80211_ADDR_COPY(amsdu_addresses.ether_dhost, wh->i_addr3);
        IEEE80211_ADDR_COPY(amsdu_addresses.ether_shost, wh->i_addr2);
    }
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (sc->sc_use_mld_api && ic->ic_wcl_peer_is_mlo &&
        ic->ic_mld_link_count > 1 &&
        (sc->sc_flags & IWX_FLAG_STA_ACTIVE) &&
        ic->ic_state == IEEE80211_S_RUN &&
        (type == IEEE80211_FC0_TYPE_MGT ||
         (type == IEEE80211_FC0_TYPE_DATA &&
          (wh->i_fc[1] & IEEE80211_FC1_DIR_MASK) ==
            IEEE80211_FC1_DIR_TODS))) {
        /*
         * Frames go out on the primary link. With EMLSR both links are active
         * but the radio serves one at a time, and alternating between them
         * would pay the transition delay on every frame.
         */
        uint8_t link_slot = sc->sc_mld_primary_link;

        if (link_slot < ic->ic_mld_link_count &&
            (sc->sc_mld_active_links & (1U << link_slot))) {
            struct ieee80211_mld_link_info *link =
                &ic->ic_mld_links[link_slot];
            if (link->ni != NULL &&
                (link_slot == 0 || link->assoc_accepted)) {
                if (type == IEEE80211_FC0_TYPE_MGT) {
                    if (!IEEE80211_IS_MULTICAST(wh->i_addr1))
                        IEEE80211_ADDR_COPY(wh->i_addr1,
                            link->ni->ni_bssid);
                    IEEE80211_ADDR_COPY(wh->i_addr3,
                        link->ni->ni_bssid);
                } else {
                    IEEE80211_ADDR_COPY(wh->i_addr1,
                        link->ni->ni_bssid);
                }
                IEEE80211_ADDR_COPY(wh->i_addr2, link->local_addr);
                tx_in = (struct iwx_node *)link->ni;
            }
        }
    }
#endif
#ifdef AIRPORT_WCL
    const int trafficAC = ieee80211_has_qos(wh) ?
        ieee80211_wcl_ac(ieee80211_get_qos(wh) & IEEE80211_QOS_TID) : EDCA_AC_BE;
#endif
    if (type == IEEE80211_FC0_TYPE_CTL)
        hdrlen = sizeof(struct ieee80211_frame_min);
    else
        hdrlen = ieee80211_get_hdrlen(wh);
    
    tid = IWX_MGMT_TID;
    qid = sc->first_data_qid;

    /* iwl_mvm_tx_mpdu selects data TIDs independently of BA state. */
    if (sc->sc_use_mld_api && type == IEEE80211_FC0_TYPE_DATA &&
        !(subtype & IEEE80211_FC0_SUBTYPE_NODATA)) {
        tid = ieee80211_has_qos(wh) ?
            ieee80211_get_qos(wh) & IEEE80211_QOS_TID : 0;
        if (tid >= IWX_MAX_TID_COUNT ||
            sc->sc_tid_data[tid].qid == IWX_INVALID_QUEUE) {
            mbuf_freem(m);
            return ENXIO;
        }
        qid = sc->sc_tid_data[tid].qid;
    } else if (!sc->sc_use_mld_api && ieee80211_has_qos(wh)) {
        struct ieee80211_tx_ba *ba;
        uint16_t qos = ieee80211_get_qos(wh);
        tid = qos & IEEE80211_QOS_TID;

        ba = &ni->ni_tx_ba[tid];
        if (!IEEE80211_IS_MULTICAST(wh->i_addr1) &&
            type == IEEE80211_FC0_TYPE_DATA &&
            subtype != IEEE80211_FC0_SUBTYPE_NODATA &&
            sc->sc_tid_data[tid].qid != 0 &&
            sc->sc_tid_data[tid].qid != IWX_INVALID_QUEUE &&
            ba->ba_state == IEEE80211_BA_AGREED) {
            qid = sc->sc_tid_data[tid].qid;
        }
    }

#ifdef AIRPORT_VTD
    if (dmaDetaching || qid < 0 || qid >= nitems(sc->txq)) {
        mbuf_freem(m);
        return ENXIO;
    }
#endif
    ring = &sc->txq[qid];
    if (ring->ring_count == 0) {
        mbuf_freem(m);
        return EINVAL;
    }
    idx = (ring->cur & (ring->ring_count - 1));
#ifdef AIRPORT_VTD
    if (!ring->desc || ring->data[idx].m || ring->queued >= ring->ring_count - 1) {
        mbuf_freem(m);
        return ENOBUFS;
    }
#endif
    desc = &ring->desc[idx];
    memset(desc, 0, sizeof(*desc));
    data = &ring->data[idx];
    
    cmd = &ring->cmd[idx];
    cmd->hdr.cmd = IWX_TX_CMD;
    cmd->hdr.group_id = 0;
    cmd->hdr.qid = ring->qid;
    cmd->hdr.idx = idx;
    
    if (type == IEEE80211_FC0_TYPE_DATA && !(subtype & IEEE80211_FC0_SUBTYPE_NODATA)) {
        m = iwx_tx_amsdu(sc, m, ni, tx_in, &amsdu_addresses, tid, &amsdu_subframes);
        wh = mtod(m, struct ieee80211_frame *);
    }
    rinfo = iwx_tx_fill_cmd(sc, tx_in, wh, &flags, &rate_n_flags);
    
#if NBPFILTER > 0
    if (sc->sc_drvbpf != NULL) {
        struct iwx_tx_radiotap_header *tap = &sc->sc_txtap;
        uint16_t chan_flags;
        
        tap->wt_flags = 0;
        tap->wt_chan_freq = htole16(tx_in->in_ni.ni_chan->ic_freq);
        chan_flags = tx_in->in_ni.ni_chan->ic_flags;
        if (ic->ic_curmode != IEEE80211_MODE_11N)
            chan_flags &= ~IEEE80211_CHAN_HT;
        tap->wt_chan_flags = htole16(chan_flags);
        if ((tx_in->in_ni.ni_flags & IEEE80211_NODE_HT) &&
            !IEEE80211_IS_MULTICAST(wh->i_addr1) &&
            type == IEEE80211_FC0_TYPE_DATA &&
            rinfo->ht_plcp != IWX_RATE_HT_SISO_MCS_INV_PLCP) {
            tap->wt_rate = (0x80 | rinfo->ht_plcp);
        } else
            tap->wt_rate = rinfo->rate;
        if ((ic->ic_flags & IEEE80211_F_WEPON) &&
            (wh->i_fc[1] & IEEE80211_FC1_PROTECTED))
            tap->wt_flags |= IEEE80211_RADIOTAP_F_WEP;
        
        bpf_mtap_hdr(sc->sc_drvbpf, tap, sc->sc_txtap_len,
                     m, BPF_DIRECTION_OUT);
    }
#endif
    
    if (wh->i_fc[1] & IEEE80211_FC1_PROTECTED) {
        k = ieee80211_get_txkey(ic, wh, ni);
        if (k->k_cipher != IEEE80211_CIPHER_CCMP) {
            if ((m = ieee80211_encrypt(ic, m, k)) == NULL)
                return ENOBUFS;
            /* 802.11 header may have moved. */
            wh = mtod(m, struct ieee80211_frame *);
            flags |= htole32(IWX_TX_FLAGS_ENCRYPT_DIS);
        } else {
            k->k_tsc++;
            /* Hardware increments PN internally and adds IV. */
        }
    } else
        flags |= htole32(IWX_TX_FLAGS_ENCRYPT_DIS);
    //    totlen = m->m_pkthdr.len;
    totlen = (int)mbuf_pkthdr_len(m);
    
    offload_assist = itlTxOffloadHeader(hdrlen, amsdu_subframes > 1);
    
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
        tx_gen3 = (struct iwx_tx_cmd_gen3 *)cmd->data;
        
        cmd_size = sizeof(*tx_gen3);
        memset(tx_gen3, 0, cmd_size);
        
        tx_gen3->len = htole16(totlen);
        tx_gen3->offload_assist = htole32(offload_assist);
        /* Copy 802.11 header in TX command. */
        memcpy(((uint8_t *)tx_gen3) + sizeof(*tx_gen3), wh, hdrlen);
        tx_gen3->flags = htole16(flags);
        tx_gen3->rate_n_flags = htole32(rate_n_flags);
    } else {
        tx_gen2 = (struct iwx_tx_cmd_gen2 *)cmd->data;
        
        cmd_size = sizeof(*tx_gen2);
        memset(tx_gen2, 0, cmd_size);
        tx_gen2->len = htole16(totlen);
        tx_gen2->offload_assist = htole16(offload_assist);
        /* Copy 802.11 header in TX command. */
        memcpy(((uint8_t *)tx_gen2) + sizeof(*tx_gen2), wh, hdrlen);
        tx_gen2->flags = htole32(flags);
        tx_gen2->rate_n_flags = htole32(rate_n_flags);
    }
    
    /* Trim 802.11 header. */
    mbuf_adj(m, hdrlen);
    
    nsegs = bus_dmamap_packet(data->map, m, &segs[0], IWX_TFH_NUM_TBS - 2, false);
    if (nsegs == 0) {
        XYLog("%s: can't map mbuf (error %d)\n", DEVNAME(sc),
              nsegs);
        mbuf_freem(m);
        return ENOMEM;
    }
    data->m = m;
    data->in = in;
    data->type = type;

    DPRINTFN(3, ("sending data: 嘤嘤嘤 tid=%d qid=%d idx=%d queued=%d len=%d nsegs=%d flags=0x%08x rate_n_flags=0x%08x offload_assist=%u\n",
          tid, ring->qid, ring->cur, ring->queued, totlen, nsegs, le32toh(flags),
          le32toh(rate_n_flags), offload_assist));
    
    /* Fill TX descriptor. */
    num_tbs = 2 + nsegs;
    desc->num_tbs = htole16(num_tbs);
    
    desc->tbs[0].tb_len = htole16(IWX_FIRST_TB_SIZE);
    paddr = htole64(data->cmd_paddr);
    memcpy(&desc->tbs[0].addr, &paddr, sizeof(paddr));
    if (data->cmd_paddr >> 32 != (data->cmd_paddr + le32toh(desc->tbs[0].tb_len)) >> 32)
        DPRINTF(("%s: TB0 crosses 32bit boundary\n", __func__));
    /* Linux iwl_txq_gen2_build_tx() pads TB1 only when the frame is not an A-MSDU. */
    tb1_len = sizeof(struct iwx_cmd_header) + cmd_size + hdrlen - IWX_FIRST_TB_SIZE;
    if (amsdu_subframes == 1)
        tb1_len = _ALIGN(tb1_len, 4);
    desc->tbs[1].tb_len = htole16(tb1_len);
    paddr = htole64(data->cmd_paddr + IWX_FIRST_TB_SIZE);
    memcpy(&desc->tbs[1].addr, &paddr, sizeof(paddr));
    
    if (data->cmd_paddr >> 32 != (data->cmd_paddr + le32toh(desc->tbs[1].tb_len)) >> 32)
        DPRINTF(("%s: TB1 crosses 32bit boundary\n", __func__));
    
    /* Other DMA segments are for data payload. */
    for (i = 0; i < nsegs; i++) {
        seg = &segs[i];
        desc->tbs[i + 2].tb_len = htole16(seg->length);
        paddr = htole64(seg->location);
        memcpy(&desc->tbs[i + 2].addr, &paddr, sizeof(paddr));
        if (data->cmd_paddr >> 32 != (data->cmd_paddr + le32toh(desc->tbs[i + 2].tb_len)) >> 32)
            DPRINTF(("%s: TB%d crosses 32bit boundary\n", __func__, i + 2));
//        XYLog("DMA segments index=%d location=0x%llx length=%llu", i, seg->location, seg->length);
    }
    
    //    bus_dmamap_sync(sc->sc_dmat, data->map, 0, data->map->dm_mapsize,
    //        BUS_DMASYNC_PREWRITE);
    //    bus_dmamap_sync(sc->sc_dmat, ring->cmd_dma.map,
    //        (char *)(void *)cmd - (char *)(void *)ring->cmd_dma.vaddr,
    //        sizeof (*cmd), BUS_DMASYNC_PREWRITE);
    //    bus_dmamap_sync(sc->sc_dmat, ring->desc_dma.map,
    //        (char *)(void *)desc - (char *)(void *)ring->desc_dma.vaddr,
    //        sizeof (*desc), BUS_DMASYNC_PREWRITE);
    
    iwx_tx_update_byte_tbl(sc, ring, idx, totlen, num_tbs);
    
    /* Kick TX ring. */
    ring->cur = (ring->cur + 1) % getTxQueueSize();
    IWX_WRITE(sc, IWX_HBUS_TARG_WRPTR, ring->qid << 16 | ring->cur);
    
    /* Mark TX ring as full if we reach a certain threshold. */
    if (++ring->queued > ring->hi_mark) {
//        XYLog("%s sc->qfullmsk is FULL qid=%d ring->cur=%d ring->queued=%d\n", __FUNCTION__, ring->qid, ring->cur, ring->queued);
        sc->qfullmsk.set(ring->qid);
    }
    
#ifdef AIRPORT_WCL
    if (type == IEEE80211_FC0_TYPE_DATA && !(subtype & IEEE80211_FC0_SUBTYPE_NODATA))
        ++ic->ic_wcl_tx_packets[trafficAC];
#endif
    return 0;
}

int ItlIwx::
iwx_flush_sta_tids(struct iwx_softc *sc, int sta_id, uint16_t tids)
{
    struct iwx_rx_packet *pkt;
    struct iwx_tx_path_flush_cmd_rsp *resp;
    struct iwx_tx_path_flush_cmd flush_cmd = {
        .sta_id = htole32(sta_id),
        .tid_mask = htole16(tids),
    };
    uint8_t notif_ver = iwx_lookup_notif_ver(sc, IWX_LONG_GROUP, IWX_TXPATH_FLUSH);
    struct iwx_host_cmd hcmd = {
        .id = IWX_TXPATH_FLUSH,
        .len = { sizeof(flush_cmd), },
        .data = { &flush_cmd, },
        .flags = notif_ver != IWX_FW_CMD_VER_UNKNOWN && notif_ver > 0 ?
            IWX_CMD_WANT_RESP : 0U,
        .resp_pkt_len = sizeof(*pkt) + sizeof(*resp),
    };
    int err, resp_len, i, num_flushed_queues;

    err = iwx_send_cmd(sc, &hcmd);
    if (err)
        return err;

    if (notif_ver == IWX_FW_CMD_VER_UNKNOWN || notif_ver == 0)
        return 0;

    pkt = hcmd.resp_pkt;
    if (!pkt || (pkt->hdr.group_id & IWX_CMD_FAILED_MSK)) {
        err = EIO;
        goto out;
    }

    resp_len = iwx_rx_packet_payload_len(pkt);
    if (resp_len != sizeof(*resp)) {
        err = EIO;
        goto out;
    }

    resp = (struct iwx_tx_path_flush_cmd_rsp *)pkt->data;
    if (le16toh(resp->sta_id) != sta_id) {
        err = EIO;
        goto out;
    }

    num_flushed_queues = le16toh(resp->num_flushed_queues);
    if (num_flushed_queues > IWX_TX_FLUSH_QUEUE_RSP) {
        err = EIO;
        goto out;
    }

    for (i = 0; i < num_flushed_queues; i++) {
        struct iwx_flush_queue_info *queue_info = &resp->queues[i];
        uint16_t tid = le16toh(queue_info->tid);
        uint16_t qid = le16toh(queue_info->queue_num);
        uint16_t read_before = le16toh(queue_info->read_before_flush);
        uint16_t read_after = le16toh(queue_info->read_after_flush);
        struct iwx_tx_ring *txq;

        if (qid >= nitems(sc->txq) || !sc->txq[qid].ring_count ||
            tid > IWX_MGMT_TID)
            continue;
        if (tid == IWX_MGMT_TID && qid != sc->first_data_qid)
            continue;
        txq = &sc->txq[qid];
        DPRINTFN(3, ("%s: flush sta=%d tid=%u qid=%u read-before=%u read-after=%u\n",
            __FUNCTION__, sta_id, tid, qid, read_before, read_after));
        iwx_ampdu_txq_advance(sc, txq,
            IWX_AGG_SSN_TO_TXQ_IDX(read_after, txq->ring_count));
    }
out:
    iwx_free_resp(sc, &hcmd);
    return err;
}

int ItlIwx::
iwx_flush_sta(struct iwx_softc *sc, struct iwx_node *in)
{
    int err, generation = sc->sc_generation;
    
    splassert(IPL_NET);
    
    sc->sc_flags |= IWX_FLAG_TXFLUSH;
    
    err = iwx_drain_sta(sc, in, 1);
    
    if (err)
        goto done;
    
    err = iwx_flush_sta_tids(sc, IWX_STATION_ID, 0xffff);
    if (err) {
        XYLog("%s: could not flush Tx path (error %d)\n",
               __FUNCTION__, err);
        goto done;
    }
    
    err = iwx_drain_sta(sc, in, 0);
    if (err)
        goto done;

done:
    if (generation == sc->sc_generation)
        sc->sc_flags &= ~IWX_FLAG_TXFLUSH;
    return err;
}

int ItlIwx::
iwx_drain_sta(struct iwx_softc *sc, struct iwx_node* in, int drain)
{
    if (sc->sc_use_mld_api)
        return 0;
    struct iwx_add_sta_cmd cmd;
    int err;
    uint32_t status;
    
    memset(&cmd, 0, sizeof(cmd));
    cmd.mac_id_n_color = htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id,
                                                         in->in_color));
    cmd.sta_id = IWX_STATION_ID;
    cmd.add_modify = IWX_STA_MODE_MODIFY;
    cmd.station_flags = drain ? htole32(IWX_STA_FLG_DRAIN_FLOW) : 0;
    cmd.station_flags_msk = htole32(IWX_STA_FLG_DRAIN_FLOW);
    
    status = IWX_ADD_STA_SUCCESS;
    err = iwx_send_cmd_pdu_status(sc, IWX_ADD_STA,
                                  sizeof(cmd), &cmd, &status);
    if (err) {
        printf("%s: could not update sta (error %d)\n",
               DEVNAME(sc), err);
        return err;
    }
    
    switch (status & IWX_ADD_STA_STATUS_MASK) {
        case IWX_ADD_STA_SUCCESS:
            break;
        default:
            err = EIO;
            printf("%s: Couldn't %s draining for station\n",
                   DEVNAME(sc), drain ? "enable" : "disable");
            break;
    }
    
    return err;
}

#define IWX_POWER_KEEP_ALIVE_PERIOD_SEC    25

int ItlIwx::
iwx_beacon_filter_send_cmd(struct iwx_softc *sc,
                           struct iwx_beacon_filter_cmd *cmd)
{
    size_t len;
    
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_BEACON_FILTER_V4))
        len = sizeof(struct iwx_beacon_filter_cmd);
    else
        len = offsetof(struct iwx_beacon_filter_cmd,
                       bf_threshold_absolute_low);
    return iwx_send_cmd_pdu(sc, IWX_REPLY_BEACON_FILTERING_CMD,
                            0, len, cmd);
}

int ItlIwx::
iwx_update_beacon_abort(struct iwx_softc *sc, struct iwx_node *in, int enable)
{
    struct iwx_beacon_filter_cmd cmd = {
        IWX_BF_CMD_CONFIG_DEFAULTS,
        .bf_enable_beacon_filter = htole32(1),
        .ba_enable_beacon_abort = htole32(enable),
    };
    
    if (!sc->sc_bf.bf_enabled)
        return 0;
    
    sc->sc_bf.ba_enabled = enable;
    return iwx_beacon_filter_send_cmd(sc, &cmd);
}

void ItlIwx::
iwx_power_build_cmd(struct iwx_softc *sc, struct iwx_node *in,
                    struct iwx_mac_power_cmd *cmd)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = &in->in_ni;
    int dtim_period, dtim_msec, keep_alive;
    
    cmd->id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id,
                                                        in->in_color));
    if (ni->ni_dtimperiod)
        dtim_period = ni->ni_dtimperiod;
    else
        dtim_period = 1;
    
    /*
     * Regardless of power management state the driver must set
     * keep alive period. FW will use it for sending keep alive NDPs
     * immediately after association. Check that keep alive period
     * is at least 3 * DTIM.
     */
    dtim_msec = dtim_period * ni->ni_intval;
    keep_alive = MAX(3 * dtim_msec, 1000 * IWX_POWER_KEEP_ALIVE_PERIOD_SEC);
    keep_alive = roundup(keep_alive, 1000) / 1000;
    cmd->keep_alive_seconds = htole16(keep_alive);
    
    /*
     * Power save stays off unless the interface asked for it. Dozing between
     * beacons shows up as latency and jitter; upstream sends level 0 here and
     * only raises it for IEEE80211_F_PMGTON.
     */
    if ((ic->ic_flags & IEEE80211_F_PMGTON) &&
        ic->ic_opmode != IEEE80211_M_MONITOR)
        cmd->flags = htole16(IWX_POWER_FLAGS_POWER_SAVE_ENA_MSK);
}

/*
 * The version 3 MAC_PM_POWER_TABLE command (core 102+) drops the fields used
 * of the version 1/2 command (iwl_mac_power_cmd); iwlmld only fills
 * id_and_color, flags and keep_alive_seconds, as does iwx_power_build_cmd().
 */
size_t ItlIwx::
iwx_mac_power_cmd_size(struct iwx_softc *sc)
{
    int pm_ver = iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP,
        IWX_MAC_PM_POWER_TABLE);
    /*
     * GL/BZ (core 102+) speak the v3 20-byte PM command even when the firmware
     * CMD_VERSIONS table omits PM_POWER_TABLE (lookup falls back to UNKNOWN 99);
     * keep the v3 layout for that family. The ty/AX210 API89 image keeps the
     * legacy v1 48-byte layout, so UNKNOWN must not be promoted to v3 there.
     */
    bool pm_v3 = (sc->sc_be.family != IwxBE::None) ||
                 (pm_ver != IWX_FW_CMD_VER_UNKNOWN && pm_ver >= 3);
    return pm_v3 ? 20 : sizeof(struct iwx_mac_power_cmd);
}

int ItlIwx::
iwx_power_mac_update_mode(struct iwx_softc *sc, struct iwx_node *in)
{
    int err;
    int ba_enable;
    struct iwx_mac_power_cmd cmd;

    memset(&cmd, 0, sizeof(cmd));

    iwx_power_build_cmd(sc, in, &cmd);

    err = iwx_send_cmd_pdu(sc, IWX_MAC_PM_POWER_TABLE, 0,
                           iwx_mac_power_cmd_size(sc), &cmd);
    if (err != 0)
        return err;
    
    ba_enable = !!(cmd.flags &
                   htole16(IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK));
    return iwx_update_beacon_abort(sc, in, ba_enable);
}

int ItlIwx::
iwx_power_update_device(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_device_power_cmd cmd = { };
    struct ieee80211com *ic = &sc->sc_ic;
    
    if ((ic->ic_flags & IEEE80211_F_PMGTON) &&
        ic->ic_opmode != IEEE80211_M_MONITOR)
        cmd.flags = htole16(IWX_DEVICE_POWER_FLAGS_POWER_SAVE_ENA_MSK);
    
    return iwx_send_cmd_pdu(sc,
                            IWX_POWER_TABLE_CMD, 0, sizeof(cmd), &cmd);
}

int ItlIwx::
iwx_enable_beacon_filter(struct iwx_softc *sc, struct iwx_node *in)
{
    struct iwx_beacon_filter_cmd cmd = {
        IWX_BF_CMD_CONFIG_DEFAULTS,
        .bf_enable_beacon_filter = htole32(1),
        .ba_enable_beacon_abort = htole32(sc->sc_bf.ba_enabled),
    };
    int err;
    
    err = iwx_beacon_filter_send_cmd(sc, &cmd);
    if (err == 0)
        sc->sc_bf.bf_enabled = 1;
    
    return err;
}

int ItlIwx::
iwx_disable_beacon_filter(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_beacon_filter_cmd cmd;
    int err;
    
    memset(&cmd, 0, sizeof(cmd));
    
    err = iwx_beacon_filter_send_cmd(sc, &cmd);
    if (err == 0)
        sc->sc_bf.bf_enabled = 0;
    
    return err;
}

int ItlIwx::
iwx_add_sta_cmd(struct iwx_softc *sc, struct iwx_node *in, int update)
{
    if (sc->sc_use_mld_api)
        return iwx_mld_add_sta_cmd(sc, in, update);
    struct iwx_add_sta_cmd add_sta_cmd;
    int err;
    uint32_t status, agg_size = 0;
    uint32_t max_aggsize = (IWX_STA_FLG_MAX_AGG_SIZE_4M >> IWX_STA_FLG_MAX_AGG_SIZE_SHIFT);
    struct ieee80211com *ic = &sc->sc_ic;
    
    if (!update && (sc->sc_flags & IWX_FLAG_STA_ACTIVE)) {
        XYLog("STA already added\n");
        return 0;
    }
    
    if (!update)
        iwx_rs_reset_amsdu(in);
    memset(&add_sta_cmd, 0, sizeof(add_sta_cmd));
    
    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        add_sta_cmd.sta_id = IWX_MONITOR_STA_ID;
        add_sta_cmd.station_type = IWX_STA_GENERAL_PURPOSE;
    } else {
        add_sta_cmd.sta_id = IWX_STATION_ID;
        add_sta_cmd.station_type = IWX_STA_LINK;
    }
    add_sta_cmd.mac_id_n_color
    = htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id, in->in_color));
    if (!update) {
        if (ic->ic_opmode == IEEE80211_M_MONITOR)
            IEEE80211_ADDR_COPY(&add_sta_cmd.addr,
                                etheranyaddr);
        else
            IEEE80211_ADDR_COPY(&add_sta_cmd.addr,
                                in->in_macaddr);
    }
    add_sta_cmd.add_modify = update ? 1 : 0;
    add_sta_cmd.station_flags_msk
    |= htole32(IWX_STA_FLG_FAT_EN_MSK | IWX_STA_FLG_MIMO_EN_MSK);
    add_sta_cmd.tid_disable_tx = htole16(0xffff);
        
    if ((in->in_ni.ni_flags & IEEE80211_NODE_HT) ||
        (in->in_ni.ni_flags & IEEE80211_NODE_VHT) ||
        (in->in_ni.ni_flags & IEEE80211_NODE_HE)) {
        add_sta_cmd.station_flags_msk
        |= htole32(IWX_STA_FLG_MAX_AGG_SIZE_MSK |
                   IWX_STA_FLG_AGG_MPDU_DENS_MSK);
        
        if (ic->ic_state >= IEEE80211_S_ASSOC) {
            switch (in->in_ni.ni_chw) {
                case IEEE80211_CHAN_WIDTH_80P80:
                case IEEE80211_CHAN_WIDTH_160:
                    add_sta_cmd.station_flags |= htole32(IWX_STA_FLG_FAT_EN_160MHZ);
                case IEEE80211_CHAN_WIDTH_80:
                    add_sta_cmd.station_flags |= htole32(IWX_STA_FLG_FAT_EN_80MHZ);
                case IEEE80211_CHAN_WIDTH_40:
                    add_sta_cmd.station_flags |= htole32(IWX_STA_FLG_FAT_EN_40MHZ);
                case IEEE80211_CHAN_WIDTH_20:
                default:
                    add_sta_cmd.station_flags |= htole32(IWX_STA_FLG_FAT_EN_20MHZ);
                    break;
            }
        }
        
        if (iwx_mimo_enabled(sc) && ic->ic_bss->ni_rx_nss > 1)
            add_sta_cmd.station_flags |= htole32(IWX_STA_FLG_MIMO_EN_MIMO2);
        else
            add_sta_cmd.station_flags |= htole32(IWX_STA_FLG_MIMO_EN_SISO);
        
        if (in->in_ni.ni_flags & IEEE80211_NODE_HE) {
            agg_size = in->in_ni.ni_vhtcaps &
            IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK;
            agg_size >>=
            IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_SHIFT;
            agg_size += u8_get_bits(in->in_ni.ni_he_cap_elem.mac_cap_info[3],
                                    IEEE80211_HE_MAC_CAP3_MAX_AMPDU_LEN_EXP_MASK);
            add_sta_cmd.station_flags |=
            htole32(min(max_aggsize, agg_size) << IWX_STA_FLG_MAX_AGG_SIZE_SHIFT);
        } else if (in->in_ni.ni_flags & IEEE80211_NODE_VHT) {
            agg_size = in->in_ni.ni_vhtcaps &
            IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK;
            agg_size >>=
            IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_SHIFT;
            add_sta_cmd.station_flags |=
            htole32(min(max_aggsize, agg_size) << IWX_STA_FLG_MAX_AGG_SIZE_SHIFT);
        } else if (in->in_ni.ni_flags & IEEE80211_NODE_HT)
            add_sta_cmd.station_flags |= htole32(IWX_STA_FLG_MAX_AGG_SIZE_64K);
        
        switch (ic->ic_ampdu_params & IEEE80211_AMPDU_PARAM_SS) {
            case IEEE80211_AMPDU_PARAM_SS_2:
                add_sta_cmd.station_flags
                |= htole32(IWX_STA_FLG_AGG_MPDU_DENS_2US);
                break;
            case IEEE80211_AMPDU_PARAM_SS_4:
                add_sta_cmd.station_flags
                |= htole32(IWX_STA_FLG_AGG_MPDU_DENS_4US);
                break;
            case IEEE80211_AMPDU_PARAM_SS_8:
                add_sta_cmd.station_flags
                |= htole32(IWX_STA_FLG_AGG_MPDU_DENS_8US);
                break;
            case IEEE80211_AMPDU_PARAM_SS_16:
                add_sta_cmd.station_flags
                |= htole32(IWX_STA_FLG_AGG_MPDU_DENS_16US);
                break;
            default:
                break;
        }
    }
    
    status = IWX_ADD_STA_SUCCESS;
    err = iwx_send_cmd_pdu_status(sc, IWX_ADD_STA, sizeof(add_sta_cmd),
                                  &add_sta_cmd, &status);
    if (!err && (status & IWX_ADD_STA_STATUS_MASK) != IWX_ADD_STA_SUCCESS)
        err = EIO;
    else
        sc->sc_flags |= IWX_FLAG_STA_ACTIVE;

    return err;
}

int ItlIwx::
iwx_api89_add_aux_sta(struct iwx_softc *sc)
{
    struct iwx_mld_aux_sta_cmd aux;
    struct iwx_tx_ring *ring = &sc->txq[IWX_DQA_AUX_QUEUE];
    uint16_t assigned = 0, write_pointer = 0;
    int err;

    if (!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT))
        return ENOTSUP;
    if (iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP,
        IWX_MLD_SCD_QUEUE_CONFIG_CMD) != 3)
        return ENOTSUP;

    memset(&aux, 0, sizeof(aux));
    aux.sta_id = htole32(IWX_AUX_STA_ID);
    aux.lmac_id = htole32(0);
    err = iwx_send_cmd_pdu(sc,
        IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_AUX_STA_CMD), 0,
        sizeof(aux), &aux);
    if (err)
        return err;

    iwx_reset_tx_ring(sc, ring);
    err = iwx_mld_queue_cmd(sc, 1U << IWX_AUX_STA_ID, IWX_MGMT_TID, 0,
        ring->ring_count, ring->desc_dma.paddr, ring->bc_tbl.paddr,
        &assigned, &write_pointer);
    if (err)
        return err;
    if (assigned != IWX_DQA_AUX_QUEUE || write_pointer != ring->cur)
        return EIO;

    return 0;
}

int ItlIwx::
iwx_add_aux_sta(struct iwx_softc *sc)
{

    XYLog("%s\n", __FUNCTION__);
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT) &&
        iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP,
            IWX_MLD_SCD_QUEUE_CONFIG_CMD) == 3)
        return iwx_api89_add_aux_sta(sc);

    struct iwx_add_sta_cmd cmd;
    int err, qid = IWX_DQA_AUX_QUEUE;
    uint32_t status;
    uint8_t cmdver;
    
    /*
     * Add auxiliary station for scanning.
     * Newer versions of this command implies that the fw uses
     * internal aux station for all aux activities that don't
     * requires a dedicated data queue.
     * In old version the aux station uses mac id like other
     * station and not lmac id
     */
    cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_ADD_STA);
    if (cmdver != IWX_FW_CMD_VER_UNKNOWN && cmdver >= 12)
        return 0;
    
    memset(&cmd, 0, sizeof(cmd));
    cmd.sta_id = IWX_AUX_STA_ID;
    cmd.station_type = IWX_STA_AUX_ACTIVITY;
    cmd.mac_id_n_color =
    htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_MAC_INDEX_AUX, 0));
    cmd.tid_disable_tx = htole16(0xffff);
    
    status = IWX_ADD_STA_SUCCESS;
    err = iwx_send_cmd_pdu_status(sc, IWX_ADD_STA, sizeof(cmd), &cmd,
                                  &status);
    if (!err && (status & IWX_ADD_STA_STATUS_MASK) != IWX_ADD_STA_SUCCESS)
        return EIO;
    
    return iwx_enable_txq(sc, IWX_AUX_STA_ID, qid, IWX_MGMT_TID,
                          sc->txq[qid].ring_count);
    return 0;
}

int ItlIwx::
iwx_rm_sta_cmd(struct iwx_softc *sc, struct iwx_node *in)
{
    if (sc->sc_use_mld_api)
        return iwx_mld_rm_sta_cmd(sc, in);
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_rm_sta_cmd rm_sta_cmd;
    int err;
    
    if ((sc->sc_flags & IWX_FLAG_STA_ACTIVE) == 0) {
        XYLog("sta already removed\n");
        return 0;
    }
    
    memset(&rm_sta_cmd, 0, sizeof(rm_sta_cmd));
    if (ic->ic_opmode == IEEE80211_M_MONITOR)
        rm_sta_cmd.sta_id = IWX_MONITOR_STA_ID;
    else
        rm_sta_cmd.sta_id = IWX_STATION_ID;
    
    err = iwx_send_cmd_pdu(sc, IWX_REMOVE_STA, 0, sizeof(rm_sta_cmd),
                           &rm_sta_cmd);
    
    if (!err) {
        sc->sc_flags &= ~IWX_FLAG_STA_ACTIVE;
        iwx_rs_reset_amsdu(in);
    }

    return err;
}

int ItlIwx::
iwx_rm_sta(struct iwx_softc *sc, struct iwx_node *in)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = &in->in_ni;
    int err, i;

    err = iwx_flush_sta(sc, in);
    if (err) {
        XYLog("%s: could not flush Tx path (error %d)\n",
            __FUNCTION__, err);
        return err;
    }
    err = iwx_rm_sta_cmd(sc, in);
    if (err) {
        printf("%s: could not remove STA (error %d)\n",
            DEVNAME(sc), err);
        return err;
    }

    sc->sc_rx_ba_sessions = 0;
    sc->ba_rx.start_tidmask = 0;
    sc->ba_rx.stop_tidmask = 0;
    sc->ba_tx.start_tidmask = 0;
    sc->ba_tx.stop_tidmask = 0;
    for (i = 0; i < IEEE80211_NUM_TID; i++) {
        struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[i];
        if (ba->ba_state != IEEE80211_BA_AGREED)
            continue;
        ieee80211_delba_request(ic, ni, 0, 1, i);
    }

    return 0;
}

uint8_t ItlIwx::
iwx_umac_scan_fill_channels(struct iwx_softc *sc,
                            struct iwx_scan_channel_cfg_umac *chan, int n_ssids, int bgscan)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_channel *c;
    uint8_t nchan;

#ifdef AIRPORT_WCL
    const bool wclRestricted = ic->ic_wcl_scan_restricted &&
        (ic->ic_wcl_scan_requested || (ic->ic_wcl_join_requested && !bgscan));
    /* See AirportWCL::scanBandRestricted for why the band matters. */
    const bool wclRestrict6GHz = AirportWCL::scanBandRestricted(
        ic->ic_wcl_scan_channels6GHz, wclRestricted,
        ic->ic_wcl_join_requested || ic->ic_wcl_scan_ssid_length != 0);
#endif

    for (nchan = 0, c = &ic->ic_channels[1];
         c <= &ic->ic_channels[IEEE80211_CHAN_MAX] &&
         nchan < sc->sc_capa_n_scan_channels;
         c++) {
        uint8_t channel_num;
        
        if (c->ic_flags == 0)
            continue;
#ifdef AIRPORT_WCL
        /*
         * Simulation gate (-itlwm_6ghzsim): keep the 6 GHz entries in the
         * reported channel table but never hand them to the firmware. The
         * card's regulatory profile has no 6 GHz channel, so a sweep over
         * them only wastes dwell time and, in practice, knocks the link out
         * of its association. With this gate the reporting path can be
         * exercised on hardware that cannot actually use 6 GHz.
         */
        if (IEEE80211_IS_CHAN_6GHZ(c) &&
            PE_parse_boot_argn("-itlwm_6ghzsim", NULL, 0))
            continue;
        if (!AirportWCL::scanChannelSelected(ic->ic_wcl_scan_channels,
                ic->ic_wcl_scan_channels6GHz, IEEE80211_IS_CHAN_6GHZ(c),
                IEEE80211_IS_CHAN_6GHZ(c) ? wclRestrict6GHz : wclRestricted,
                ieee80211_chan2number(ic, c)))
            continue;
        /* A scheduled 6 GHz sweep stays on the PSC grid. */
        if (IEEE80211_IS_CHAN_6GHZ(c) && bgscan &&
            !AirportWCL::is6GHzPsc(ieee80211_chan2number(ic, c)))
            continue;
        /*
         * A full-band sweep pays a passive dwell on every DFS channel, which
         * roughly doubles its duration. A join to a DFS AP always arrives as
         * a directed scan with a WCL channel subset (wclRestricted set), so
         * trimming DFS here only shortens background/full-band sweeps.
         */
        if (!wclRestricted && (c->ic_flags & IEEE80211_CHAN_DFS))
            continue;
#endif
        
        if (IEEE80211_IS_CHAN_6GHZ(c) &&
            !isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER))
            continue;
        channel_num = ieee80211_mhz2ieee(c->ic_freq, c->ic_flags);
        if (isset(sc->sc_ucode_api,
                  IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER)) {
            chan->v2.channel_num = channel_num;
            if (IEEE80211_IS_CHAN_6GHZ(c))
                chan->v2.band = IWX_PHY_BAND_6;
            else if (IEEE80211_IS_CHAN_2GHZ(c))
                chan->v2.band = IWX_PHY_BAND_24;
            else
                chan->v2.band = IWX_PHY_BAND_5;
            chan->v2.iter_count = 1;
            chan->v2.iter_interval = 0;
        } else {
            chan->v1.channel_num = channel_num;
            chan->v1.iter_count = 1;
            chan->v1.iter_interval = htole16(0);
        }
        
#ifdef AIRPORT_WCL
        /*
         * Ported from the Eric tree: a firmware-directed scan is already
         * domain-checked, so a passive channel may still be probed for the
         * SSID. 6 GHz never takes this path - a join there arrives as a
         * full band sweep on the PSC grid instead.
         */
        const bool firmwareDirected = ic->ic_wcl_scan_requested &&
            ic->ic_wcl_scan_ssid_length && sc->sc_nvm.lar_enabled &&
            sc->sc_mcc_profile_synced && !IEEE80211_IS_CHAN_6GHZ(c);
        if (AirportWCL::probeChannel(n_ssids != 0,
                c->ic_flags & IEEE80211_CHAN_PASSIVE,
                c->ic_flags & IEEE80211_CHAN_DFS, firmwareDirected))
#else
        if (n_ssids != 0 && !bgscan)
#endif
            chan->flags = htole32(1 << 0); /* select SSID 0 */
        chan++;
        nchan++;
    }
    
    return nchan;
}

int ItlIwx::
iwx_fill_probe_req_v1(struct iwx_softc *sc, struct iwx_scan_probe_req_v1 *preq1)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_scan_probe_req preq2;
    int err, i;
    
    err = iwx_fill_probe_req(sc, &preq2);
    if (err)
        return err;
    
    preq1->mac_header = preq2.mac_header;
    for (i = 0; i < nitems(preq1->band_data); i++)
        preq1->band_data[i] = preq2.band_data[i];
    preq1->common_data = preq2.common_data;
    memcpy(preq1->buf, preq2.buf, sizeof(preq1->buf));
    return 0;
}

int ItlIwx::
iwx_fill_probe_req(struct iwx_softc *sc, struct iwx_scan_probe_req *preq)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_frame *wh = (struct ieee80211_frame *)preq->buf;
    struct ieee80211_rateset *rs;
    size_t remain = sizeof(preq->buf);
    uint8_t *frm, *pos;
    
    memset(preq, 0, sizeof(*preq));
    
    if (remain < sizeof(*wh) + 2)
        return ENOBUFS;
    
    /*
     * Build a probe request frame.  Most of the following code is a
     * copy & paste of what is done in net80211.
     */
    wh->i_fc[0] = IEEE80211_FC0_VERSION_0 | IEEE80211_FC0_TYPE_MGT |
    IEEE80211_FC0_SUBTYPE_PROBE_REQ;
    wh->i_fc[1] = IEEE80211_FC1_DIR_NODS;
//    IEEE80211_ADDR_COPY(ic->ic_myaddr, LLADDR(ifp->if_sadl));
    IEEE80211_ADDR_COPY(wh->i_addr1, etherbroadcastaddr);
    IEEE80211_ADDR_COPY(wh->i_addr2, ic->ic_myaddr);
    IEEE80211_ADDR_COPY(wh->i_addr3, etherbroadcastaddr);
    *(uint16_t *)&wh->i_dur[0] = 0;    /* filled by HW */
    *(uint16_t *)&wh->i_seq[0] = 0;    /* filled by HW */
    
    frm = (uint8_t *)(wh + 1);
    *frm++ = IEEE80211_ELEMID_SSID;
    *frm++ = 0;
    /* hardware inserts SSID */
    
    /* Tell the firmware where the MAC header is. */
    preq->mac_header.offset = 0;
    preq->mac_header.len = htole16(frm - (uint8_t *)wh);
    remain -= frm - (uint8_t *)wh;
    
    /* Fill in 2GHz IEs and tell firmware where they are. */
    rs = &ic->ic_sup_rates[IEEE80211_MODE_11G];
    if (rs->rs_nrates > IEEE80211_RATE_SIZE) {
        if (remain < 4 + rs->rs_nrates)
            return ENOBUFS;
    } else if (remain < 2 + rs->rs_nrates)
        return ENOBUFS;
    preq->band_data[0].offset = htole16(frm - (uint8_t *)wh);
    pos = frm;
    frm = ieee80211_add_rates(frm, rs);
    if (rs->rs_nrates > IEEE80211_RATE_SIZE)
        frm = ieee80211_add_xrates(frm, rs);
    remain -= frm - pos;
    
    if (isset(sc->sc_enabled_capa,
              IWX_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT)) {
        if (remain < 3)
            return ENOBUFS;
        *frm++ = IEEE80211_ELEMID_DSPARMS;
        *frm++ = 1;
        *frm++ = 0;
        remain -= 3;
    }
    preq->band_data[0].len = htole16(frm - pos);
    
    if (sc->sc_nvm.sku_cap_band_52GHz_enable) {
        /* Fill in 5GHz IEs. */
        rs = &ic->ic_sup_rates[IEEE80211_MODE_11A];
        if (rs->rs_nrates > IEEE80211_RATE_SIZE) {
            if (remain < 4 + rs->rs_nrates)
                return ENOBUFS;
        } else if (remain < 2 + rs->rs_nrates)
            return ENOBUFS;
        preq->band_data[1].offset = htole16(frm - (uint8_t *)wh);
        pos = frm;
        frm = ieee80211_add_rates(frm, rs);
        if (rs->rs_nrates > IEEE80211_RATE_SIZE)
            frm = ieee80211_add_xrates(frm, rs);
        preq->band_data[1].len = htole16(frm - pos);
        remain -= frm - pos;
        if (ic->ic_flags & IEEE80211_F_VHTON) {
            if (remain < sizeof(struct ieee80211_ie_vhtcap))
                return ENOBUFS;
            frm = ieee80211_add_vhtcaps(frm, ic);
            remain -= frm - pos;
            preq->band_data[1].len = htole16(frm - pos);
        }
    }
    
    /* Send 11n IEs on both 2GHz and 5GHz bands. */
    preq->common_data.offset = htole16(frm - (uint8_t *)wh);
    pos = frm;
    if (ic->ic_flags & IEEE80211_F_HTON) {
        if (remain < sizeof(struct ieee80211_ie_htcap))
            return ENOBUFS;
        frm = ieee80211_add_htcaps(frm, ic);
        /* XXX add WME info? */
    }
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    /*
     * Joining an AP MLD probes the target BSSID for all of its links, as
     * wpa_supplicant_connect_ml_missing() does before an MLO connection.
     * The other links then come from the ML probe response even when they
     * were not heard in this scan.
     */
#ifdef AIRPORT_WCL
    const bool probe_mld = ic->ic_wcl_join_requested && ic->ic_wcl_peer_is_mlo;
#else
    const bool probe_mld = sc->sc_use_mld_api &&
        (ic->ic_wcl_peer_is_mlo || ic->ic_des_esslen != 0);
#endif
    if (probe_mld && ic->ic_state != IEEE80211_S_RUN &&
        !IEEE80211_IS_MULTICAST(ic->ic_des_bssid)) {
        struct ieee80211_node *target =
            ieee80211_find_node(ic, ic->ic_des_bssid);

        if (remain < (size_t)(frm - pos) + 5)
            return ENOBUFS;
        IEEE80211_ADDR_COPY(wh->i_addr3, ic->ic_des_bssid);
        frm = ieee80211_add_ml_probe_req(frm,
            target != NULL && target->ni_mbssid_index != 0 ? -1 : 0);
    }
#endif

    preq->common_data.len = htole16(frm - pos);

    
    return 0;
}

int ItlIwx::
iwx_config_umac_scan(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_scan_config *scan_config;
    int err;
    size_t cmd_size;
    struct iwx_host_cmd hcmd = {
        .id = iwx_cmd_id(IWX_SCAN_CFG_CMD, IWX_LONG_GROUP, 0),
        .flags = 0,
    };
    uint8_t cmdver;
    
    if (!isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG))
        return iwx_config_legacy_umac_scan(sc);
    
    cmd_size = sizeof(*scan_config);
    
    scan_config = (struct iwx_scan_config *)malloc(cmd_size, 0, M_ZERO);
    if (scan_config == NULL)
        return ENOMEM;
    
    scan_config->tx_chains = htole32(iwx_fw_valid_tx_ant(sc));
    scan_config->rx_chains = htole32(iwx_fw_valid_rx_ant(sc));
    
    if (sc->sc_use_mld_api) {
        cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_SCAN_CFG_CMD);
        if (cmdver == IWX_FW_CMD_VER_UNKNOWN || cmdver < 5)
            scan_config->bcast_sta_id = 0xFF;
    } else {
        cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_ADD_STA);
        if (cmdver == IWX_FW_CMD_VER_UNKNOWN || cmdver < 12)
            scan_config->bcast_sta_id = IWX_AUX_STA_ID;
        else if (cmdver == IWX_FW_CMD_VER_UNKNOWN || cmdver < 5)
            scan_config->bcast_sta_id = 0xFF;
    }
    
    hcmd.data[0] = scan_config;
    hcmd.len[0] = cmd_size;
    
    err = iwx_send_cmd(sc, &hcmd);
    ::free(scan_config);
    return err;
}

int ItlIwx::
iwx_config_legacy_umac_scan(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_scan_config_v2 *scan_config;
    struct ieee80211com *ic = &sc->sc_ic;
    int err, nchan;
    struct ieee80211_channel *c;
    size_t cmd_size;
    struct iwx_host_cmd hcmd = {
        .id = iwx_cmd_id(IWX_SCAN_CFG_CMD, IWX_LONG_GROUP, 0),
        .flags = 0,
    };
    static const uint32_t rates = (IWX_SCAN_CONFIG_RATE_1M |
                                   IWX_SCAN_CONFIG_RATE_2M | IWX_SCAN_CONFIG_RATE_5M |
                                   IWX_SCAN_CONFIG_RATE_11M | IWX_SCAN_CONFIG_RATE_6M |
                                   IWX_SCAN_CONFIG_RATE_9M | IWX_SCAN_CONFIG_RATE_12M |
                                   IWX_SCAN_CONFIG_RATE_18M | IWX_SCAN_CONFIG_RATE_24M |
                                   IWX_SCAN_CONFIG_RATE_36M | IWX_SCAN_CONFIG_RATE_48M |
                                   IWX_SCAN_CONFIG_RATE_54M);
    
    cmd_size = sizeof(*scan_config) + sc->sc_capa_n_scan_channels;
    
    scan_config = (struct iwx_scan_config_v2 *)malloc(cmd_size, 0, M_ZERO);
    if (scan_config == NULL)
        return ENOMEM;
    
    scan_config->tx_chains = htole32(iwx_fw_valid_tx_ant(sc));
    scan_config->rx_chains = htole32(iwx_fw_valid_rx_ant(sc));
    scan_config->legacy_rates = htole32(rates |
                                        IWX_SCAN_CONFIG_SUPPORTED_RATE(rates));
    
    /* These timings correspond to iwlwifi's UNASSOC scan. */
    scan_config->dwell.active = 10;
    scan_config->dwell.passive = 110;
    scan_config->dwell.fragmented = 44;
    scan_config->dwell.extended = 90;
    scan_config->out_of_channel_time[IWX_SCAN_LB_LMAC_IDX] = htole32(0);
    scan_config->out_of_channel_time[IWX_SCAN_HB_LMAC_IDX] = htole32(0);
    scan_config->suspend_time[IWX_SCAN_LB_LMAC_IDX] = htole32(0);
    scan_config->suspend_time[IWX_SCAN_HB_LMAC_IDX] = htole32(0);
    
    IEEE80211_ADDR_COPY(scan_config->mac_addr, sc->sc_ic.ic_myaddr);
    
    scan_config->bcast_sta_id = IWX_AUX_STA_ID;
    scan_config->channel_flags = 0;
    
    for (c = &ic->ic_channels[1], nchan = 0;
         c <= &ic->ic_channels[IEEE80211_CHAN_MAX] &&
         nchan < sc->sc_capa_n_scan_channels; c++) {
        if (c->ic_flags == 0)
            continue;
        if (IEEE80211_IS_CHAN_6GHZ(c))
            continue;
        scan_config->channel_array[nchan++] =
        ieee80211_mhz2ieee(c->ic_freq, c->ic_flags);
    }
    
    scan_config->flags = htole32(IWX_SCAN_CONFIG_FLAG_ACTIVATE |
                                 IWX_SCAN_CONFIG_FLAG_ALLOW_CHUB_REQS |
                                 IWX_SCAN_CONFIG_FLAG_SET_TX_CHAINS |
                                 IWX_SCAN_CONFIG_FLAG_SET_RX_CHAINS |
                                 IWX_SCAN_CONFIG_FLAG_SET_AUX_STA_ID |
                                 IWX_SCAN_CONFIG_FLAG_SET_ALL_TIMES |
                                 IWX_SCAN_CONFIG_FLAG_SET_LEGACY_RATES |
                                 IWX_SCAN_CONFIG_FLAG_SET_MAC_ADDR |
                                 IWX_SCAN_CONFIG_FLAG_SET_CHANNEL_FLAGS|
                                 IWX_SCAN_CONFIG_N_CHANNELS(nchan) |
                                 IWX_SCAN_CONFIG_FLAG_CLEAR_FRAGMENTED);
    
    scan_config->channel_flags = IWX_CHANNEL_FLAG_EBS | 
    IWX_CHANNEL_FLAG_ACCURATE_EBS |
    IWX_CHANNEL_FLAG_EBS_ADD |
    IWX_CHANNEL_FLAG_PRE_SCAN_PASSIVE2ACTIVE;
    
    hcmd.data[0] = scan_config;
    hcmd.len[0] = cmd_size;
    
    err = iwx_send_cmd(sc, &hcmd);
    ::free(scan_config);
    return err;
}

int ItlIwx::
iwx_umac_scan_size(struct iwx_softc *sc)
{
    int base_size = IWX_SCAN_REQ_UMAC_SIZE_V1;
    int tail_size;
    uint8_t scan_ver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC);
    
    if (scan_ver == 12)
        return sizeof(iwx_scan_req_umac_v12);
    else if (scan_ver == 14)
        return sizeof(iwx_scan_req_umac_v14);
    else if (scan_ver == 17)
        return sizeof(iwx_api86_scan_req);
    else if (scan_ver == 18)
        return sizeof(iwx_api86_scan_req_v18);
    
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2))
        base_size = IWX_SCAN_REQ_UMAC_SIZE_V8;
    else if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL))
        base_size = IWX_SCAN_REQ_UMAC_SIZE_V7;
    else
        base_size = IWX_SCAN_REQ_UMAC_SIZE_V6;
    
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER))
        tail_size = sizeof(struct iwx_scan_req_umac_tail_v2);
    else
        tail_size = sizeof(struct iwx_scan_req_umac_tail_v1);
    
    return base_size + sizeof(struct iwx_scan_channel_cfg_umac) *
    sc->sc_capa_n_scan_channels + tail_size;
}

struct iwx_scan_umac_chan_param *ItlIwx::
iwx_get_scan_req_umac_chan_param(struct iwx_softc *sc,
                                 struct iwx_scan_req_umac *req)
{
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2))
        return &req->v8.channel;
    
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL))
        return &req->v7.channel;

    return &req->v6.channel;
}

void *ItlIwx::
iwx_get_scan_req_umac_data(struct iwx_softc *sc, struct iwx_scan_req_umac *req)
{
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2))
        return (void *)&req->v8.data;
    
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL))
        return (void *)&req->v7.data;
    
    return (void *)&req->v6.data;
}

#define IWL_SCAN_DWELL_ACTIVE        10
#define IWL_SCAN_DWELL_PASSIVE        110
#define IWL_SCAN_DWELL_FRAGMENTED    44
#define IWL_SCAN_DWELL_EXTENDED        90
#define IWL_SCAN_NUM_OF_FRAGS        3
#define IWL_SCAN_LAST_2_4_CHN        14

/* adaptive dwell max budget time [TU] for full scan */
#define IWX_SCAN_ADWELL_MAX_BUDGET_FULL_SCAN 300
/* adaptive dwell max budget time [TU] for directed scan */
#define IWX_SCAN_ADWELL_MAX_BUDGET_DIRECTED_SCAN 100
/* adaptive dwell default high band APs number */
#define IWX_SCAN_ADWELL_DEFAULT_HB_N_APS 8
/* adaptive dwell default low band APs number */
#define IWX_SCAN_ADWELL_DEFAULT_LB_N_APS 2
/* adaptive dwell default APs number in social channels (1, 6, 11) */
#define IWX_SCAN_ADWELL_DEFAULT_N_APS_SOCIAL 10
/* number of scan channels */
#define IWX_SCAN_NUM_CHANNELS 112
/* adaptive dwell number of APs override mask for p2p friendly GO */
#define IWX_SCAN_ADWELL_N_APS_GO_FRIENDLY_BIT (1 << 20)
/* adaptive dwell number of APs override mask for social channels */
#define IWX_SCAN_ADWELL_N_APS_SOCIAL_CHS_BIT (1 << 21)
/* adaptive dwell number of APs override for p2p friendly GO channels */
#define IWX_SCAN_ADWELL_N_APS_GO_FRIENDLY 10
/* adaptive dwell number of APs override for social channels */
#define IWX_SCAN_ADWELL_N_APS_SOCIAL_CHS 2

int ItlIwx::
iwx_umac_scan(struct iwx_softc *sc, int bgscan)
{
#ifdef AIRPORT_WCL
    if (sc->sc_ic.ic_wcl_scan_restart) {
        if (sc->sc_flags & (IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN)) {
            int err = iwx_scan_abort(sc);
            if (err)
                return err;
        }
        sc->sc_ic.ic_wcl_scan_restart = false;
    }
#endif
    if (iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC) == 17 ||
        iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC) == 18) {
        bool start = !sc->sc_scan_active;
        if (start) {
            iwx_scan_state_reset(sc);
            sc->sc_scan_active = 1;
            sc->sc_scan_next_channel = 1;
            sc->sc_scan_bgscan = bgscan;
#ifdef AIRPORT_WCL
            sc->sc_scan_wcl_owned = sc->sc_ic.ic_wcl_scan_requested ||
                (sc->sc_ic.ic_wcl_join_requested && !bgscan);
            sc->sc_scan_wcl_join = sc->sc_ic.ic_wcl_join_requested && !bgscan &&
                !sc->sc_ic.ic_wcl_scan_requested;
#endif
        }
        int err = iwx_umac_scan_v17(sc, bgscan);
        if (err || (start && !sc->sc_scan_batch_sent)) {
            iwx_scan_state_reset(sc);
            return err ? err : ENOENT;
        }
        return 0;
    }
#ifdef AIRPORT_WCL
    sc->sc_scan_wcl_owned = sc->sc_ic.ic_wcl_scan_requested ||
        (sc->sc_ic.ic_wcl_join_requested && !bgscan);
    sc->sc_scan_wcl_join = sc->sc_ic.ic_wcl_join_requested && !bgscan &&
        !sc->sc_ic.ic_wcl_scan_requested;
#endif
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    int scanSSIDLength = ic->ic_des_esslen;
    const uint8_t *scanSSID = ic->ic_des_essid;
    bool scanActive = scanSSIDLength != 0 && !bgscan;
#ifdef AIRPORT_WCL
    scanActive = AirportWCL::scanUsesProbes(ic->ic_wcl_scan_requested,
        ic->ic_wcl_scan_active);
    if (ic->ic_wcl_scan_requested) {
        scanSSIDLength = ic->ic_wcl_scan_ssid_length;
        scanSSID = ic->ic_wcl_scan_ssid;
    }
#endif
    struct iwx_host_cmd hcmd = {
        .id = iwx_cmd_id(IWX_SCAN_REQ_UMAC, IWX_LONG_GROUP, 0),
        .len = { 0, },
        .data = { NULL, },
        .flags = 0,
    };
    struct iwx_scan_req_umac *req;
    void *cmd_data, *tail_data;
    struct iwx_scan_req_umac_tail_v2 *tail;
    struct iwx_scan_req_umac_tail_v1 *tailv1;
    struct iwx_scan_umac_chan_param *chanparam;
    size_t req_len;
    int err, async = bgscan;
#ifdef AIRPORT_WCL
    const auto timing = AirportWCL::scanTiming(ic->ic_wcl_scan_away_time_ms, bgscan,
        isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_FRAGMENTED_SCAN));
    const uint32_t timeout = htole32(timing.suspendTU);
    const uint32_t maxOut = htole32(timing.maxOutTU);
#else
    const uint32_t timeout = bgscan ?  htole32(120) : htole32(0);
    const uint32_t maxOut = timeout;
#endif
    uint8_t scan_ver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC);
    
    if (scan_ver == 12)
        return iwx_umac_scan_v12(sc, bgscan);
    else if (scan_ver == 14)
        return iwx_umac_scan_v14(sc, bgscan);
    
    req_len = iwx_umac_scan_size(sc);
    if ((req_len < IWX_SCAN_REQ_UMAC_SIZE_V1 +
         sizeof(struct iwx_scan_req_umac_tail_v1)) ||
        req_len > IWX_MAX_CMD_PAYLOAD_SIZE)
        return ERANGE;
    req = (struct iwx_scan_req_umac *)malloc(req_len, 0,
                                             (async ? M_NOWAIT : M_WAITOK) | M_ZERO);
    if (req == NULL)
        return ENOMEM;
    
    hcmd.len[0] = (uint16_t)req_len;
    hcmd.data[0] = (void *)req;
    hcmd.flags |= async ? IWX_CMD_ASYNC : 0;
    
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL)) {
        req->v7.adwell_default_n_aps_social =
        IWX_SCAN_ADWELL_DEFAULT_N_APS_SOCIAL;
        req->v7.adwell_default_n_aps =
        IWX_SCAN_ADWELL_DEFAULT_LB_N_APS;
        
        if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADWELL_HB_DEF_N_AP))
            req->v9.adwell_default_hb_n_aps = IWX_SCAN_ADWELL_DEFAULT_HB_N_APS;
        
        if (scanActive && scanSSIDLength != 0)
            req->v7.adwell_max_budget =
            htole16(IWX_SCAN_ADWELL_MAX_BUDGET_DIRECTED_SCAN);
        else
            req->v7.adwell_max_budget =
            htole16(IWX_SCAN_ADWELL_MAX_BUDGET_FULL_SCAN);
        
        req->v7.scan_priority = htole32(IWX_SCAN_PRIORITY_EXT_6);
        req->v7.max_out_time[IWX_SCAN_LB_LMAC_IDX] = maxOut;
        req->v7.suspend_time[IWX_SCAN_LB_LMAC_IDX] = timeout;
        
        if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT)) {
            req->v7.max_out_time[IWX_SCAN_HB_LMAC_IDX] =
                maxOut;
            req->v7.suspend_time[IWX_SCAN_HB_LMAC_IDX] =
                timeout;
        }
        
        if (isset(sc->sc_ucode_api,
                  IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2)) {
            req->v8.active_dwell[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_DWELL_ACTIVE;
            req->v8.passive_dwell[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_DWELL_PASSIVE;
            if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT)) {
                req->v8.active_dwell[IWX_SCAN_HB_LMAC_IDX] =
                    IWL_SCAN_DWELL_ACTIVE;
                req->v8.passive_dwell[IWX_SCAN_HB_LMAC_IDX] =
                    IWL_SCAN_DWELL_PASSIVE;
            }
        } else {
            req->v7.active_dwell = IWL_SCAN_DWELL_ACTIVE;
            req->v7.passive_dwell = IWL_SCAN_DWELL_PASSIVE;
            req->v7.fragmented_dwell = IWL_SCAN_DWELL_FRAGMENTED;
        }
    } else {
        /* These timings correspond to iwlwifi's UNASSOC scan. */
        req->v1.active_dwell = IWL_SCAN_DWELL_ACTIVE;
        req->v1.passive_dwell = IWL_SCAN_DWELL_PASSIVE;
        req->v1.fragmented_dwell = IWL_SCAN_DWELL_FRAGMENTED;
        req->v1.extended_dwell = IWL_SCAN_DWELL_EXTENDED;
        
        if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT)) {
            req->v6.max_out_time[IWX_SCAN_HB_LMAC_IDX] =
                maxOut;
            req->v6.suspend_time[IWX_SCAN_HB_LMAC_IDX] =
                timeout;
        }
        
        req->v6.scan_priority =
            htole32(IWX_SCAN_PRIORITY_EXT_6);
        req->v6.max_out_time[IWX_SCAN_LB_LMAC_IDX] =
            maxOut;
        req->v6.suspend_time[IWX_SCAN_LB_LMAC_IDX] =
            timeout;
    }
    
    req->ooc_priority = htole32(IWX_SCAN_PRIORITY_EXT_6);
    
    cmd_data = iwx_get_scan_req_umac_data(sc, req);
    chanparam = iwx_get_scan_req_umac_chan_param(sc, req);
    chanparam->count = iwx_umac_scan_fill_channels(sc,
                                                   (struct iwx_scan_channel_cfg_umac *)cmd_data,
                                                   scanActive, bgscan);
    chanparam->flags = 0;
    
    tail_data = (uint8_t*)cmd_data + sizeof(struct iwx_scan_channel_cfg_umac) *
    sc->sc_capa_n_scan_channels;
    tail = (struct iwx_scan_req_umac_tail_v2 *)tail_data;
    /* tail v1 layout differs in preq and direct_scan member fields. */
    tailv1 = (struct iwx_scan_req_umac_tail_v1 *)tail_data;
    
    req->general_flags = htole32(IWX_UMAC_SCAN_GEN_FLAGS_PASS_ALL |
                                 IWX_UMAC_SCAN_GEN_FLAGS_ITER_COMPLETE);
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2)) {
        req->v8.general_flags2 =
        IWX_UMAC_SCAN_GEN_FLAGS2_ALLOW_CHNL_REORDER;
    }
    
    /* Check if we're doing an active directed scan. */
    if (scanActive) {
        if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER)) {
            tail->direct_scan[0].id = IEEE80211_ELEMID_SSID;
            tail->direct_scan[0].len = scanSSIDLength;
            memcpy(tail->direct_scan[0].ssid, scanSSID,
                   scanSSIDLength);
        } else {
            tailv1->direct_scan[0].id = IEEE80211_ELEMID_SSID;
            tailv1->direct_scan[0].len = scanSSIDLength;
            memcpy(tailv1->direct_scan[0].ssid, scanSSID,
                   scanSSIDLength);
        }
        if (scanSSIDLength != 0)
            req->general_flags |= htole32(IWX_UMAC_SCAN_GEN_FLAGS_PRE_CONNECT);
    } else
        req->general_flags |= htole32(IWX_UMAC_SCAN_GEN_FLAGS_PASSIVE);
    
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT) &&
        isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_WFA_TPC_REP_IE_SUPPORT))
        req->general_flags |=
        htole32(IWX_UMAC_SCAN_GEN_FLAGS_RRM_ENABLED);
    
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL)) {
        req->general_flags |=
        htole32(IWX_UMAC_SCAN_GEN_FLAGS_ADAPTIVE_DWELL);
    } else {
        req->general_flags |=
        htole32(IWX_UMAC_SCAN_GEN_FLAGS_EXTENDED_DWELL);
    }
    
#ifdef AIRPORT_WCL
    if (timing.fragmented) {
        req->general_flags &= ~htole16(IWX_UMAC_SCAN_GEN_FLAGS_EXTENDED_DWELL);
        req->general_flags |= htole16(IWX_UMAC_SCAN_GEN_FLAGS_FRAGMENTED);
        bool cdb = isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT);
        if (cdb)
            req->general_flags |= htole16(IWX_UMAC_SCAN_GEN_FLAGS_LMAC2_FRAGMENTED);
        if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2)) {
            req->v8.num_of_fragments[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_NUM_OF_FRAGS;
            if (cdb)
                req->v8.num_of_fragments[IWX_SCAN_HB_LMAC_IDX] = IWL_SCAN_NUM_OF_FRAGS;
        }
    }
#endif

    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER))
        err = iwx_fill_probe_req(sc, &tail->preq);
    else
        err = iwx_fill_probe_req_v1(sc, &tailv1->preq);
    if (err) {
        ::free(req);
        return err;
    }
    
    /* Specify the scan plan: We'll do one iteration. */
    tail->schedule[0].interval = 0;
    tail->schedule[0].iter_count = 1;
    
    err = iwx_send_cmd(sc, &hcmd);
    ::free(req);
    return err;
}

int ItlIwx::
iwx_umac_scan_v12(struct iwx_softc *sc, int bgscan)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    int scanSSIDLength = ic->ic_des_esslen;
    const uint8_t *scanSSID = ic->ic_des_essid;
    bool scanActive = scanSSIDLength != 0 && !bgscan;
#ifdef AIRPORT_WCL
    scanActive = AirportWCL::scanUsesProbes(ic->ic_wcl_scan_requested,
        ic->ic_wcl_scan_active);
    if (ic->ic_wcl_scan_requested) {
        scanSSIDLength = ic->ic_wcl_scan_ssid_length;
        scanSSID = ic->ic_wcl_scan_ssid;
    }
#endif
    int err = 0, async = bgscan;
    struct iwx_scan_req_umac_v12 *req;
    size_t req_len;
    uint16_t gen_flags = 0;
#ifdef AIRPORT_WCL
    const auto timing = AirportWCL::scanTiming(ic->ic_wcl_scan_away_time_ms, bgscan,
        isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_FRAGMENTED_SCAN));
    const uint32_t timeout = htole32(timing.suspendTU);
    const uint32_t maxOut = htole32(timing.maxOutTU);
#else
    const uint32_t timeout = bgscan ?  htole32(120) : htole32(0);
    const uint32_t maxOut = timeout;
#endif
    struct iwx_scan_general_params_v10 *general_params;
    struct iwx_scan_channel_params_v4 *cp;
    struct iwx_host_cmd hcmd = {
        .id = iwx_cmd_id(IWX_SCAN_REQ_UMAC, IWX_LONG_GROUP, 0),
        .len = { 0, },
        .data = { NULL, },
        .flags = 0,
    };
    
    req_len = iwx_umac_scan_size(sc);
    req = (struct iwx_scan_req_umac_v12 *)malloc(req_len, 0,
                                             (async ? M_NOWAIT : M_WAITOK) | M_ZERO);
    if (req == NULL)
        return ENOMEM;
    
    hcmd.len[0] = (uint16_t)req_len;
    hcmd.data[0] = (void *)req;
    hcmd.flags |= async ? IWX_CMD_ASYNC : 0;
    
    general_params = &req->scan_params.general_params;
    
    req->ooc_priority = htole32(IWX_SCAN_PRIORITY_EXT_6);
    
    if (!scanActive)
        gen_flags |= IWX_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE;
    
    gen_flags |= IWX_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL |
    IWX_UMAC_SCAN_GEN_FLAGS_V2_ADAPTIVE_DWELL;
    
#ifdef AIRPORT_WCL
    if (timing.fragmented) {
        gen_flags |= IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC1;
        general_params->num_of_fragments[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_NUM_OF_FRAGS;
        if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT)) {
            gen_flags |= IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC2;
            general_params->num_of_fragments[IWX_SCAN_HB_LMAC_IDX] = IWL_SCAN_NUM_OF_FRAGS;
        }
    }
#endif
    req->scan_params.general_params.flags = gen_flags;
    
    general_params->adwell_default_social_chn =
        IWX_SCAN_ADWELL_DEFAULT_N_APS_SOCIAL;
    general_params->adwell_default_2g = IWX_SCAN_ADWELL_DEFAULT_LB_N_APS;
    general_params->adwell_default_5g = IWX_SCAN_ADWELL_DEFAULT_HB_N_APS;

    if (scanActive && scanSSIDLength != 0)
        general_params->adwell_max_budget =
            cpu_to_le16(IWX_SCAN_ADWELL_MAX_BUDGET_DIRECTED_SCAN);
    else
        general_params->adwell_max_budget =
            cpu_to_le16(IWX_SCAN_ADWELL_MAX_BUDGET_FULL_SCAN);
    
    general_params->scan_priority = htole32(IWX_SCAN_PRIORITY_EXT_6);
    general_params->max_out_of_time[IWX_SCAN_LB_LMAC_IDX] =
        maxOut;
    general_params->suspend_time[IWX_SCAN_LB_LMAC_IDX] =
        timeout;
    
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT)) {
        general_params->max_out_of_time[IWX_SCAN_HB_LMAC_IDX] = maxOut;
        general_params->suspend_time[IWX_SCAN_HB_LMAC_IDX] = timeout;
    }

    general_params->active_dwell[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_DWELL_ACTIVE;
    general_params->passive_dwell[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_DWELL_PASSIVE;
    general_params->active_dwell[IWX_SCAN_HB_LMAC_IDX] = IWL_SCAN_DWELL_ACTIVE;
    general_params->passive_dwell[IWX_SCAN_HB_LMAC_IDX] = IWL_SCAN_DWELL_PASSIVE;
    
    /* Specify the scan plan: We'll do one iteration. */
    req->scan_params.periodic_params.schedule[0].interval = 0;
    req->scan_params.periodic_params.schedule[0].iter_count = 1;
    
    err = iwx_fill_probe_req(sc, &req->scan_params.probe_params.preq);
    if (err)
        return err;

    if (scanActive) {
        req->scan_params.probe_params.ssid_num = 1;
        req->scan_params.probe_params.direct_scan[0].id = IEEE80211_ELEMID_SSID;
        req->scan_params.probe_params.direct_scan[0].len = scanSSIDLength;
        memcpy(req->scan_params.probe_params.direct_scan[0].ssid, scanSSID,
               scanSSIDLength);
    } else
        req->scan_params.probe_params.ssid_num = 0;
    
    cp = &req->scan_params.channel_params;
    
    cp->flags = IWX_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER;
    cp->count = iwx_umac_scan_fill_channels(sc,
                                            (struct iwx_scan_channel_cfg_umac *)cp->channel_config,
                                            scanActive, bgscan);
    cp->num_of_aps_override = IWX_SCAN_ADWELL_N_APS_GO_FRIENDLY;
    
    err = iwx_send_cmd(sc, &hcmd);
    ::free(req);
    return err;
}

int ItlIwx::
iwx_umac_scan_v14(struct iwx_softc *sc, int bgscan)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    int scanSSIDLength = ic->ic_des_esslen;
    const uint8_t *scanSSID = ic->ic_des_essid;
    bool scanActive = scanSSIDLength != 0 && !bgscan;
#ifdef AIRPORT_WCL
    scanActive = AirportWCL::scanUsesProbes(ic->ic_wcl_scan_requested,
        ic->ic_wcl_scan_active);
    if (ic->ic_wcl_scan_requested) {
        scanSSIDLength = ic->ic_wcl_scan_ssid_length;
        scanSSID = ic->ic_wcl_scan_ssid;
    }
#endif
    int err = 0, async = bgscan;
    struct iwx_scan_req_umac_v14 *req;
    size_t req_len;
    uint16_t gen_flags = 0;
    struct iwx_scan_general_params_v10 *general_params;
    struct iwx_scan_channel_params_v6 *cp;
#ifdef AIRPORT_WCL
    const auto timing = AirportWCL::scanTiming(ic->ic_wcl_scan_away_time_ms, bgscan,
        isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_FRAGMENTED_SCAN));
    const uint32_t timeout = htole32(timing.suspendTU);
    const uint32_t maxOut = htole32(timing.maxOutTU);
#else
    const uint32_t timeout = bgscan ?  htole32(120) : htole32(0);
    const uint32_t maxOut = timeout;
#endif
    struct iwx_host_cmd hcmd = {
        .id = iwx_cmd_id(IWX_SCAN_REQ_UMAC, IWX_LONG_GROUP, 0),
        .len = { 0, },
        .data = { NULL, },
        .flags = 0,
    };
    
    req_len = iwx_umac_scan_size(sc);
    req = (struct iwx_scan_req_umac_v14 *)malloc(req_len, 0,
                                             (async ? M_NOWAIT : M_WAITOK) | M_ZERO);
    if (req == NULL)
        return ENOMEM;
    
    hcmd.len[0] = (uint16_t)req_len;
    hcmd.data[0] = (void *)req;
    hcmd.flags |= async ? IWX_CMD_ASYNC : 0;
    
    general_params = &req->scan_params.general_params;
    
    req->ooc_priority = htole32(IWX_SCAN_PRIORITY_EXT_6);
    
    if (!scanActive)
        gen_flags |= IWX_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE;
    
    gen_flags |= IWX_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL |
    IWX_UMAC_SCAN_GEN_FLAGS_V2_ADAPTIVE_DWELL;
    
#ifdef AIRPORT_WCL
    if (timing.fragmented) {
        gen_flags |= IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC1;
        general_params->num_of_fragments[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_NUM_OF_FRAGS;
        if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT)) {
            gen_flags |= IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC2;
            general_params->num_of_fragments[IWX_SCAN_HB_LMAC_IDX] = IWL_SCAN_NUM_OF_FRAGS;
        }
    }
#endif
    req->scan_params.general_params.flags = gen_flags;
    
    general_params->adwell_default_social_chn =
        IWX_SCAN_ADWELL_DEFAULT_N_APS_SOCIAL;
    general_params->adwell_default_2g = IWX_SCAN_ADWELL_DEFAULT_LB_N_APS;
    general_params->adwell_default_5g = IWX_SCAN_ADWELL_DEFAULT_HB_N_APS;
    if (scanActive && scanSSIDLength != 0)
        general_params->adwell_max_budget =
            cpu_to_le16(IWX_SCAN_ADWELL_MAX_BUDGET_DIRECTED_SCAN);
    else
        general_params->adwell_max_budget =
            cpu_to_le16(IWX_SCAN_ADWELL_MAX_BUDGET_FULL_SCAN);
    
    general_params->scan_priority = htole32(IWX_SCAN_PRIORITY_EXT_6);
    general_params->max_out_of_time[IWX_SCAN_LB_LMAC_IDX] =
        maxOut;
    general_params->suspend_time[IWX_SCAN_LB_LMAC_IDX] =
        timeout;
    
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT)) {
        general_params->max_out_of_time[IWX_SCAN_HB_LMAC_IDX] = maxOut;
        general_params->suspend_time[IWX_SCAN_HB_LMAC_IDX] = timeout;
    }

    general_params->active_dwell[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_DWELL_ACTIVE;
    general_params->passive_dwell[IWX_SCAN_LB_LMAC_IDX] = IWL_SCAN_DWELL_PASSIVE;
    general_params->active_dwell[IWX_SCAN_HB_LMAC_IDX] = IWL_SCAN_DWELL_ACTIVE;
    general_params->passive_dwell[IWX_SCAN_HB_LMAC_IDX] = IWL_SCAN_DWELL_PASSIVE;
    
    /* Specify the scan plan: We'll do one iteration. */
    req->scan_params.periodic_params.schedule[0].interval = 0;
    req->scan_params.periodic_params.schedule[0].iter_count = 1;
    
    err = iwx_fill_probe_req(sc, &req->scan_params.probe_params.preq);
    if (err)
        return err;
    if (scanActive) {
        req->scan_params.probe_params.direct_scan[0].id = IEEE80211_ELEMID_SSID;
        req->scan_params.probe_params.direct_scan[0].len = scanSSIDLength;
        memcpy(req->scan_params.probe_params.direct_scan[0].ssid, scanSSID,
               scanSSIDLength);
    }
    
    cp = &req->scan_params.channel_params;
    
    cp->flags = IWX_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER;
    cp->count = iwx_umac_scan_fill_channels(sc,
                                            (struct iwx_scan_channel_cfg_umac *)cp->channel_config,
                                            scanActive, bgscan);
    {
        bool extended = isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER);
        const struct iwx_scan_channel_cfg_umac *cfg =
            (const struct iwx_scan_channel_cfg_umac *)cp->channel_config;
        char channels[96];
        size_t offset = 0;
        channels[0] = '\0';
        for (uint32_t i = 0; i < cp->count && i < 12 && offset + 8 < sizeof(channels); i++) {
            int written = snprintf(channels + offset, sizeof(channels) - offset, "%s%u%s",
                                   i ? "," : "",
                                   extended ? cfg[i].v2.channel_num : cfg[i].v1.channel_num,
                                   extended && cfg[i].v2.band == IWX_PHY_BAND_5 ? "g" : "");
            if (written <= 0)
                break;
            offset += (size_t)written;
        }
    }
    cp->n_aps_override[0] = IWX_SCAN_ADWELL_N_APS_GO_FRIENDLY;
    cp->n_aps_override[1] = IWX_SCAN_ADWELL_N_APS_SOCIAL_CHS;
    
    err = iwx_send_cmd(sc, &hcmd);
    ::free(req);
    return err;
}

void ItlIwx::
iwx_mcc_update(struct iwx_softc *sc, struct iwx_mcc_chub_notif *notif)
{
   struct ieee80211com *ic = &sc->sc_ic;
   struct _ifnet *ifp = IC2IFP(ic);

    snprintf(sc->sc_fw_mcc, sizeof(sc->sc_fw_mcc), "%c%c",
             (le16toh(notif->mcc) & 0xff00) >> 8, le16toh(notif->mcc) & 0xff);
    sc->sc_fw_mcc_int = notif->mcc;
    /* Eric semantics: a fixed domain is not replaced, and a test-mode answer
     * is not a country to restore after the next firmware init. */
    if (!sc->sc_mcc_fixed && notif->source_id != IWX_MCC_SOURCE_MCC_API &&
        iwx_resolved_mcc(sc->sc_fw_mcc)) {
        memcpy(sc->sc_mcc_last, sc->sc_fw_mcc, sizeof(sc->sc_mcc_last));
        sc->sc_mcc_last_source = notif->source_id;
        sc->sc_mcc_last_valid = 1;
    }

    if (ifp->if_flags & IFF_DEBUG) {
        DPRINTFN(3, ("%s: firmware has detected regulatory domain '%s' "
               "(0x%x)\n", DEVNAME(sc), sc->sc_fw_mcc, le16toh(notif->mcc)));
    }

   /* TODO: Schedule a task to send MCC_UPDATE_CMD? */
}

uint8_t ItlIwx::
iwx_ridx2rate(struct ieee80211_rateset *rs, int ridx)
{
    int i;
    uint8_t rval;
    
    for (i = 0; i < rs->rs_nrates; i++) {
        rval = (rs->rs_rates[i] & IEEE80211_RATE_VAL);
        if (rval == iwx_rates[ridx].rate)
            return rs->rs_rates[i];
    }
    
    return 0;
}

int ItlIwx::
iwx_rval2ridx(int rval)
{
    int ridx;
    
    for (ridx = 0; ridx < nitems(iwx_rates); ridx++) {
        if (iwx_rates[ridx].plcp == IWX_RATE_INVM_PLCP)
            continue;
        if (rval == iwx_rates[ridx].rate)
            break;
    }
    
    return ridx;
}

int ItlIwx::
iwx_rate2idx(int rate)
{
    const struct ieee80211_rateset *rs = &ieee80211_std_rateset_11a;
    int idx;
    
    for (idx = 0; idx < rs->rs_nrates; idx++) {
        if (rs->rs_rates[idx] == rate)
            return idx;
    }
    
    return 0;
}

void ItlIwx::
iwx_ack_rates(struct iwx_softc *sc, struct iwx_node *in, int *cck_rates,
              int *ofdm_rates)
{
    struct ieee80211_node *ni = &in->in_ni;
    struct ieee80211_rateset *rs = &ni->ni_rates;
    int lowest_present_ofdm = -1;
    int lowest_present_cck = -1;
    uint8_t cck = 0;
    uint8_t ofdm = 0;
    int i;
    
    if (ni->ni_chan == IEEE80211_CHAN_ANYC ||
        IEEE80211_IS_CHAN_2GHZ(ni->ni_chan)) {
        for (i = IWX_FIRST_CCK_RATE; i < IWX_FIRST_OFDM_RATE; i++) {
            if ((iwx_ridx2rate(rs, i) & IEEE80211_RATE_BASIC) == 0)
                continue;
            cck |= (1 << i);
            if (lowest_present_cck == -1 || lowest_present_cck > i)
                lowest_present_cck = i;
        }
    }
    for (i = IWX_FIRST_OFDM_RATE; i <= IWX_LAST_NON_HT_RATE; i++) {
        if ((iwx_ridx2rate(rs, i) & IEEE80211_RATE_BASIC) == 0)
            continue;
        ofdm |= (1 << (i - IWX_FIRST_OFDM_RATE));
        if (lowest_present_ofdm == -1 || lowest_present_ofdm > i)
            lowest_present_ofdm = i;
    }
    
    /*
     * Now we've got the basic rates as bitmaps in the ofdm and cck
     * variables. This isn't sufficient though, as there might not
     * be all the right rates in the bitmap. E.g. if the only basic
     * rates are 5.5 Mbps and 11 Mbps, we still need to add 1 Mbps
     * and 6 Mbps because the 802.11-2007 standard says in 9.6:
     *
     *    [...] a STA responding to a received frame shall transmit
     *    its Control Response frame [...] at the highest rate in the
     *    BSSBasicRateSet parameter that is less than or equal to the
     *    rate of the immediately previous frame in the frame exchange
     *    sequence ([...]) and that is of the same modulation class
     *    ([...]) as the received frame. If no rate contained in the
     *    BSSBasicRateSet parameter meets these conditions, then the
     *    control frame sent in response to a received frame shall be
     *    transmitted at the highest mandatory rate of the PHY that is
     *    less than or equal to the rate of the received frame, and
     *    that is of the same modulation class as the received frame.
     *
     * As a consequence, we need to add all mandatory rates that are
     * lower than all of the basic rates to these bitmaps.
     */
    
    if (IWX_RATE_24M_INDEX < lowest_present_ofdm)
        ofdm |= IWX_RATE_BIT_MSK(24) >> IWX_FIRST_OFDM_RATE;
    if (IWX_RATE_12M_INDEX < lowest_present_ofdm)
        ofdm |= IWX_RATE_BIT_MSK(12) >> IWX_FIRST_OFDM_RATE;
    /* 6M already there or needed so always add */
    ofdm |= IWX_RATE_BIT_MSK(6) >> IWX_FIRST_OFDM_RATE;
    
    /*
     * CCK is a bit more complex with DSSS vs. HR/DSSS vs. ERP.
     * Note, however:
     *  - if no CCK rates are basic, it must be ERP since there must
     *    be some basic rates at all, so they're OFDM => ERP PHY
     *    (or we're in 5 GHz, and the cck bitmap will never be used)
     *  - if 11M is a basic rate, it must be ERP as well, so add 5.5M
     *  - if 5.5M is basic, 1M and 2M are mandatory
     *  - if 2M is basic, 1M is mandatory
     *  - if 1M is basic, that's the only valid ACK rate.
     * As a consequence, it's not as complicated as it sounds, just add
     * any lower rates to the ACK rate bitmap.
     */
    if (IWX_RATE_11M_INDEX < lowest_present_cck)
        cck |= IWX_RATE_BIT_MSK(11) >> IWX_FIRST_CCK_RATE;
    if (IWX_RATE_5M_INDEX < lowest_present_cck)
        cck |= IWX_RATE_BIT_MSK(5) >> IWX_FIRST_CCK_RATE;
    if (IWX_RATE_2M_INDEX < lowest_present_cck)
        cck |= IWX_RATE_BIT_MSK(2) >> IWX_FIRST_CCK_RATE;
    /* 1M already there or needed so always add */
    cck |= IWX_RATE_BIT_MSK(1) >> IWX_FIRST_CCK_RATE;
    
    *cck_rates = cck;
    *ofdm_rates = ofdm;
}

static uint8_t iwx_mvm_mac80211_ac_to_ucode_ac(enum ieee80211_edca_ac ac)
{
   static const uint8_t mac80211_ac_to_ucode_ac[] = {
       IWX_AC_BE,
       IWX_AC_BK,
       IWX_AC_VI,
       IWX_AC_VO
   };

   return mac80211_ac_to_ucode_ac[ac];
}

void ItlIwx::
iwx_mac_ctxt_cmd_common(struct iwx_softc *sc, struct iwx_node *in,
                        struct iwx_mac_ctx_cmd *cmd, uint32_t action)
{
#define IWX_EXP2(x)    ((1 << (x)) - 1)    /* CWmin = 2^ECWmin - 1 */
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = ic->ic_bss;
    int cck_ack_rates, ofdm_ack_rates;
    int i;
    
    cmd->id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id,
                                                        in->in_color));
    cmd->action = htole32(action);

    if (action == IWX_FW_CTXT_ACTION_REMOVE)
        return;

    if (ic->ic_opmode == IEEE80211_M_MONITOR)
        cmd->mac_type = htole32(IWX_FW_MAC_TYPE_LISTENER);
    else if (ic->ic_opmode == IEEE80211_M_STA)
        cmd->mac_type = htole32(IWX_FW_MAC_TYPE_BSS_STA);
    else
        panic("unsupported operating mode %d\n", ic->ic_opmode);
    cmd->tsf_id = htole32(IWX_TSF_ID_A);
    
    IEEE80211_ADDR_COPY(cmd->node_addr, ic->ic_myaddr);
    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        IEEE80211_ADDR_COPY(cmd->bssid_addr, etherbroadcastaddr);
        return;
    }
    
    IEEE80211_ADDR_COPY(cmd->bssid_addr, in->in_macaddr);
    iwx_ack_rates(sc, in, &cck_ack_rates, &ofdm_ack_rates);
    cmd->cck_rates = htole32(cck_ack_rates);
    cmd->ofdm_rates = htole32(ofdm_ack_rates);
    
    cmd->cck_short_preamble
    = htole32((ic->ic_flags & IEEE80211_F_SHPREAMBLE)
              ? IWX_MAC_FLG_SHORT_PREAMBLE : 0);
    cmd->short_slot
    = htole32((ic->ic_flags & IEEE80211_F_SHSLOT)
              ? IWX_MAC_FLG_SHORT_SLOT : 0);
    
    for (i = 0; i < EDCA_NUM_AC; i++) {
        struct ieee80211_edca_ac_params *ac = &ic->ic_edca_ac[i];
        /*
         * The firmware indexes the EDCA table by gen2 TX FIFO (slots 1..4;
         * slot 0 is the command FIFO). Use the FIFO index directly, matching
         * OpenBSD, rather than a separate 0..3 "ucode AC" mapping which would
         * shift every record down one slot and leave the VO FIFO (slot 4) empty.
         */
        int txf = iwx_ac_to_tx_fifo[i];

        cmd->ac[txf].cw_min = htole16(IWX_EXP2(ac->ac_ecwmin));
        cmd->ac[txf].cw_max = htole16(IWX_EXP2(ac->ac_ecwmax));
        cmd->ac[txf].aifsn = ac->ac_aifsn;
        cmd->ac[txf].fifos_mask = (1 << txf);
        cmd->ac[txf].edca_txop = htole16(ac->ac_txoplimit * 32);
    }
    if (ni->ni_flags & IEEE80211_NODE_QOS)
        cmd->qos_flags |= htole32(IWX_MAC_QOS_FLG_UPDATE_EDCA);
    
    if (ni->ni_flags & IEEE80211_NODE_HT) {
        enum ieee80211_htprot htprot =
        (enum ieee80211_htprot)(ni->ni_htop1 & IEEE80211_HTOP1_PROT_MASK);
        
        /* The fw does not distinguish between ht and fat */
        uint32_t ht_flag = IWX_MAC_PROT_FLG_HT_PROT | IWX_MAC_PROT_FLG_FAT_PROT;
        
        /*
         * See section 9.23.3.1 of IEEE 80211-2012.
         * Nongreenfield HT STAs Present is not supported.
         */
        switch (htprot) {
            case IEEE80211_HTPROT_NONE:
                break;
            case IEEE80211_HTPROT_NONMEMBER:
            case IEEE80211_HTPROT_NONHT_MIXED:
                cmd->protection_flags = htole32(ht_flag);
                break;
            case IEEE80211_HTPROT_20MHZ:
                /* Protect when channel wider than 20MHz */
                if (ni->ni_chw > IEEE80211_CHAN_WIDTH_20)
                    cmd->protection_flags = htole32(ht_flag);
                break;
            default:
                XYLog("Illegal protection mode %d\n", htprot);
                break;
        }
        
    }
    if (ni->ni_chw != IEEE80211_CHAN_WIDTH_20_NOHT)
        cmd->qos_flags |= htole32(IWX_MAC_QOS_FLG_TGN);
    if (ic->ic_flags & IEEE80211_F_USEPROT)
        cmd->protection_flags |= htole32(IWX_MAC_PROT_FLG_TGG_PROTECT);
    
    cmd->filter_flags = htole32(IWX_MAC_FILTER_ACCEPT_GRP);
#undef IWX_EXP2
}

void ItlIwx::
iwx_mac_ctxt_cmd_fill_sta(struct iwx_softc *sc, struct iwx_node *in,
                          struct iwx_mac_data_sta *sta, int assoc)
{
    struct ieee80211_node *ni = &in->in_ni;
    uint32_t dtim_off;
    uint64_t tsf;
    
    dtim_off = ni->ni_dtimcount * ni->ni_intval * IEEE80211_DUR_TU;
    memcpy(&tsf, ni->ni_tstamp, sizeof(tsf));
    tsf = letoh64(tsf);

    sta->is_assoc = htole32(assoc);
    /*
     * The system-time/TSF DTIM state and the first-beacon arrival time are
     * only meaningful once associated. OpenBSD fills them only in that case.
     */
    if (assoc) {
        sta->dtim_time = htole32(ni->ni_rstamp + dtim_off);
        sta->dtim_tsf = htole64(tsf + dtim_off);
        sta->assoc_beacon_arrive_time = htole32(ni->ni_rstamp);
    }
    /*
     * Beacon interval / DTIM interval / listen interval are filled
     * unconditionally (even before association) so the MAC context never
     * reaches the firmware with a zero beacon interval, which would break
     * the TBTT/TSF timing math and trigger an assertion.
     */
    sta->bi = htole32(ni->ni_intval);
    sta->reserved1 = htole32(0);
    sta->dtim_interval = htole32(ni->ni_intval * ni->ni_dtimperiod);
    sta->data_policy = htole32(0);
    sta->listen_interval = htole32(10);
    sta->assoc_id = htole32(IEEE80211_AID(ni->ni_associd));
}

int ItlIwx::
iwx_mac_ctxt_cmd(struct iwx_softc *sc, struct iwx_node *in, uint32_t action,
                 int assoc)
{
    if (sc->sc_use_mld_api)
        return iwx_mld_mac_ctxt_cmd(sc, in, action, assoc);
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = &in->in_ni;
    struct iwx_mac_ctx_cmd cmd;
    int active = (sc->sc_flags & IWX_FLAG_MAC_ACTIVE);
    
    if (action == IWX_FW_CTXT_ACTION_ADD && active) {
        XYLog("MAC already added\n");
        return 0;
    }
    if (action == IWX_FW_CTXT_ACTION_REMOVE && !active) {
        XYLog("MAC already removed\n");
        return 0;
    }
    
    memset(&cmd, 0, sizeof(cmd));
    
    iwx_mac_ctxt_cmd_common(sc, in, &cmd, action);

    if (action == IWX_FW_CTXT_ACTION_REMOVE) {
        return iwx_send_cmd_pdu(sc, IWX_MAC_CONTEXT_CMD, 0,
                                sizeof(cmd), &cmd);
    }

    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        cmd.filter_flags |= htole32(IWX_MAC_FILTER_IN_PROMISC |
                                    IWX_MAC_FILTER_IN_CONTROL_AND_MGMT |
                                    IWX_MAC_FILTER_ACCEPT_GRP |
                                    IWX_MAC_FILTER_IN_BEACON |
                                    IWX_MAC_FILTER_IN_PROBE_REQUEST |
                                    IWX_MAC_FILTER_IN_CRC32);
    } else if (!assoc || !ni->ni_associd || !ni->ni_dtimperiod) {
        /*
         * Allow beacons to pass through as long as we are not
         * associated or we do not have dtim period information.
         */
        cmd.filter_flags |= htole32(IWX_MAC_FILTER_IN_BEACON);
    }
    /*
     * Fill the station MAC data unconditionally (matching OpenBSD), even
     * before association, so the beacon/DTIM/listen fields are never zero.
     */
    iwx_mac_ctxt_cmd_fill_sta(sc, in, &cmd.sta, assoc);

    if (ni->ni_flags & IEEE80211_NODE_HE) {
        cmd.filter_flags |= htole32(IWX_MAC_FILTER_IN_11AX);
    }
    // AWDL action frames are not addressed to our BSS.
    if (ic->ic_vendor_action_handler)
        cmd.filter_flags |= htole32(IWX_MAC_FILTER_IN_CONTROL_AND_MGMT);
    
    return iwx_send_cmd_pdu(sc, IWX_MAC_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
}

int ItlIwx::
iwx_clear_statistics(struct iwx_softc *sc)
{
    struct iwx_statistics_cmd scmd = {
        .flags = htole32(IWX_STATISTICS_FLG_CLEAR)
    };
    struct iwx_host_cmd cmd = {
        .id = IWX_STATISTICS_CMD,
        .len[0] = sizeof(scmd),
        .data[0] = &scmd,
        .flags = IWX_CMD_WANT_RESP,
        .resp_pkt_len = sizeof(struct iwx_notif_statistics),
    };
    int err;
    
    err = iwx_send_cmd(sc, &cmd);
    if (err)
        return err;
    
    iwx_free_resp(sc, &cmd);
    return 0;
}

int ItlIwx::
iwx_update_quotas(struct iwx_softc *sc, struct iwx_node *in, int running)
{
    struct iwx_time_quota_cmd cmd;
    int i, idx, num_active_macs, quota, quota_rem;
    int colors[IWX_MAX_BINDINGS] = { -1, -1, -1, -1, };
    int n_ifs[IWX_MAX_BINDINGS] = {0, };
    uint16_t id;
    
    memset(&cmd, 0, sizeof(cmd));
    
    /* currently, PHY ID == binding ID */
    if (in && in->in_phyctxt) {
        id = in->in_phyctxt->id;
        KASSERT(id < IWX_MAX_BINDINGS, "id < IWX_MAX_BINDINGS");
        colors[id] = in->in_phyctxt->color;
        if (running)
            n_ifs[id] = 1;
    }
    
    /*
     * The FW's scheduling session consists of
     * IWX_MAX_QUOTA fragments. Divide these fragments
     * equally between all the bindings that require quota
     */
    num_active_macs = 0;
    for (i = 0; i < IWX_MAX_BINDINGS; i++) {
        cmd.quotas[i].id_and_color = htole32(IWX_FW_CTXT_INVALID);
        num_active_macs += n_ifs[i];
    }
    
    quota = 0;
    quota_rem = 0;
    if (num_active_macs) {
        quota = IWX_MAX_QUOTA / num_active_macs;
        quota_rem = IWX_MAX_QUOTA % num_active_macs;
    }
    
    for (idx = 0, i = 0; i < IWX_MAX_BINDINGS; i++) {
        if (colors[i] < 0)
            continue;
        
        cmd.quotas[idx].id_and_color =
        htole32(IWX_FW_CMD_ID_AND_COLOR(i, colors[i]));
        
        if (n_ifs[i] <= 0) {
            cmd.quotas[idx].quota = htole32(0);
            cmd.quotas[idx].max_duration = htole32(0);
        } else {
            cmd.quotas[idx].quota = htole32(quota * n_ifs[i]);
            cmd.quotas[idx].max_duration = htole32(0);
        }
        idx++;
    }
    
    /* Give the remainder of the session to the first binding */
    cmd.quotas[0].quota = htole32(le32toh(cmd.quotas[0].quota) + quota_rem);
    
    return iwx_send_cmd_pdu(sc, IWX_TIME_QUOTA_CMD, 0,
                            sizeof(cmd), &cmd);
}

void ItlIwx::
iwx_add_task(struct iwx_softc *sc, struct taskq *taskq, struct task *task)
{
    XYLog("%s %s\n", __FUNCTION__, task->name);
    int s = splnet();
    
    if (sc->sc_flags & IWX_FLAG_SHUTDOWN) {
        XYLog("%s %s sc->sc_flags & IWX_FLAG_SHUTDOWN\n", __FUNCTION__, task->name);
        splx(s);
        return;
    }
    
    //    refcnt_take(&sc->task_refs);
    if (!task_add(taskq, task)) {
        //        refcnt_rele_wake(&sc->task_refs);
    }
    splx(s);
}

void ItlIwx::
iwx_del_task(struct iwx_softc *sc, struct taskq *taskq, struct task *task)
{
    XYLog("%s %s\n", __FUNCTION__, task->name);
    if (task_del(taskq, task)) {
        //        refcnt_rele(&sc->task_refs);
    }
}

static uint64_t iwx_uptime_us()

{
    uint64_t ns;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000;
}

static bool iwx_controller_feature_enabled(IOService *controller, const char *key)
{
    if (controller == NULL)
        return true;
    OSBoolean *configured = OSDynamicCast(OSBoolean, controller->getProperty(key));
    return configured == NULL || configured->getValue();
}

static void iwx_awdl_boot_override(struct iwx_softc *sc, const char *arg, uint32_t flag)
{
    int value;
    if (!PE_parse_boot_argn(arg, &value, sizeof(value)))
        return;
    if (value)
        sc->sc_awdl_feature_mask |= flag;
    else
        sc->sc_awdl_feature_mask &= ~flag;
}

static void iwx_awdl_configure_features(struct iwx_softc *sc, IOService *controller)
{
    sc->sc_awdl_feature_mask = 0;
    if (!iwx_controller_feature_enabled(controller, "EnableAWDL"))
        return;
    if (iwx_controller_feature_enabled(controller, "EnableAWDLPromisc"))
        sc->sc_awdl_feature_mask |= IWX_AWDL_FEATURE_PROMISC;
    if (iwx_controller_feature_enabled(controller, "EnableAWDLListener"))
        sc->sc_awdl_feature_mask |= IWX_AWDL_FEATURE_LISTENER;
    if (iwx_controller_feature_enabled(controller, "EnableAWDLClient"))
        sc->sc_awdl_feature_mask |= IWX_AWDL_FEATURE_CLIENT;
    if (iwx_controller_feature_enabled(controller, "EnableAWDLP2P"))
        sc->sc_awdl_feature_mask |= IWX_AWDL_FEATURE_P2P;
    iwx_awdl_boot_override(sc, "-itlawdlpromisc", IWX_AWDL_FEATURE_PROMISC);
    iwx_awdl_boot_override(sc, "-itlawdllistener", IWX_AWDL_FEATURE_LISTENER);
    iwx_awdl_boot_override(sc, "-itlawdlclient", IWX_AWDL_FEATURE_CLIENT);
    iwx_awdl_boot_override(sc, "-itlawdlp2p", IWX_AWDL_FEATURE_P2P);
}

static bool iwx_awdl_promisc_enabled(struct iwx_softc *sc)
{
    return (sc->sc_awdl_feature_mask & IWX_AWDL_FEATURE_PROMISC) != 0;
}

static bool iwx_awdl_listener_enabled(struct iwx_softc *sc)
{
    return (sc->sc_awdl_feature_mask & IWX_AWDL_FEATURE_LISTENER) != 0;
}

/* Client and listener modes share the standing AWDL MAC; client takes precedence. */
static bool iwx_awdl_client_enabled(struct iwx_softc *sc)
{
    return (sc->sc_awdl_feature_mask & IWX_AWDL_FEATURE_CLIENT) != 0;
}

static bool iwx_p2p_listen_enabled(struct iwx_softc *sc)
{
    return (sc->sc_awdl_feature_mask & IWX_AWDL_FEATURE_P2P) != 0;
}

/* uid of the AWDL listen scan (net80211 scans use 0); see iwx_awdl_listen. */
#define IWX_AWDL_LISTEN_UID 1

int ItlIwx::
iwx_scan(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    struct _ifnet *ifp = IC2IFP(ic);
    int err;

    sc->sc_scan_lar_deferred = 0;
    if (sc->sc_flags & IWX_FLAG_SCAN_ABORTING)
        return EBUSY;
    /*
     * Upstream refuses to scan until the firmware has returned an MCC
     * regdomain, because scanning before LAR settles can crash it. The flag is
     * cleared at every hardware init, so this covers the window after a reset
     * as well as the first boot.
     */
    if (sc->sc_nvm.lar_enabled && !sc->sc_mcc_profile_synced) {
#ifdef AIRPORT_WCL
        iwx_record_diagnostic(sc, "scan-blocked-lar", __FUNCTION__, 0, EBUSY, 0);
#endif
        sc->sc_scan_lar_deferred = 1;
        return EBUSY;
    }
    iwx_awdl_listen_abort(sc);
    if (sc->sc_flags & IWX_FLAG_BGSCAN) {
        err = iwx_scan_abort(sc);
        if (err) {
            XYLog("%s: could not abort background scan\n",
                  DEVNAME(sc));
            return err;
        }
    }
    
    err = iwx_umac_scan(sc, 0);
    /*
     * A request with no channel left to scan is an empty scan, not a fault:
     * mac80211 completes a scan the driver cannot start as aborted and goes on,
     * and so does a batch that finds nothing after the first. Restarting the
     * firmware for it, as every other error here does, took the interface away
     * from the join that was waiting behind the scan.
     */
    const bool nothingToScan = err == ENOENT;
    if (err && !nothingToScan) {
        XYLog("%s: could not initiate scan\n", DEVNAME(sc));
        return err;
    }

    /*
     * The current mode might have been fixed during association.
     * Ensure all channels get scanned.
     */
    if (IFM_MODE(ic->ic_media.ifm_cur->ifm_media) == IFM_AUTO)
        ieee80211_setmode(ic, IEEE80211_MODE_AUTO);
    
    sc->sc_flags |= IWX_FLAG_SCANNING;
    if (ifp->if_flags & IFF_DEBUG)
        XYLog("%s: %s -> %s\n", ifp->if_xname,
              ieee80211_state_name[ic->ic_state],
              ieee80211_state_name[IEEE80211_S_SCAN]);
    if ((sc->sc_flags & IWX_FLAG_BGSCAN) == 0) {
        ieee80211_set_link_state(ic, LINK_STATE_DOWN);
        ieee80211_node_cleanup(ic, ic->ic_bss);
    }
    ic->ic_state = IEEE80211_S_SCAN;
    getMainCommandGate()->commandWakeup(&ic->ic_state); /* wake iwx_init() */
    if (nothingToScan)
        iwx_endscan(sc, IWX_SCAN_OFFLOAD_COMPLETED, false);
    
    return 0;
}

int ItlIwx::
iwx_bgscan(struct ieee80211com *ic)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_softc *sc = (struct iwx_softc *)IC2IFP(ic)->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    int err;

    if (sc->sc_flags & IWX_FLAG_SCAN_ABORTING) {
        ic->ic_flags &= ~IEEE80211_F_DISABLE_BG_AUTO_CONNECT;
        return EBUSY;
    }
    if (sc->sc_flags & IWX_FLAG_SCANNING)
        return 0;
    
    that->iwx_awdl_listen_abort(sc);
    err = that->iwx_umac_scan(sc, 1);
    if (err) {
        XYLog("%s: could not initiate scan\n", DEVNAME(sc));
        return err;
    }
    
    sc->sc_flags |= IWX_FLAG_BGSCAN;
    return 0;
}

/*
 * AWDL listen. Uses the firmware scan engine as a short, passive visit to one
 * channel (the AWDL social channel) while staying associated: the same
 * off-channel mechanism a background scan uses, but with uid 1 so its
 * completion is told apart from net80211 scans (uid 0) in iwx_notif_intr,
 * and without IWX_FLAG_SCANNING/BGSCAN so net80211 never sees it.
 * Frames received off-channel reach ieee80211_inputm as usual.
 */
int ItlIwx::
iwx_awdl_listen(struct ieee80211com *ic, uint8_t chan, uint16_t dwell_tu)
{
    struct iwx_softc *sc = (struct iwx_softc *)IC2IFP(ic)->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (sc->sc_flags & (IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN | IWX_FLAG_SHUTDOWN |
                        IWX_FLAG_HW_ERR | IWX_FLAG_RFKILL))
        return EBUSY;
    /* iwx_p2p_roc does its own busy check, with recovery from a lost notification. */
    if ((sc->sc_awdl_listen_active && !iwx_p2p_listen_enabled(sc)) ||
        ic->ic_state != IEEE80211_S_RUN || (ic->ic_flags & IEEE80211_F_BGSCAN))
        return EBUSY;
#ifdef AIRPORT_WCL
    if (ic->ic_wcl_scan_requested)
        return EBUSY;
#endif
    if (chan == 0 || chan > IEEE80211_CHAN_MAX || ic->ic_channels[chan].ic_flags == 0)
        return EINVAL;
    int err;
    if ((iwx_awdl_listener_enabled(sc) && !sc->sc_use_mld_api) ||
        ((iwx_awdl_listener_enabled(sc) || iwx_awdl_client_enabled(sc)) && sc->sc_use_mld_api)) {
        if (sc->sc_use_mld_api && iwx_awdl_client_enabled(sc) && ic->ic_awdl_sync_period_tu < 17)
            return EAGAIN;
        /*
         * sc_listener_tries survives firmware restarts: one attempt per boot, never a crash loop.
         * Only with the station associated: the hunt runs from the first scan on, and in AWDL-8 both
         * attempts were spent right after a firmware start, in INIT, where ic_bss is a placeholder node
         * whose channel says nothing, and neither the band choice nor the result meant anything.
         */
        if (!sc->sc_listener_up && sc->sc_listener_tries < 1 && ic->ic_state == IEEE80211_S_RUN &&
            ic->ic_bss && ic->ic_bss->ni_chan != IEEE80211_CHAN_ANYC) {
            sc->sc_listener_tries++;
            ic->ic_awdl_listener_tries = sc->sc_listener_tries;
            err = sc->sc_use_mld_api ?
                that->iwx_mld_listener_setup(sc) :
                that->iwx_legacy_listener_setup(sc);
            if (err) {
                sc->sc_awdl_listen_fail++;
                // Setup can sleep across a firmware restart; do not start ROC from that failed call.
                return err;
            }
        }
        if (sc->sc_listener_up) {
            /* The radio is already there for good; only the listener's own channel is on offer. */
            if (chan != sc->sc_listener_chan)
                return EBUSY;
            ic->ic_awdl_listen_chan = chan;
            sc->sc_awdl_listen_active = 1;
            sc->sc_aux_roc_running = 1;
            return 0;
        }
    }
    if (iwx_p2p_listen_enabled(sc)) {
        err = that->iwx_p2p_roc(sc, chan, dwell_tu);
        if (!err)
            ic->ic_awdl_listen_chan = chan;
        return err;
    }
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_HOTSPOT_SUPPORT)) {
        /* Scan dwells only pass beacons (A/B tested), so remain on channel. */
        if (sc->sc_aux_roc_pending || sc->sc_aux_roc_running)
            return EBUSY;
        err = that->iwx_aux_roc(sc, chan, dwell_tu);
        if (err)
            sc->sc_awdl_listen_fail++;
        else
            ic->ic_awdl_listen_chan = chan;
        return err;
    }
    if (that->iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC) != 14)
        return ENOTSUP;
    err = that->iwx_awdl_listen_v14(sc, chan, dwell_tu);
    if (err) {
        sc->sc_awdl_listen_fail++;
        return err;
    }
    ic->ic_awdl_listen_chan = chan;
    sc->sc_awdl_listen_active = 1;
    sc->sc_awdl_listen_count++;
    return 0;
}

/*
 * AWDL transmit (stage 3). Only while a P2P listen dwell is running on chan:
 * the frame goes on the P2P broadcast station's queue (iwx_p2p_setup), which
 * the firmware serves on the P2P PHY context, i.e. the dwell channel. Fixed
 * 6 Mbps OFDM (also on 2.4 GHz), no encryption, no ACK expected (broadcast).
 * Completion is counted in iwx_rx_tx_cmd.
 */
int ItlIwx::
iwx_awdl_tx(struct ieee80211com *ic, uint8_t chan, const uint8_t *frame, size_t len)
{
    struct iwx_softc *sc = (struct iwx_softc *)IC2IFP(ic)->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (!iwx_p2p_listen_enabled(sc) || !sc->sc_p2p_queue || !sc->sc_aux_roc_running ||
        ic->ic_awdl_listen_chan != chan || ic->ic_bss == NULL ||
        (sc->sc_flags & (IWX_FLAG_SHUTDOWN | IWX_FLAG_HW_ERR | IWX_FLAG_RFKILL))) {
        ic->ic_awdl_tx_busy++;
        return EAGAIN;
    }
    int err = that->iwx_awdl_tx_frame(sc, frame, len);
    if (err)
        ic->ic_awdl_tx_err++;
    else
        ic->ic_awdl_tx_sent++;
    return err;
}

/* Same descriptor layout as iwx_tx, for a frame that net80211 never saw. */
int ItlIwx::
iwx_awdl_tx_frame(struct iwx_softc *sc, const uint8_t *frame, size_t len)
{
    struct ieee80211com *ic = &sc->sc_ic;
    const u_int hdrlen = sizeof(struct ieee80211_frame);
    IOPhysicalSegment segs[IWX_TFH_NUM_TBS - 2];
    uint64_t paddr;
    mbuf_t m = NULL;
    
    if (len <= hdrlen || len > MCLBYTES)
        return EINVAL;
    int qid = sc->sc_aux_roc_qid;
    if (qid <= 0 || qid >= (int)nitems(sc->txq))
        return ENXIO;
    struct iwx_tx_ring *ring = &sc->txq[qid];
    if (ring->ring_count == 0 || !ring->desc || !ring->cmd)
        return ENXIO;
    if (ring->queued >= ring->hi_mark)
        return ENOBUFS;
    int idx = ring->cur & (ring->ring_count - 1);
    struct iwx_tx_data *data = &ring->data[idx];
    if (data->m)
        return ENOBUFS;
    
    if (mbuf_gethdr(MBUF_DONTWAIT, MBUF_TYPE_DATA, &m) != 0 || !m)
        return ENOMEM;
    if (len > mbuf_get_mhlen() &&
        (mbuf_mclget(MBUF_DONTWAIT, MBUF_TYPE_DATA, &m) != 0 || !(mbuf_flags(m) & MBUF_EXT))) {
        mbuf_freem(m);
        return ENOMEM;
    }
    memcpy(mbuf_data(m), frame, len);
    mbuf_setlen(m, len);
    mbuf_pkthdr_setlen(m, len);
    
    struct iwx_tfh_tfd *desc = &ring->desc[idx];
    memset(desc, 0, sizeof(*desc));
    struct iwx_device_cmd *cmd = &ring->cmd[idx];
    cmd->hdr.cmd = IWX_TX_CMD;
    cmd->hdr.group_id = 0;
    cmd->hdr.qid = ring->qid;
    cmd->hdr.idx = idx;
    
    /*
     * Management frames (PSF, MIF) go at the 6 Mbps basic rate. Data frames
     * carry the transfer: with no station there is no rate scaling to pick a
     * rate, and 6 Mbps would cap AirDrop below 5 Mbit/s, so they use 54 Mbps,
     * which every peer decodes.
     */
    const bool dataFrame = (frame[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_DATA;
    uint32_t rate_n_flags = (1 << sc->sc_mgmt_last_antenna_idx) << IWX_RATE_MCS_ANT_POS;
    uint8_t cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_TX_CMD);
    if (cmdver > 8 && cmdver != IWX_FW_CMD_VER_UNKNOWN)
        rate_n_flags |= IWX_RATE_MCS_LEGACY_OFDM_MSK | (dataFrame ? iwx_rate2idx(108) : 0);
    else
        rate_n_flags |= dataFrame ? IWX_RATE_54M_PLCP : IWX_RATE_6M_PLCP;



    uint32_t flags = IWX_TX_FLAGS_CMD_RATE | IWX_TX_FLAGS_ENCRYPT_DIS;
    uint16_t offload_assist = itlTxOffloadHeader(hdrlen, false);
    uint16_t cmd_size;
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {
        struct iwx_tx_cmd_gen3 *tx = (struct iwx_tx_cmd_gen3 *)cmd->data;
        cmd_size = sizeof(*tx);
        memset(tx, 0, cmd_size);
        tx->len = htole16(len);
        tx->offload_assist = htole32(offload_assist);
        memcpy((uint8_t *)tx + sizeof(*tx), frame, hdrlen);
        tx->flags = htole16(flags);
        tx->rate_n_flags = htole32(rate_n_flags);
    } else {
        struct iwx_tx_cmd_gen2 *tx = (struct iwx_tx_cmd_gen2 *)cmd->data;
        cmd_size = sizeof(*tx);
        memset(tx, 0, cmd_size);
        tx->len = htole16(len);
        tx->offload_assist = htole16(offload_assist);
        memcpy((uint8_t *)tx + sizeof(*tx), frame, hdrlen);
        tx->flags = htole32(flags);
        tx->rate_n_flags = htole32(rate_n_flags);
    }
    
    mbuf_adj(m, hdrlen);
    int nsegs = bus_dmamap_packet(data->map, m, &segs[0], IWX_TFH_NUM_TBS - 2, false);
    if (nsegs == 0) {
        mbuf_freem(m);
        return ENOMEM;
    }
    data->m = m;
    /* iwx_txd_done releases it. */
    data->in = (struct iwx_node *)ieee80211_ref_node(ic->ic_bss);
    data->type = IEEE80211_FC0_TYPE_MGT;
    
    uint16_t num_tbs = 2 + nsegs;
    desc->num_tbs = htole16(num_tbs);
    desc->tbs[0].tb_len = htole16(IWX_FIRST_TB_SIZE);
    paddr = htole64(data->cmd_paddr);
    memcpy(&desc->tbs[0].addr, &paddr, sizeof(paddr));
    desc->tbs[1].tb_len = htole16(_ALIGN(sizeof(struct iwx_cmd_header) +
                                  cmd_size + hdrlen - IWX_FIRST_TB_SIZE, 4));
    paddr = htole64(data->cmd_paddr + IWX_FIRST_TB_SIZE);
    memcpy(&desc->tbs[1].addr, &paddr, sizeof(paddr));
    for (int i = 0; i < nsegs; i++) {
        desc->tbs[i + 2].tb_len = htole16(segs[i].length);
        paddr = htole64(segs[i].location);
        memcpy(&desc->tbs[i + 2].addr, &paddr, sizeof(paddr));
    }
    
    iwx_tx_update_byte_tbl(sc, ring, idx, len, num_tbs);
    ring->cur = (ring->cur + 1) % getTxQueueSize();
    IWX_WRITE(sc, IWX_HBUS_TARG_WRPTR, ring->qid << 16 | ring->cur);
    ring->queued++;
    return 0;
}

/*
 * P2P Device listen, enabled with -itlawdlp2p. Aux ROC never moved the radio
 * while associated, so do what Linux iwlmvm does for a P2P_DEVICE
 * vif: a second MAC bound to its own PHY context, a broadcast station with a
 * queue, and SESSION_PROTECTION_CMD to remain on channel. One difference: Linux
 * accepts only probe requests on this MAC, AWDL needs action frames, so the
 * filter is opened like the station's. The objects stay until the next
 * firmware reset. Failure stages: 4 MAC, 5 PHY, 6 binding, 7 station, 8 queue.
 */
/* iwx_phy_ctxt_cmd takes its width from ic_bss; a listen is always 20 MHz. */
int ItlIwx::
iwx_p2p_phy_cmd(struct iwx_softc *sc, struct iwx_phy_ctxt *ctxt, uint32_t action)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_channel *chan = ctxt->channel;
    struct iwx_phy_context_cmd cmd;
    uint8_t chains = iwx_num_of_ant(iwx_fw_valid_rx_ant(sc)) != 1 ? 2 : 1;
    
    if (iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD) != 3)
        return ENOTSUP;
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(ctxt->id, ctxt->color));
    cmd.action = htole32(action);
    cmd.lmac_id = htole32(iwx_lmac_id(sc, chan));
    cmd.ci.band = IEEE80211_IS_CHAN_2GHZ(chan) ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
    cmd.ci.channel = htole32(ieee80211_chan2ieee(ic, chan));
    cmd.ci.width = IWX_PHY_VHT_CHANNEL_MODE20;
    cmd.ci.ctrl_pos = IWX_PHY_VHT_CTRL_POS_1_BELOW;
    cmd.rxchain_info = htole32(iwx_fw_valid_rx_ant(sc) << IWX_PHY_RX_CHAIN_VALID_POS);
    cmd.rxchain_info |= htole32(chains << IWX_PHY_RX_CHAIN_CNT_POS);
    cmd.rxchain_info |= htole32(chains << IWX_PHY_RX_CHAIN_MIMO_CNT_POS);
    return iwx_send_cmd_pdu(sc, IWX_PHY_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
}

int ItlIwx::
iwx_p2p_binding_cmd(struct iwx_softc *sc, int add)
{
    struct iwx_phy_ctxt *phy = &sc->sc_phyctxt[IWX_P2P_PHY_IDX];
    struct iwx_binding_cmd cmd;
    uint32_t status = 0;
    int i, err;
    
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(phy->id, phy->color));
    cmd.action = htole32(add ? IWX_FW_CTXT_ACTION_ADD : IWX_FW_CTXT_ACTION_REMOVE);
    cmd.phy = htole32(IWX_FW_CMD_ID_AND_COLOR(phy->id, phy->color));
    for (i = 0; i < IWX_MAX_MACS_IN_BINDING; i++)
        cmd.macs[i] = htole32(IWX_FW_CTXT_INVALID);
    if (add)
        cmd.macs[0] = htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_P2P_MAC_ID, 0));
    cmd.lmac_id = htole32(iwx_lmac_id(sc, phy->channel));
    err = iwx_send_cmd_pdu_status(sc, IWX_BINDING_CONTEXT_CMD, sizeof(cmd), &cmd, &status);
    if (!err && status)
        err = EIO;
    return err;
}

/* Bands need REMOVE + ADD of the PHY, which must not be bound meanwhile. */
int ItlIwx::
iwx_p2p_set_channel(struct iwx_softc *sc, uint8_t chan)
{
    struct ieee80211_channel *c = &sc->sc_ic.ic_channels[chan];
    struct iwx_phy_ctxt *phy = &sc->sc_phyctxt[IWX_P2P_PHY_IDX];
    uint16_t bands = IEEE80211_CHAN_2GHZ | IEEE80211_CHAN_5GHZ;
    int err;
    
    if (phy->channel == c)
        return 0;
    sc->sc_p2p_chan_changes++;
    if ((phy->channel->ic_flags & bands) == (c->ic_flags & bands)) {
        phy->channel = c;
        return iwx_p2p_phy_cmd(sc, phy, IWX_FW_CTXT_ACTION_MODIFY);
    }
    sc->sc_p2p_band_changes++;
    if (sc->sc_p2p_bound) {
        if ((err = iwx_p2p_binding_cmd(sc, 0)) != 0)
            return err;
        sc->sc_p2p_bound = 0;
    }
    if ((err = iwx_p2p_phy_cmd(sc, phy, IWX_FW_CTXT_ACTION_REMOVE)) != 0)
        return err;
    phy->channel = c;
    return iwx_p2p_phy_cmd(sc, phy, IWX_FW_CTXT_ACTION_ADD);
}

int ItlIwx::
iwx_p2p_setup(struct iwx_softc *sc, uint8_t chan)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    uint32_t stage = 0;
    int err = 0;
    
    /* Each attempt can allocate a DMA ring on the AW timer. */
    if (sc->sc_aux_roc_sta_err >= 8)
        return EIO;
    if (in == NULL)
        return EBUSY;
    
    if (sc->sc_use_mld_api)
        return iwx_mld_p2p_setup(sc, chan);
    int wantPromisc = iwx_awdl_promisc_enabled(sc) && ic->ic_awdl_want_data;
    if (!sc->sc_p2p_mac ||
        (sc->sc_p2p_addr_gen != ic->ic_awdl_addr_gen && ic->ic_awdl_addr_gen) ||
        sc->sc_p2p_promisc != wantPromisc) {
        /*
         * ADD once, then MODIFY when awdl0's address or the AWDL BSSID
         * changes. Broadcom gives its firmware AWDL interface awdl0's address
         * and the BSSID from setAWDL_BSSID; data frames carry that BSSID in
         * addr3, so a wildcard BSSID may make the firmware drop them.
         */
        struct iwx_mac_ctx_cmd cmd;
        uint32_t action = sc->sc_p2p_mac ? IWX_FW_CTXT_ACTION_MODIFY : IWX_FW_CTXT_ACTION_ADD;
        stage = sc->sc_p2p_mac ? 9 : 4;
        memset(&cmd, 0, sizeof(cmd));
        iwx_mac_ctxt_cmd_common(sc, in, &cmd, action);
        cmd.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_P2P_MAC_ID, 0));
        cmd.mac_type = htole32(IWX_FW_MAC_TYPE_P2P_DEVICE);
        cmd.tsf_id = htole32(IWX_TSF_ID_B);
        IEEE80211_ADDR_COPY(cmd.node_addr, ic->ic_myaddr);
        cmd.node_addr[0] ^= 0x02;   /* its own, locally administered address */
        /* Prefer awdl0's address: peers send unicast AWDL frames to it. */
        if (ic->ic_awdl_addr_gen)
            IEEE80211_ADDR_COPY(cmd.node_addr, ic->ic_awdl_addr);
        if (ic->ic_awdl_bssid_valid)
            IEEE80211_ADDR_COPY(cmd.bssid_addr, ic->ic_awdl_bssid);
        else
            memset(cmd.bssid_addr, 0xff, sizeof(cmd.bssid_addr));
        cmd.filter_flags = htole32(IWX_MAC_FILTER_IN_CONTROL_AND_MGMT |
                                   IWX_MAC_FILTER_ACCEPT_GRP |
                                   IWX_MAC_FILTER_IN_BEACON |
                                   IWX_MAC_FILTER_IN_PROBE_REQUEST);
        /*
         * -itlawdlpromisc: this P2P_DEVICE MAC only delivers management frames
         * unless IN_PROMISC is set; with it the firmware delivers and
         * ACKs data to awdl0's address. Only while an AWDL peer is active, so
         * the rest of the time other stations' data stays in the firmware.
         */
        if (wantPromisc)
            cmd.filter_flags |= htole32(IWX_MAC_FILTER_IN_PROMISC);
        err = iwx_send_cmd_pdu(sc, IWX_MAC_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
        if (err)
            goto fail;
        if (sc->sc_p2p_mac && sc->sc_p2p_addr_gen != ic->ic_awdl_addr_gen) {
            sc->sc_p2p_addr_changes++;
            ic->ic_awdl_p2p_addr_changes = sc->sc_p2p_addr_changes;
        }
        if (sc->sc_p2p_mac && sc->sc_p2p_promisc != wantPromisc)
            ic->ic_awdl_promisc_changes++;
        sc->sc_p2p_mac = 1;
        sc->sc_p2p_addr_gen = ic->ic_awdl_addr_gen;
        sc->sc_p2p_promisc = wantPromisc;
    }
    stage = 5;
    if ((err = iwx_p2p_set_channel(sc, chan)) != 0)
        goto fail;
    if (!sc->sc_p2p_bound) {
        stage = 6;
        if ((err = iwx_p2p_binding_cmd(sc, 1)) != 0)
            goto fail;
        sc->sc_p2p_bound = 1;
    }
    if (!sc->sc_p2p_sta) {
        struct iwx_add_sta_cmd cmd;
        uint32_t status = IWX_ADD_STA_SUCCESS;
        stage = 7;
        memset(&cmd, 0, sizeof(cmd));
        cmd.sta_id = IWX_P2P_STA_ID;
        cmd.station_type = IWX_STA_GENERAL_PURPOSE;
        cmd.mac_id_n_color = htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_P2P_MAC_ID, 0));
        memset(cmd.addr, 0xff, sizeof(cmd.addr));
        cmd.tid_disable_tx = htole16(0xffff);
        err = iwx_send_cmd_pdu_status(sc, IWX_ADD_STA, sizeof(cmd), &cmd, &status);
        if (!err && (status & IWX_ADD_STA_STATUS_MASK) != IWX_ADD_STA_SUCCESS)
            err = EIO;
        if (err)
            goto fail;
        sc->sc_p2p_sta = 1;
    }
    if (!sc->sc_p2p_queue) {
        int generation = sc->sc_generation;
        stage = 8;
        if (!iwx_nic_lock(sc)) {
            err = EBUSY;
            goto fail;
        }
        int qid = iwx_tvqm_enable_txq(sc, IWX_MGMT_TID, 0, IWX_DEFAULT_QUEUE_SIZE, IWX_P2P_STA_ID);
        if (generation != sc->sc_generation)
            return ENXIO;
        iwx_nic_unlock(sc);
        if (qid < 0) {
            err = -qid;
            goto fail;
        }
        sc->sc_p2p_queue = 1;
        sc->sc_aux_roc_qid = qid;
        ic->ic_awdl_roc_qid = qid;
    }
    return 0;
fail:
    sc->sc_aux_roc_sta_err++;
    sc->sc_aux_roc_sta_stage = stage;
    sc->sc_aux_roc_sta_code = err;
    iwx_aux_roc_sync_counters(sc);
    return err;
}

/*
 * One START or END of a P2P Device listen, from the session protection
 * notification (pre-MLD firmware) or the ROC notification (MLD firmware).
 * The firmware sends a START and an END for every session, and either can
 * carry status 0 (Linux fw/api/time-event.h). Status 0 on START means it was
 * not scheduled; on END it means the session was cut short or the radio was
 * taken back [inferred], so count both separately.
 */
void ItlIwx::
iwx_p2p_roc_event(struct iwx_softc *sc, uint32_t status, uint32_t start)
{
    struct ieee80211com *ric = &sc->sc_ic;
    uint64_t now = iwx_uptime_us();

    sc->sc_aux_roc_pending = 0;
    if (!status && start) {
        sc->sc_aux_roc_not_sched++;
        sc->sc_p2p_start_fail++;
        sc->sc_aux_roc_running = 0;
        sc->sc_awdl_listen_active = 0;
    } else if (!status) {
        uint32_t us = (uint32_t)(now - sc->sc_p2p_start_us);
        sc->sc_p2p_end_fail++;
        if (us < sc->sc_p2p_dwell_tu * 1024 * 9 / 10)
            sc->sc_p2p_end_fail_short++;
        ric->ic_awdl_roc_end_fail_last_us = us;
        sc->sc_aux_roc_running = 0;
        sc->sc_awdl_listen_active = 0;
    } else if (start) {
        sc->sc_aux_roc_started++;
        sc->sc_aux_roc_running = 1;
        sc->sc_awdl_listen_active = 1;
        sc->sc_p2p_start_us = now;
        ric->ic_awdl_roc_delay_us = (uint32_t)(now - sc->sc_p2p_req_us);
        if (iwx_awdl_promisc_enabled(sc) && ric->ic_awdl_want_data)
            iwx_awdl_mcast_variant(sc, (uint8_t)(1 + sc->sc_awdl_mc_roc_count++ % 3));
    } else {
        uint32_t us = (uint32_t)(now - sc->sc_p2p_start_us);
        ric->ic_awdl_roc_last_us = us;
        if (!ric->ic_awdl_roc_min_us || us < ric->ic_awdl_roc_min_us)
            ric->ic_awdl_roc_min_us = us;
        if (us > ric->ic_awdl_roc_max_us)
            ric->ic_awdl_roc_max_us = us;
        sc->sc_aux_roc_ended++;
        sc->sc_aux_roc_running = 0;
        sc->sc_awdl_listen_active = 0;
        ric->ic_awdl_listen_done++;
    }
    if (!start && sc->sc_awdl_mc_variant)
        iwx_awdl_mcast_variant(sc, 0);
    iwx_aux_roc_sync_counters(sc);
}

/*
 * The firmware's multicast filter lets group-addressed frames through only from the station's
 * BSSID, which would drop every AWDL broadcast (PSF/MIF carry the AWDL BSSID) while unicast to
 * awdl0 still arrives, as seen on hardware. During a listen the station is off channel, so its
 * multicast does not matter: try a filter that does not name the AP, and put the AP's back at
 * the end. Variants rotate per listen (1 = AWDL BSSID, 2 = broadcast, 3 = zero) and
 * AWDLFwMcAwdl / AWDLFwMcMgmt count what each lets through, so one run shows which one works.
 */
void ItlIwx::
iwx_awdl_mcast_variant(struct iwx_softc *sc, uint8_t variant)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_mcast_filter_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.pass_all = 1;
    switch (variant) {
    case 1:
        if (ic->ic_awdl_bssid_valid)
            IEEE80211_ADDR_COPY(cmd.bssid, ic->ic_awdl_bssid);
        else
            memset(cmd.bssid, 0xff, sizeof(cmd.bssid));
        break;
    case 2:
        memset(cmd.bssid, 0xff, sizeof(cmd.bssid));
        break;
    case 3:
        break;
    default:
        if (!ic->ic_bss)
            return;
        cmd.filter_own = 1;
        IEEE80211_ADDR_COPY(cmd.bssid, ic->ic_bss->ni_bssid);
        variant = 0;
        break;
    }
    if (iwx_send_cmd_pdu(sc, IWX_MCAST_FILTER_CMD, IWX_CMD_ASYNC, sizeof(cmd), &cmd))
        return;
    sc->sc_awdl_mc_variant = variant;
    ic->ic_awdl_mc_variant_roc[variant & 3]++;
}

/* iwl_mld_fill_mac_cmd_p2p_dev(), with the filters AWDL needs on top of the management frames. */
int ItlIwx::
iwx_mld_p2p_mac_cmd(struct iwx_softc *sc, uint32_t action, bool promisc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_mld_mac_config_cmd cmd;
    uint32_t filter = IWX_MLD_MAC_CFG_FILTER_ACCEPT_CONTROL_AND_MGMT |
        IWX_MLD_MAC_CFG_FILTER_ACCEPT_GRP | IWX_MLD_MAC_CFG_FILTER_ACCEPT_BEACON |
        IWX_MLD_MAC_CFG_FILTER_ACCEPT_PROBE_REQ;

    if (promisc)
        filter |= IWX_MLD_MAC_CFG_FILTER_PROMISC;
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWX_P2P_MAC_ID);
    cmd.action = htole32(action);
    cmd.mac_type = htole32(IWX_FW_MAC_TYPE_P2P_DEVICE);
    /* Peers send unicast AWDL frames to awdl0's address. */
    if (ic->ic_awdl_addr_gen) {
        IEEE80211_ADDR_COPY(cmd.local_mld_addr, ic->ic_awdl_addr);
    } else {
        IEEE80211_ADDR_COPY(cmd.local_mld_addr, ic->ic_myaddr);
        cmd.local_mld_addr[0] ^= 0x02;
    }
    if (ic->ic_flags & IEEE80211_F_HEON)
        cmd.nic_not_ack_enabled = htole32(
            (ic->ic_he_cap_elem.mac_cap_info[2] & IEEE80211_HE_MAC_CAP2_ACK_EN) ? 0 : 1);
    cmd.filter_flags = htole32(filter);
    return iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_MAC_CONFIG_CMD),
        0, sizeof(cmd), &cmd);
}

/* iwl_mld_add_aux_sta(): AUX_STA_CMD, one TX queue for the frames sent during the ROC. */
int ItlIwx::
iwx_mld_aux_sta_add(struct iwx_softc *sc)
{
    struct iwx_mld_aux_sta_cmd cmd;
    int err, queue, generation = sc->sc_generation;

    /* The station survives a failed queue allocation; do not add it twice. */
    if (!sc->sc_aux_roc_sta) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.sta_id = htole32(IWX_AUX_STA_ID);
        cmd.lmac_id = 0;
        err = iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_AUX_STA_CMD),
            0, sizeof(cmd), &cmd);
        if (err)
            return err;
        sc->sc_aux_roc_sta = 1;
    }
    if (!iwx_nic_lock(sc))
        return EBUSY;
    queue = iwx_tvqm_enable_txq(sc, IWX_MAX_TID_COUNT, 0, IWX_DEFAULT_QUEUE_SIZE,
        IWX_AUX_STA_ID);
    if (generation != sc->sc_generation)
        return ENXIO;
    iwx_nic_unlock(sc);
    /*
     * iwx_mld_queue_cmd() recorded the aux queue's TID as one of the station's
     * queues. It is not: removing the station's queues would then try to
     * remove a queue the station does not have.
     */
    sc->sc_mld_txq_tidmask &= ~(1U << IWX_MAX_TID_COUNT);
    if (queue < 0)
        return -queue;

    sc->sc_p2p_queue = 1;
    sc->sc_aux_roc_qid = queue;
    sc->sc_ic.ic_awdl_roc_qid = queue;
    return 0;
}

/*
 * One LINK_CONFIG_CMD of the listener's link, as iwl_mld_add_link_to_fw() / iwl_mld_change_link_in_fw()
 * send it for a monitor interface: ADD with no PHY, MODIFY to attach the PHY and the rates, MODIFY
 * to activate.
 */
int ItlIwx::
iwx_mld_listener_link(struct iwx_softc *sc, uint32_t action, uint32_t changes, uint32_t active)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_mld_link_config_cmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.action = htole32(action);
    cmd.link_id = htole32(IWX_LISTENER_LINK_ID);
    cmd.mac_id = htole32(IWX_LISTENER_MAC_ID);
    cmd.spec_link_id = 0;
    cmd.phy_id = htole32(action == IWX_FW_CTXT_ACTION_ADD ? IWX_FW_CTXT_INVALID :
        sc->sc_listener_phy.id);
    if (iwx_awdl_client_enabled(sc))
        cmd.bi = htole32(ic->ic_awdl_sync_period_tu);
    if (ic->ic_awdl_addr_gen)
        IEEE80211_ADDR_COPY(cmd.local_link_addr, ic->ic_awdl_addr);
    else {
        IEEE80211_ADDR_COPY(cmd.local_link_addr, ic->ic_myaddr);
        cmd.local_link_addr[0] ^= 0x02;
    }
    if (action == IWX_FW_CTXT_ACTION_MODIFY) {
        static const uint8_t bz_fifo[] = { 1, 0, 2, 3 };
        cmd.active = htole32(active);
        /*
         * ACK rates as iwl_mld_fill_rates() ends up with them for a link on a band with no basic rates
         * of its own: the mandatory OFDM set (6, 12, 24 Mbit/s), plus the four CCK rates on 2.4 GHz,
         * where the firmware answers a CCK-only sender with them. ForbiddenItlwm's listener does the
         * same (cck 0x0f on 2.4 GHz). Beacon interval and QoS flags stay 0: that is what Linux sends
         * for a monitor interface, and the LISTENER link with exactly these fields is the one that
         * came up on hardware.
         */
        const bool g24 = sc->sc_listener_phy.channel && IEEE80211_IS_CHAN_2GHZ(sc->sc_listener_phy.channel);
        cmd.cck_rates = htole32(g24 ? 0x0f : 0);
        cmd.ofdm_rates = htole32(0x15);
        cmd.cck_short_preamble = 0;
        cmd.short_slot = htole32(1);
        for (int i = 0; i < EDCA_NUM_AC; i++) {
            struct ieee80211_edca_ac_params *ac = &ic->ic_edca_ac[i];
            int txf = bz_fifo[i];
            cmd.ac[txf].cw_min = htole16((1 << ac->ac_ecwmin) - 1);
            cmd.ac[txf].cw_max = htole16((1 << ac->ac_ecwmax) - 1);
            cmd.ac[txf].aifsn = ac->ac_aifsn;
            cmd.ac[txf].fifos_mask = (1 << txf);
            cmd.ac[txf].edca_txop = htole16(ac->ac_txoplimit * 32);
        }
        cmd.modify_mask = htole32(changes);
    }
    if (active && (changes & IWX_MLD_LINK_CONTEXT_MODIFY_ACTIVE) &&
        !sc->sc_pcitag->getProperty("AWDLActivationLink")) {
        char state[768];
        auto phy = &sc->sc_listener_phy;
        auto ni = ic->ic_bss;
        snprintf(state, sizeof(state),
            "uptime_us=%llu gen=%d mac=%u type=%u link=%u phy=%u channel=%u phyflags=0x%x width=%u "
            "homechannel=%u mldlinks=%u fwlinks=0x%x active=0x%x phys=0x%x primary=%u "
            "emlsr=%u enabled=%u blocked=0x%x update=%u flags=0x%x state=%u icflags=0x%x "
            "scan=%u scanpending=%u scanbatch=%u scanbg=%u wclscan=%u rocPending=%d rocRunning=%d "
            "rocUid=%u rocChannel=%u listen=%u cmdver=%u",
            (unsigned long long)iwx_uptime_us(), sc->sc_generation,
            IWX_LISTENER_MAC_ID, iwx_awdl_client_enabled(sc) ? IWX_FW_MAC_TYPE_P2P_STA : IWX_FW_MAC_TYPE_LISTENER,
            IWX_LISTENER_LINK_ID, phy->id, ieee80211_chan2number(ic, phy->channel),
            phy->channel->ic_flags, phy->mld_width,
            ni && ni->ni_chan != IEEE80211_CHAN_ANYC ? ieee80211_chan2number(ic, ni->ni_chan) : 0,
            ic->ic_mld_link_count, sc->sc_mld_link_active, sc->sc_mld_active_links,
            sc->sc_mld_phy_active, sc->sc_mld_primary_link, sc->sc_mld_emlsr_active,
            sc->sc_mld_emlsr_enabled, sc->sc_mld_emlsr_blocked, sc->sc_mld_link_update_pending,
            sc->sc_flags, ic->ic_state, ic->ic_flags, sc->sc_scan_active,
            sc->sc_scan_batch_pending, sc->sc_scan_batch, sc->sc_scan_bgscan,
            ic->ic_wcl_scan_requested, sc->sc_aux_roc_pending, sc->sc_aux_roc_running,
            sc->sc_aux_roc_uid, sc->sc_p2p_roc_chan, sc->sc_awdl_listen_active,
            iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP, IWX_MLD_LINK_CONFIG_CMD));
        sc->sc_pcitag->setProperty("AWDLActivationState", state);
        sc->sc_pcitag->setProperty("AWDLActivationLink", &cmd, sizeof(cmd));
    }
    return iwx_mld_send_link_cmd(sc, &cmd);
}

/*
 * The standing listener's channel, in Apple's AWDL order: 149, then 44 where 149 is not allowed (Japan, for
 * example), then 6, at 20 MHz, and only where we may transmit: no radar, and not passive unless an AP was heard
 * beaconing there (ic_beacon_hint, Linux's beacon hint). On top of that, per firmware:
 * - MLD (BE): another band than any of the station's links (see iwx_mld_listener_setup); 2.4, 5 and 6 GHz
 *   count as separate bands, as for the driver's EMLSR pairs.
 * - legacy (AX): a station at 160 MHz holds its whole 160 MHz group, and a listener inside it on another
 *   channel got the station disconnected during transfers (ForbiddenItlwm, AX201), so not there.
 */
static uint8_t
iwx_awdl_listener_pick(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = ic->ic_bss;
    const struct ieee80211_channel *station = ni && ni->ni_chan != IEEE80211_CHAN_ANYC ? ni->ni_chan : nullptr;
    static const uint8_t kOrder[] = { 149, 44, 6 };
    auto band = [](const struct ieee80211_channel *c) {
        return IEEE80211_IS_CHAN_2GHZ(c) ? 2 : IEEE80211_IS_CHAN_6GHZ(c) ? 6 : 5;
    };
    auto group160 = [](unsigned c) -> unsigned {
        return c >= 36 && c <= 64 ? 1U : c >= 100 && c <= 128 ? 2U : c >= 149 && c <= 177 ? 3U : 0U;
    };
    unsigned stationNum = 0, groupA = 0, groupB = 0, bands = station ? 1U << band(station) : 0U;
    for (unsigned i = 0; i < ic->ic_mld_link_count && i < IEEE80211_MLD_MAX_LINKS; i++) {
        const struct ieee80211_node *link = ic->ic_mld_links[i].ni;
        if (link && link->ni_chan && link->ni_chan != IEEE80211_CHAN_ANYC)
            bands |= 1U << band(link->ni_chan);
    }
    if (station && band(station) == 5) {
        stationNum = ieee80211_chan2ieee(ic, station);
        if (ni->ni_chw == IEEE80211_CHAN_WIDTH_160 || ni->ni_chw == IEEE80211_CHAN_WIDTH_80P80)
            groupA = group160(stationNum);
        if (ni->ni_chw == IEEE80211_CHAN_WIDTH_80P80 && station->ic_center_freq2)
            groupB = group160(ieee80211_mhz2ieee(station->ic_center_freq2, 0));
    }
    for (unsigned i = 0; i < nitems(kOrder); i++) {
        const unsigned c = kOrder[i];
        const struct ieee80211_channel &ch = ic->ic_channels[c];
        if (!ch.ic_flags || !isset(ic->ic_chan_active, c) ||
            (ch.ic_flags & (IEEE80211_CHAN_DFS | IEEE80211_CHAN_NOADHOC)) ||
            ((ch.ic_flags & IEEE80211_CHAN_PASSIVE) && !isset(ic->ic_beacon_hint, c)))
            continue;
        if (sc->sc_use_mld_api) {
            if (bands & (1U << band(&ch)))
                continue;
        } else if (c != stationNum && group160(c) && (group160(c) == groupA || group160(c) == groupB)) {
            continue;
        }
        return c;
    }
    return 0;
}

/*
 * -itlawdllistener: what Linux iwl-mld does for a monitor interface, kept for as long as AWDL
 * runs instead of the short ROC listens that never delivered a broadcast frame:
 * MAC_CONFIG (LISTENER, promiscuous, awdl0's address), LINK_CONFIG ADD, PHY_CONTEXT ADD, LINK_CONFIG
 * MODIFY (PHY + rates, then active), STA_CONFIG (BCAST_MGMT, the monitor station), and a TX queue
 * for it. ForbiddenItlwm (AX211, legacy API) does the same with a second MAC + PHY + binding +
 * station and gets AWDL broadcasts and ACKed unicast; the firmware shares the radio between the
 * station and this link. The listener goes on the OTHER band than the station: on hardware the
 * link came up and heard peers on channel 6 while the station was on 5 GHz (PeerUpdates 1 -> 14), and
 * the firmware crashed (NMI_INTERRUPT_LMAC_FATAL, 26 times in 3 minutes) every time it was activated
 * on 149 beside a station on 44/157, the same band on a different channel. Linux iwl-mld likewise only
 * runs links on different bands together. Failure stage: 1 MAC, 2 link add, 3 PHY, 4 link rates, 5 link
 * active, 6 station, 7 queue. A failure leaves the ROC listens as before.
 */
int ItlIwx::
iwx_mld_listener_setup(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    uint32_t stage = 0;
    int err = 0, queue, qtid;
    uint32_t qbit, qhad;
    const uint8_t chan = iwx_awdl_listener_pick(sc);
    int generation = sc->sc_generation;
    /*
     * Every command here can sleep across a firmware restart. Commands sent after one went to the freshly
     * booted firmware (no MAC, no PHY context yet): AWDL-9 shows 0x309 error=6 and 0x517 error=35 in INIT
     * right after the first crash, and the firmware died again twice. So each stage first checks that it is
     * still talking to the firmware it started with.
     */
    auto setupStage = [&](uint32_t value) {
        stage = value;
        sc->sc_pcitag->setProperty("AirportItlwm-AWDLSetupStage", value, 32);
    };

    if (ic->ic_mld_link_count > 2 || sc->sc_capa_num_stations <= IWX_LISTENER_STA_ID || !chan)
        return ENOTSUP;

    setupStage(1);

    if (generation != sc->sc_generation) {

        err = ENXIO;

        goto fail;

    }
    {
        struct iwx_mld_mac_config_cmd cmd;
        const int mac_version = iwx_lookup_cmd_ver(sc,
            IWX_MAC_CONF_GROUP, IWX_MLD_MAC_CONFIG_CMD);
        memset(&cmd, 0, sizeof(cmd));
        cmd.id_and_color = htole32(IWX_LISTENER_MAC_ID);
        cmd.action = htole32(IWX_FW_CTXT_ACTION_ADD);
        cmd.mac_type = htole32(iwx_awdl_client_enabled(sc) ? IWX_FW_MAC_TYPE_P2P_STA :
            IWX_FW_MAC_TYPE_LISTENER);
        if (ic->ic_awdl_addr_gen)
            IEEE80211_ADDR_COPY(cmd.local_mld_addr, ic->ic_awdl_addr);
        else {
            IEEE80211_ADDR_COPY(cmd.local_mld_addr, ic->ic_myaddr);
            cmd.local_mld_addr[0] ^= 0x02;
        }
        if (iwx_awdl_client_enabled(sc)) {
            /* iwl_mld_fill_mac_cmd_sta(): GRP, and beacons until associated. */
            cmd.filter_flags = htole32(IWX_MLD_MAC_CFG_FILTER_ACCEPT_GRP |
                IWX_MLD_MAC_CFG_FILTER_ACCEPT_BEACON |
                IWX_MLD_MAC_CFG_FILTER_ACCEPT_CONTROL_AND_MGMT |
                IWX_MLD_MAC_CFG_FILTER_ACCEPT_PROBE_REQ);
        } else {
            cmd.filter_flags = htole32(IWX_MLD_MAC_CFG_FILTER_PROMISC |
                IWX_MLD_MAC_CFG_FILTER_ACCEPT_CONTROL_AND_MGMT |
                IWX_MLD_MAC_CFG_FILTER_ACCEPT_BEACON |
                IWX_MLD_MAC_CFG_FILTER_ACCEPT_PROBE_REQ |
                IWX_MLD_MAC_CFG_FILTER_ACCEPT_GRP);
            /* iwl_mld_set_wifi_gen(): a sniffer MAC takes the hardware's capabilities. */
            iwx_mld_mac_set_wifi_gen(&cmd, mac_version, 1, 1);
        }
        err = iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_MAC_CONFIG_CMD),
            0, IWX_MLD_MAC_CONFIG_CMD_SIZE(mac_version), &cmd);
        if (err)
            goto fail;
    }
    setupStage(2);
    if (generation != sc->sc_generation) {
        err = ENXIO;
        goto fail;
    }
    if ((err = iwx_mld_listener_link(sc, IWX_FW_CTXT_ACTION_ADD, 0, 0)) != 0)
        goto fail;
    setupStage(3);
    if (generation != sc->sc_generation) {
        err = ENXIO;
        goto fail;
    }
    memset(&sc->sc_listener_phy, 0, sizeof(sc->sc_listener_phy));
    sc->sc_listener_phy.id = IWX_NUM_PHY_CTX - 1;
    sc->sc_listener_phy.channel = &ic->ic_channels[chan];
    sc->sc_listener_phy.mld_config_valid = 1;
    sc->sc_listener_phy.mld_width = IEEE80211_CHAN_WIDTH_20;
    if ((err = iwx_phy_ctxt_cmd(sc, &sc->sc_listener_phy, 1, 1, IWX_FW_CTXT_ACTION_ADD, 0)) != 0)
        goto fail;
    setupStage(4);
    if (generation != sc->sc_generation) {
        err = ENXIO;
        goto fail;
    }
    if ((err = iwx_mld_listener_link(sc, IWX_FW_CTXT_ACTION_MODIFY,
        IWX_MLD_LINK_CONTEXT_MODIFY_RATES_INFO | IWX_MLD_LINK_CONTEXT_MODIFY_QOS_PARAMS |
        (iwx_awdl_client_enabled(sc) ? IWX_MLD_LINK_CONTEXT_MODIFY_BEACON_TIMING : 0), 0)) != 0)
        goto fail;
    setupStage(5);
    if (generation != sc->sc_generation) {
        err = ENXIO;
        goto fail;
    }
    if ((err = iwx_mld_listener_link(sc, IWX_FW_CTXT_ACTION_MODIFY,
        IWX_MLD_LINK_CONTEXT_MODIFY_ACTIVE, 1)) != 0)
        goto fail;
    setupStage(6);
    if (generation != sc->sc_generation) {
        err = ENXIO;
        goto fail;
    }
    {
        struct iwx_mld_sta_cfg_cmd_v3 cmd;
        int cmd_ver = iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP, IWX_MLD_STA_CONFIG_CMD);
        size_t size;
        switch (cmd_ver) {
        case 3:
        case 2:
            size = IWX_MLD_STA_CFG_CMD_SIZE(cmd_ver);
            break;
        default:
            size = sizeof(struct iwx_mld_mvm_sta_cfg_cmd);
            break;
        }
        memset(&cmd, 0, sizeof(cmd));
        cmd.sta_id = htole32(IWX_LISTENER_STA_ID);
        /* v3 carries a link bitmask; v1/v2 carry the link id at the same offset.
         * UNKNOWN (99) must take the link id path, so compare == 3, not >= 3. */
        if (cmd_ver == 3)
            cmd.link_mask = htole32(1U << IWX_LISTENER_LINK_ID);
        else
            cmd.link_mask = htole32(IWX_LISTENER_LINK_ID);
        if (iwx_awdl_client_enabled(sc)) {
            /* The 'AP' of this client: the AWDL BSSID, as a peer link station. */
            static const uint8_t kBssid[6] = { 0x00, 0x25, 0x00, 0xff, 0x94, 0x73 };
            const uint8_t *bssid = ic->ic_awdl_bssid_valid ? ic->ic_awdl_bssid : kBssid;
            cmd.station_type = htole32(IWX_STA_LINK);
            IEEE80211_ADDR_COPY(cmd.peer_mld_address, bssid);
            IEEE80211_ADDR_COPY(cmd.peer_link_address, bssid);
            cmd.assoc_id = htole32(1);
        } else {
            cmd.station_type = htole32(1);      /* STATION_TYPE_BCAST_MGMT */
            cmd.mfp = htole32(1);
        }
        err = iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_STA_CONFIG_CMD),
            0, size, &cmd);
        if (err)
            goto fail;
    }
    if (iwx_awdl_client_enabled(sc)) {
        /* iwl_mld_fill_mac_cmd_sta(): is_assoc is not allowed on ADD, set it when the station exists. */
        struct iwx_mld_mac_config_cmd cmd;
        setupStage(8);
        if (generation != sc->sc_generation) {
            err = ENXIO;
            goto fail;
        }
        memset(&cmd, 0, sizeof(cmd));
        cmd.id_and_color = htole32(IWX_LISTENER_MAC_ID);
        cmd.action = htole32(IWX_FW_CTXT_ACTION_MODIFY);
        cmd.mac_type = htole32(IWX_FW_MAC_TYPE_P2P_STA);
        if (ic->ic_awdl_addr_gen)
            IEEE80211_ADDR_COPY(cmd.local_mld_addr, ic->ic_awdl_addr);
        else {
            IEEE80211_ADDR_COPY(cmd.local_mld_addr, ic->ic_myaddr);
            cmd.local_mld_addr[0] ^= 0x02;
        }
        cmd.filter_flags = htole32(IWX_MLD_MAC_CFG_FILTER_ACCEPT_GRP |
            IWX_MLD_MAC_CFG_FILTER_ACCEPT_CONTROL_AND_MGMT |
            IWX_MLD_MAC_CFG_FILTER_ACCEPT_PROBE_REQ);
        cmd.client.is_assoc = 1;
        cmd.client.assoc_id = htole16(1);
        err = iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_MAC_CONFIG_CMD),
            0, sizeof(cmd), &cmd);
        if (err)
            goto fail;
    }
    setupStage(7);
    if (generation != sc->sc_generation) {
        err = ENXIO;
        goto fail;
    }
    if (!iwx_nic_lock(sc)) {
        err = EBUSY;
        goto fail;
    }
    /* Peer stations use the management TID; monitor stations use the maximum TID. */
    qtid = iwx_awdl_client_enabled(sc) ? IWX_MGMT_TID : IWX_MAX_TID_COUNT;
    qbit = 1U << qtid;
    qhad = sc->sc_mld_txq_tidmask & qbit;
    queue = iwx_tvqm_enable_txq(sc, qtid, 0, IWX_DEFAULT_QUEUE_SIZE, IWX_LISTENER_STA_ID);
    if (generation != sc->sc_generation)
        return ENXIO;
    iwx_nic_unlock(sc);
    /* This queue is not one of the main station's (see iwx_mld_aux_sta_add). */
    sc->sc_mld_txq_tidmask = (sc->sc_mld_txq_tidmask & ~qbit) | qhad;
    if (queue < 0) {
        err = -queue;
        goto fail;
    }
    sc->sc_p2p_queue = 1;
    sc->sc_aux_roc_qid = queue;
    ic->ic_awdl_roc_qid = queue;
    sc->sc_listener_chan = chan;
    ic->ic_awdl_listener_chan = chan;
    sc->sc_listener_up = 1;
    setupStage(0);
    return 0;
fail:
    ic->ic_awdl_listener_stage = (uint8_t)stage;
    ic->ic_awdl_listener_code = err;
    return err;
}

/*
 * The pre-MLD listener's MAC: awdl0's address, AWDL's BSSID, the band's mandatory rates. Promiscuous only on a
 * channel other than the station's, where it can't take the station's frames.
 */
int ItlIwx::
iwx_legacy_listener_mac(struct iwx_softc *sc, uint32_t action, uint8_t chan, bool sameChannel)
{
    static const uint8_t kAwdlBssid[6] = { 0x00, 0x25, 0x00, 0xff, 0x94, 0x73 };
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_mac_ctx_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    iwx_mac_ctxt_cmd_common(sc, (struct iwx_node *)ic->ic_bss, &cmd, action);
    cmd.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_LISTENER_MAC_ID, 0));
    cmd.mac_type = htole32(IWX_FW_MAC_TYPE_LISTENER);
    cmd.tsf_id = htole32(IWX_TSF_ID_B);
    /* Peers send unicast AWDL frames to awdl0's address and ACKs are only sent for it. */
    if (ic->ic_awdl_addr_gen)
        IEEE80211_ADDR_COPY(cmd.node_addr, ic->ic_awdl_addr);
    else {
        IEEE80211_ADDR_COPY(cmd.node_addr, ic->ic_myaddr);
        cmd.node_addr[0] |= 0x02;
        cmd.node_addr[5] ^= 0x5a;
    }
    IEEE80211_ADDR_COPY(cmd.bssid_addr, ic->ic_awdl_bssid_valid ? ic->ic_awdl_bssid : kAwdlBssid);
    /* The mandatory OFDM rates on both bands, CCK on 2.4 GHz only: this channel's band, not the BSS's. */
    cmd.cck_rates = htole32(chan <= 14 ? 0x0f : 0);
    cmd.ofdm_rates = htole32(0x15);
    cmd.filter_flags = htole32(IWX_MAC_FILTER_ACCEPT_GRP | IWX_MAC_FILTER_IN_CONTROL_AND_MGMT |
        IWX_MAC_FILTER_IN_BEACON | IWX_MAC_FILTER_IN_PROBE_REQUEST |
        (sameChannel ? 0 : IWX_MAC_FILTER_IN_PROMISC));
    return iwx_send_cmd_pdu(sc, IWX_MAC_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
}

/*
 * The listener stays for the whole AWDL session, across the station's joins, and a join can take the station
 * somewhere the listener can't stay. Called once the station's channel (and, with MLD, its links) is known and
 * before any of its contexts is programmed.
 * - MLD: when a station link lands in the listener's band (band steering, a 2.4 GHz network), the listener
 *   moves first, as mac80211 moves a link to another channel context: deactivate, PHY MODIFY (one LMAC without
 *   CDB, so MODIFY crosses bands, as in iwlmvm), rates for the new band, activate. With no channel left it
 *   stays inactive until the next join.
 * - legacy: the firmware time-shares any two channels; only the promiscuous filter follows the station.
 */
void ItlIwx::
iwx_awdl_listener_refit(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    const int generation = sc->sc_generation;
    uint8_t chan;
    int err = 0;

    if (!sc->sc_listener_up || !ic->ic_bss || ic->ic_bss->ni_chan == IEEE80211_CHAN_ANYC)
        return;
    if (!sc->sc_use_mld_api) {
        const bool sameChannel = ieee80211_chan2ieee(ic, ic->ic_bss->ni_chan) == sc->sc_listener_chan;
        if ((err = iwx_legacy_listener_mac(sc, IWX_FW_CTXT_ACTION_MODIFY, sc->sc_listener_chan,
            sameChannel)) != 0)
            ic->ic_awdl_listener_code = err;
        return;
    }
    chan = iwx_awdl_listener_pick(sc);
    if (chan == sc->sc_listener_chan)
        return;
    if (sc->sc_listener_chan &&
        (err = iwx_mld_listener_link(sc, IWX_FW_CTXT_ACTION_MODIFY, IWX_MLD_LINK_CONTEXT_MODIFY_ACTIVE, 0)) != 0)
        goto fail;
    if (generation != sc->sc_generation)
        return;
    sc->sc_listener_chan = 0;
    ic->ic_awdl_listener_chan = 0;
    if (!chan)
        return;
    sc->sc_listener_phy.channel = &ic->ic_channels[chan];
    if ((err = iwx_phy_ctxt_cmd(sc, &sc->sc_listener_phy, 1, 1, IWX_FW_CTXT_ACTION_MODIFY, 0)) != 0)
        goto fail;
    if (generation != sc->sc_generation)
        return;
    if ((err = iwx_mld_listener_link(sc, IWX_FW_CTXT_ACTION_MODIFY,
        IWX_MLD_LINK_CONTEXT_MODIFY_RATES_INFO | IWX_MLD_LINK_CONTEXT_MODIFY_QOS_PARAMS |
        (iwx_awdl_client_enabled(sc) ? IWX_MLD_LINK_CONTEXT_MODIFY_BEACON_TIMING : 0), 0)) != 0)
        goto fail;
    if (generation != sc->sc_generation)
        return;
    if ((err = iwx_mld_listener_link(sc, IWX_FW_CTXT_ACTION_MODIFY, IWX_MLD_LINK_CONTEXT_MODIFY_ACTIVE, 1)) != 0)
        goto fail;
    if (generation != sc->sc_generation)
        return;
    sc->sc_listener_chan = chan;
    ic->ic_awdl_listener_chan = chan;
    return;
fail:
    ic->ic_awdl_listener_code = err;
}

/*
 * -itlawdllistener on pre-MLD firmware (AX200/AX201/AX210/AX211/AX411 and the 9xxx gen2 cards): the
 * construction ForbiddenItlwm (retropineaple, GPL-2.0) runs on AX211 with AirDrop working both ways,
 * and WarnerATCN's portable-rx branch on AX210/AX211: a LISTENER MAC (id 2) on the spare PHY context with
 * a binding of its own, a general purpose station with any address and a management queue. The firmware
 * time-shares the two bindings (DYNAMIC_QUOTA, present in every firmware here); the station keeps its
 * binding untouched. Channel: iwx_awdl_listener_pick(), as ForbiddenItlwm's awdlCoexPickOwn at 20 MHz.
 * Stage: 1 PHY, 2 MAC, 3 binding, 4 station, 5 queue.
 */
int ItlIwx::
iwx_legacy_listener_setup(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    struct iwx_phy_ctxt *phy = &sc->sc_phyctxt[IWX_NUM_PHY_CTX - 1];
    const int generation = sc->sc_generation;
    uint32_t stage = 0, status;
    int err = 0, queue;
    bool sameChannel;
    const uint8_t chan = iwx_awdl_listener_pick(sc);

    if (!in || !in->in_phyctxt || !chan || sc->sc_capa_num_stations <= IWX_LISTENER_STA_ID ||
        !isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA) || in->in_phyctxt == phy)
        return ENOTSUP;
    sameChannel = ieee80211_chan2ieee(ic, in->in_phyctxt->channel) == chan;

    /* The spare PHY context is no longer added in init, so it does not exist
     * in the firmware here: add it directly on the listener channel. */
    stage = 1;
    {
        struct ieee80211_channel *c = &ic->ic_channels[chan];
        phy->mld_config_valid = 1;
        phy->mld_width = IEEE80211_CHAN_WIDTH_20;
        phy->mld_center_freq = 0;
        phy->channel = c;
        if ((err = iwx_phy_ctxt_cmd(sc, phy, 1, 1,
            IWX_FW_CTXT_ACTION_ADD, 0)) != 0)
            goto fail;
    }
    if (generation != sc->sc_generation)
        return ENXIO;
    stage = 2;
    if ((err = iwx_legacy_listener_mac(sc, IWX_FW_CTXT_ACTION_ADD, chan, sameChannel)) != 0)
        goto fail;
    if (generation != sc->sc_generation)
        return ENXIO;
    stage = 3;
    {
        struct iwx_binding_cmd cmd;
        memset(&cmd, 0, sizeof(cmd));
        cmd.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(phy->id, phy->color));
        cmd.action = htole32(IWX_FW_CTXT_ACTION_ADD);
        cmd.phy = htole32(IWX_FW_CMD_ID_AND_COLOR(phy->id, phy->color));
        cmd.macs[0] = htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_LISTENER_MAC_ID, 0));
        for (int i = 1; i < IWX_MAX_MACS_IN_BINDING; i++)
            cmd.macs[i] = htole32(IWX_FW_CTXT_INVALID);
        cmd.lmac_id = htole32(iwx_lmac_id(sc, phy->channel));
        status = 0;
        err = iwx_send_cmd_pdu_status(sc, IWX_BINDING_CONTEXT_CMD, sizeof(cmd), &cmd, &status);
        if (!err && status)
            err = EIO;
        if (err)
            goto fail;
    }
    if (generation != sc->sc_generation)
        return ENXIO;
    stage = 4;
    {
        /* Like the monitor's: no peer address, sends to anyone at fixed rates, no aggregation. */
        struct iwx_add_sta_cmd cmd;
        memset(&cmd, 0, sizeof(cmd));
        cmd.sta_id = IWX_LISTENER_STA_ID;
        cmd.station_type = IWX_STA_GENERAL_PURPOSE;
        cmd.mac_id_n_color = htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_LISTENER_MAC_ID, 0));
        memset(cmd.addr, 0xff, sizeof(cmd.addr));
        cmd.tid_disable_tx = htole16(0xffff);
        cmd.station_flags = htole32(IWX_STA_FLG_FAT_EN_20MHZ | IWX_STA_FLG_MIMO_EN_SISO);
        cmd.station_flags_msk = htole32(IWX_STA_FLG_FAT_EN_MSK | IWX_STA_FLG_MIMO_EN_MSK);
        status = IWX_ADD_STA_SUCCESS;
        err = iwx_send_cmd_pdu_status(sc, IWX_ADD_STA, sizeof(cmd), &cmd, &status);
        if (!err && (status & IWX_ADD_STA_STATUS_MASK) != IWX_ADD_STA_SUCCESS)
            err = EIO;
        if (err)
            goto fail;
    }
    if (generation != sc->sc_generation)
        return ENXIO;
    stage = 5;
    if (!iwx_nic_lock(sc)) {
        err = EBUSY;
        goto fail;
    }
    queue = iwx_tvqm_enable_txq(sc, IWX_MGMT_TID, 0, IWX_DEFAULT_QUEUE_SIZE, IWX_LISTENER_STA_ID);
    if (generation != sc->sc_generation)
        return ENXIO;
    iwx_nic_unlock(sc);
    if (queue < 0) {
        err = -queue;
        goto fail;
    }
    sc->sc_p2p_queue = 1;
    sc->sc_aux_roc_qid = queue;
    ic->ic_awdl_roc_qid = queue;
    sc->sc_listener_chan = chan;
    ic->ic_awdl_listener_chan = chan;
    sc->sc_listener_up = 1;
    ic->ic_awdl_listener_stage = 0;
    ic->ic_awdl_listener_code = 0;
    return 0;
fail:
    ic->ic_awdl_listener_stage = (uint8_t)stage;
    ic->ic_awdl_listener_code = err;
    return err;
}

/*
 * What iwx_p2p_setup() does for the MLD API: the P2P Device MAC (ADD once,
 * MODIFY when awdl0's address or the promiscuous request changes) and the aux
 * station. There is no PHY context or binding to program: the channel travels
 * with ROC_CMD.
 */
int ItlIwx::
iwx_mld_p2p_setup(struct iwx_softc *sc, uint8_t chan)
{
    struct ieee80211com *ic = &sc->sc_ic;
    uint32_t stage = 0;
    int err = 0;

    int wantPromisc = iwx_awdl_promisc_enabled(sc) && ic->ic_awdl_want_data;
    if (!sc->sc_p2p_mac ||
        (sc->sc_p2p_addr_gen != ic->ic_awdl_addr_gen && ic->ic_awdl_addr_gen) ||
        sc->sc_p2p_promisc != wantPromisc) {
        stage = sc->sc_p2p_mac ? 9 : 4;
        err = iwx_mld_p2p_mac_cmd(sc, sc->sc_p2p_mac ? IWX_FW_CTXT_ACTION_MODIFY :
            IWX_FW_CTXT_ACTION_ADD, wantPromisc);
        if (err)
            goto fail;
        if (sc->sc_p2p_mac && sc->sc_p2p_addr_gen != ic->ic_awdl_addr_gen) {
            sc->sc_p2p_addr_changes++;
            ic->ic_awdl_p2p_addr_changes = sc->sc_p2p_addr_changes;
        }
        if (sc->sc_p2p_mac && sc->sc_p2p_promisc != wantPromisc)
            ic->ic_awdl_promisc_changes++;
        sc->sc_p2p_mac = 1;
        sc->sc_p2p_addr_gen = ic->ic_awdl_addr_gen;
        sc->sc_p2p_promisc = wantPromisc;
    }
    if (!sc->sc_p2p_queue) {
        stage = 7;
        err = iwx_mld_aux_sta_add(sc);
        if (err)
            goto fail;
    }
    sc->sc_p2p_roc_chan = chan;
    return 0;
fail:
    sc->sc_aux_roc_sta_err++;
    sc->sc_aux_roc_sta_stage = stage;
    sc->sc_aux_roc_sta_code = err;
    iwx_aux_roc_sync_counters(sc);
    return err;
}

/* iwl_mld_start_roc() and iwl_mld_cancel_roc(), for the P2P discovery activity. */
int ItlIwx::
iwx_mld_roc_cmd(struct iwx_softc *sc, uint32_t action, uint32_t duration_tu)
{
    struct ieee80211com *ic = &sc->sc_ic;
    const uint8_t chan = sc->sc_p2p_roc_chan;
    struct iwx_mld_roc_req_v6 req;
    int version = iwx_lookup_cmd_ver(sc, IWX_MAC_CONF_GROUP, IWX_MLD_ROC_CMD);
    /* iwl_mvm_roc_add_cmd(): firmware older than ROC_CMD v6 takes the v5 layout (this one reports v4). */
    size_t size = version < 6 ? sizeof(struct iwx_mld_roc_req_v5) : sizeof(req);
    /* The listen is only useful while the AW slot lasts. */
    const uint32_t max_delay = MIN(duration_tu, 32);

    memset(&req, 0, sizeof(req));
    req.action = htole32(action);
    req.activity = htole32(IWX_MLD_ROC_ACTIVITY_P2P_DISC);
    req.sta_id = htole32(IWX_AUX_STA_ID);
    if (action == IWX_FW_CTXT_ACTION_ADD) {
        const struct ieee80211_channel *c = &ic->ic_channels[chan];

        req.channel_info.channel = htole32(chan);
        req.channel_info.band = IEEE80211_IS_CHAN_2GHZ(c) ? IWX_PHY_BAND_24 :
            IEEE80211_IS_CHAN_6GHZ(c) ? IWX_PHY_BAND_6 : IWX_PHY_BAND_5;
        req.channel_info.width = IWX_PHY_VHT_CHANNEL_MODE20;
        if (ic->ic_awdl_addr_gen)
            IEEE80211_ADDR_COPY(req.node_addr, ic->ic_awdl_addr);
        else {
            IEEE80211_ADDR_COPY(req.node_addr, ic->ic_myaddr);
            req.node_addr[0] ^= 0x02;
        }
        req.max_delay = htole32(max_delay);
        req.duration = htole32(duration_tu);
    }
    return iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_ROC_CMD),
        IWX_CMD_ASYNC, size, &req);
}

/* iwl_mld_handle_roc_notif() */
void ItlIwx::
iwx_mld_roc_notif(struct iwx_softc *sc, struct iwx_rx_packet *pkt)
{
    const struct iwx_mld_roc_notif *notif;

    if (iwx_rx_packet_payload_len(pkt) < sizeof(*notif))
        return;
    notif = (const struct iwx_mld_roc_notif *)pkt->data;
    if (le32toh(notif->activity) != IWX_MLD_ROC_ACTIVITY_P2P_DISC)
        return;
    if (le32toh(notif->success))
        iwx_p2p_roc_event(sc, 1, le32toh(notif->started));
    else
        iwx_p2p_roc_event(sc, 0, 1);
}

void ItlIwx::
iwx_p2p_session_cmd(struct iwx_softc *sc, uint32_t action, uint32_t duration_tu)
{
    if (sc->sc_use_mld_api) {
        iwx_mld_roc_cmd(sc, action, duration_tu);
        return;
    }
    struct iwx_session_prot_cmd cmd = {
        .id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_P2P_MAC_ID, 0)),
        .action = htole32(action),
        .conf_id = htole32(IWX_SESSION_PROTECT_CONF_P2P_DEVICE_DISCOV),
        .duration_tu = htole32(duration_tu),
    };
    iwx_send_cmd_pdu(sc, iwx_cmd_id(IWX_SESSION_PROTECTION_CMD, IWX_MAC_CONF_GROUP, 0),
                     IWX_CMD_ASYNC, sizeof(cmd), &cmd);
}

int ItlIwx::
iwx_p2p_roc(struct iwx_softc *sc, uint8_t chan, uint16_t duration_tu)
{
    int err;
    
    if (sc->sc_aux_roc_pending || sc->sc_aux_roc_running) {
        /* A lost notification must not stop the listen for good. */
        if (++sc->sc_p2p_wait > 64) {
            sc->sc_aux_roc_pending = 0;
            sc->sc_aux_roc_running = 0;
            sc->sc_awdl_listen_active = 0;
            sc->sc_aux_roc_resp_err++;
            iwx_aux_roc_sync_counters(sc);
        }
        return EBUSY;
    }
    if (sc->sc_use_mld_api)
        iwx_mld_roc_block_emlsr(sc);
    if ((err = iwx_p2p_setup(sc, chan)) != 0)
        return err;
    sc->sc_p2p_roc_chan = chan;
    sc->sc_p2p_wait = 0;
    sc->sc_p2p_dwell_tu = duration_tu;
    sc->sc_p2p_req_us = iwx_uptime_us();
    sc->sc_aux_roc_pending = 1;
    sc->sc_aux_roc_sent++;
    iwx_p2p_session_cmd(sc, IWX_FW_CTXT_ACTION_ADD, duration_tu);
    iwx_aux_roc_sync_counters(sc);
    return 0;
}

/*
 * With ADD_STA v12+ the firmware keeps no aux station of its own for ROC
 * (iwx_add_aux_sta returns early). Linux iwlmvm adds one for each aux ROC,
 * bound to the LMAC of the target band rather than to a MAC id
 * (iwl_mvm_add_aux_sta / iwl_mvm_add_int_sta_common with the new station
 * API), with a tx queue, and removes it when the ROC ends
 * (iwl_mvm_roc_done_wk).
 */
int ItlIwx::
iwx_aux_roc_add_sta(struct iwx_softc *sc, uint8_t chan)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_add_sta_cmd cmd;
    uint32_t status;
    int err;
    
    if (sc->sc_aux_roc_sta)
        return 0;
    /* Each attempt allocates DMA rings on the AW timer; do not keep retrying. */
    if (sc->sc_aux_roc_sta_err >= 8)
        return EIO;
    uint8_t cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_ADD_STA);
    if (cmdver == IWX_FW_CMD_VER_UNKNOWN || cmdver < 12)
        return 0;   /* iwx_add_aux_sta already set it up at init */
    
    memset(&cmd, 0, sizeof(cmd));
    cmd.sta_id = IWX_AUX_STA_ID;
    cmd.station_type = IWX_STA_AUX_ACTIVITY;
    cmd.mac_id_n_color = htole32(iwx_lmac_id(sc, &ic->ic_channels[chan]));
    cmd.tid_disable_tx = htole16(0xffff);
    status = IWX_ADD_STA_SUCCESS;
    err = iwx_send_cmd_pdu_status(sc, IWX_ADD_STA, sizeof(cmd), &cmd, &status);
    if (err) {
        sc->sc_aux_roc_sta_stage = 1;
        sc->sc_aux_roc_sta_code = err;
        return err;
    }
    if ((status & IWX_ADD_STA_STATUS_MASK) != IWX_ADD_STA_SUCCESS) {
        sc->sc_aux_roc_sta_stage = 2;
        sc->sc_aux_roc_sta_code = status;
        return EIO;
    }
    sc->sc_aux_roc_sta = 1;
    /*
     * Linux gives the aux station a tx queue (iwl_mvm_enable_aux_snif_queue_tvqm)
     * and without one the dwell never left the home channel. It must not be
     * IWX_DQA_AUX_QUEUE: with ADD_STA v12 first_data_qid is 1, so txq[1] is the
     * station's management queue and iwx_enable_txq would reset that live ring
     * (tried, it broke the station). Let the firmware assign the queue number instead.
     *
     * Unlike Linux, the station and queue stay until the next firmware reset:
     * a new ring per ROC would mean DMA allocation on the AW timer, and freeing
     * one right after an async REMOVE_STA is not safe here.
     */
    int generation = sc->sc_generation;
    if (!iwx_nic_lock(sc)) {
        sc->sc_aux_roc_sta_stage = 3;
        sc->sc_aux_roc_sta_code = EBUSY;
        iwx_aux_roc_rm_sta(sc);
        return EBUSY;
    }
    int qid = iwx_tvqm_enable_txq(sc, IWX_MGMT_TID, 0, IWX_DEFAULT_QUEUE_SIZE, IWX_AUX_STA_ID);
    if (generation != sc->sc_generation)
        return ENXIO;
    iwx_nic_unlock(sc);
    if (qid < 0) {
        sc->sc_aux_roc_sta_stage = 3;
        sc->sc_aux_roc_sta_code = -qid;
        iwx_aux_roc_rm_sta(sc);
        return -qid;
    }
    sc->sc_aux_roc_qid = qid;
    sc->sc_ic.ic_awdl_roc_qid = qid;
    return 0;
}

void ItlIwx::
iwx_aux_roc_rm_sta(struct iwx_softc *sc)
{
    if (!sc->sc_aux_roc_sta)
        return;
    struct iwx_rm_sta_cmd rm;
    memset(&rm, 0, sizeof(rm));
    rm.sta_id = IWX_AUX_STA_ID;
    /* Async: called from the notification path. The firmware frees the
     * station's queue with it (new tx API). */
    iwx_send_cmd_pdu(sc, IWX_REMOVE_STA, IWX_CMD_ASYNC, sizeof(rm), &rm);
    sc->sc_aux_roc_sta = 0;
}

int ItlIwx::
iwx_aux_roc(struct iwx_softc *sc, uint8_t chan, uint16_t duration_tu)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_channel *c = &ic->ic_channels[chan];
    struct iwx_hs20_roc_req req;
    uint32_t gp2;
    int err;
    
    err = iwx_aux_roc_add_sta(sc, chan);
    if (err) {
        sc->sc_aux_roc_sta_err++;
        iwx_aux_roc_sync_counters(sc);
        return err;
    }
    
    if (!iwx_nic_lock(sc))
        return EBUSY;
    gp2 = iwx_read_prph(sc, IWX_AX210_GP2_REG);
    iwx_nic_unlock(sc);
    
    memset(&req, 0, sizeof(req));
    req.id_and_color = htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_MAC_INDEX_AUX, 0));
    req.action = htole32(IWX_FW_CTXT_ACTION_ADD);
    req.sta_id_and_color = htole32(IWX_AUX_STA_ID);
    req.channel_info.channel = htole32(chan);
    req.channel_info.band = IEEE80211_IS_CHAN_2GHZ(c) ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
    req.channel_info.width = IWX_PHY_VHT_CHANNEL_MODE20;
    req.channel_info.ctrl_pos = IWX_PHY_VHT_CTRL_POS_1_BELOW;
    IEEE80211_ADDR_COPY(req.node_addr, ic->ic_myaddr);
    req.apply_time = htole32(gp2);
    sc->sc_aux_roc_apply_gp2 = gp2;
    /* Let the firmware place it around the station's beacons (Linux uses
     * 200..600 ms when associated); AW alignment is not attempted yet. */
    req.apply_time_max_delay = htole32(200);
    req.duration = htole32(duration_tu);
    
    /* Async: the uid comes back in the HOT_SPOT_CMD response (notif path). */
    err = iwx_send_cmd_pdu(sc, IWX_HOT_SPOT_CMD, IWX_CMD_ASYNC, sizeof(req), &req);
    if (err)
        return err;
    sc->sc_aux_roc_pending = 1;
    sc->sc_aux_roc_sent++;
    iwx_aux_roc_sync_counters(sc);
    return 0;
}

void ItlIwx::
iwx_aux_roc_sync_counters(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    ic->ic_awdl_roc_sent = sc->sc_aux_roc_sent;
    ic->ic_awdl_roc_resp_err = sc->sc_aux_roc_resp_err;
    ic->ic_awdl_roc_started = sc->sc_aux_roc_started;
    ic->ic_awdl_roc_ended = sc->sc_aux_roc_ended;
    ic->ic_awdl_roc_not_sched = sc->sc_aux_roc_not_sched;
    ic->ic_awdl_roc_start_fail = sc->sc_p2p_start_fail;
    ic->ic_awdl_roc_end_fail = sc->sc_p2p_end_fail;
    ic->ic_awdl_roc_end_fail_short = sc->sc_p2p_end_fail_short;
    ic->ic_awdl_roc_chan_changes = sc->sc_p2p_chan_changes;
    ic->ic_awdl_roc_band_changes = sc->sc_p2p_band_changes;
    ic->ic_awdl_roc_sta_err = sc->sc_aux_roc_sta_err;
    ic->ic_awdl_roc_sta_stage = sc->sc_aux_roc_sta_stage;
    ic->ic_awdl_roc_sta_code = sc->sc_aux_roc_sta_code;
}

void ItlIwx::
iwx_awdl_listen_abort(struct iwx_softc *sc)
{
    if (sc->sc_listener_up)
        return;     /* the listener stays for the whole AWDL session */
    if (iwx_p2p_listen_enabled(sc)) {
        if (sc->sc_aux_roc_pending || sc->sc_aux_roc_running)
            iwx_p2p_session_cmd(sc, IWX_FW_CTXT_ACTION_REMOVE, 0);
        sc->sc_aux_roc_pending = 0;
        sc->sc_aux_roc_running = 0;
        sc->sc_awdl_listen_active = 0;
        return;
    }
    if (sc->sc_aux_roc_running && sc->sc_aux_roc_uid) {
        /* Linux iwl_mvm_remove_aux_roc_te: REMOVE with the event uid and the
         * station MAC's id/color (ADD used the aux MAC). */
        struct iwx_hs20_roc_req req;
        struct iwx_node *in = (struct iwx_node *)sc->sc_ic.ic_bss;
        memset(&req, 0, sizeof(req));
        req.id_and_color = in ?
            htole32(IWX_FW_CMD_ID_AND_COLOR(in->in_id, in->in_color)) :
            htole32(IWX_FW_CMD_ID_AND_COLOR(IWX_MAC_INDEX_AUX, 0));
        req.action = htole32(IWX_FW_CTXT_ACTION_REMOVE);
        req.event_unique_id = htole32(sc->sc_aux_roc_uid);
        iwx_send_cmd_pdu(sc, IWX_HOT_SPOT_CMD, IWX_CMD_ASYNC, sizeof(req), &req);
        sc->sc_aux_roc_running = 0;
        sc->sc_awdl_listen_active = 0;
        return;
    }
    if (sc->sc_aux_roc_pending || !sc->sc_awdl_listen_active)
        return;
    struct iwx_umac_scan_abort cmd = { 0 };
    cmd.uid = htole32(IWX_AWDL_LISTEN_UID);
    iwx_send_cmd_pdu(sc, IWX_WIDE_ID(IWX_LONG_GROUP, IWX_SCAN_ABORT_UMAC),
                     0, sizeof(cmd), &cmd);
    sc->sc_awdl_listen_active = 0;
}

int ItlIwx::
iwx_awdl_listen_v14(struct iwx_softc *sc, uint8_t chan, uint16_t dwell_tu)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_scan_req_umac_v14 *req;
    struct iwx_scan_general_params_v10 *gp;
    struct iwx_scan_channel_params_v6 *cp;
    struct ieee80211_channel *c = &ic->ic_channels[chan];
    struct iwx_host_cmd hcmd = {
        .id = iwx_cmd_id(IWX_SCAN_REQ_UMAC, IWX_LONG_GROUP, 0),
        .len = { 0, },
        .data = { NULL, },
        .flags = IWX_CMD_ASYNC,
    };
    uint8_t dwell = dwell_tu < 20 ? 20 : (dwell_tu > 110 ? 110 : (uint8_t)dwell_tu);
    int err;
    
    req = (struct iwx_scan_req_umac_v14 *)malloc(sizeof(*req), 0, M_NOWAIT | M_ZERO);
    if (req == NULL)
        return ENOMEM;
    hcmd.len[0] = sizeof(*req);
    hcmd.data[0] = req;
    
    req->uid = htole32(IWX_AWDL_LISTEN_UID);
    req->ooc_priority = htole32(IWX_SCAN_PRIORITY_EXT_2);
    gp = &req->scan_params.general_params;
    gp->flags = htole16(IWX_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE |
                        IWX_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL);
    gp->scan_priority = htole32(IWX_SCAN_PRIORITY_EXT_2);
    /* One visit of dwell TU, then back home. */
    for (int i = 0; i < IWX_SCAN_TWO_LMACS; i++) {
        gp->max_out_of_time[i] = htole32(dwell + 10);
        gp->suspend_time[i] = htole32(dwell + 10);
        gp->active_dwell[i] = dwell;
        gp->passive_dwell[i] = dwell;
    }
    req->scan_params.periodic_params.schedule[0].interval = 0;
    req->scan_params.periodic_params.schedule[0].iter_count = 1;
    
    err = iwx_fill_probe_req(sc, &req->scan_params.probe_params.preq);
    if (err) {
        ::free(req);
        return err;
    }
    
    cp = &req->scan_params.channel_params;
    cp->flags = IWX_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER;
    cp->count = 1;
    struct iwx_scan_channel_cfg_umac *cc =
        (struct iwx_scan_channel_cfg_umac *)cp->channel_config;
    if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER)) {
        cc->v2.channel_num = chan;
        cc->v2.band = IEEE80211_IS_CHAN_2GHZ(c) ? IWX_PHY_BAND_24 : IWX_PHY_BAND_5;
        cc->v2.iter_count = 1;
        cc->v2.iter_interval = 0;
    } else {
        cc->v1.channel_num = chan;
        cc->v1.iter_count = 1;
        cc->v1.iter_interval = 0;
    }
    
    err = iwx_send_cmd(sc, &hcmd);
    ::free(req);
    return err;
}

int ItlIwx::
iwx_umac_scan_abort(struct iwx_softc *sc)
{
    struct iwx_umac_scan_abort cmd = { 0 };
    
    return iwx_send_cmd_pdu(sc,
                            IWX_WIDE_ID(IWX_LONG_GROUP, IWX_SCAN_ABORT_UMAC),
                            0, sizeof(cmd), &cmd);
}

int ItlIwx::
iwx_scan_abort(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    const int generation = sc->sc_generation;
    const bool scan_v17 = sc->sc_scan_active;
    const bool batch_pending = sc->sc_scan_batch_pending;
    struct iwx_umac_scan_abort cmd = { 0 };
    struct iwx_host_cmd hcmd = {
        .id = IWX_WIDE_ID(IWX_LONG_GROUP, IWX_SCAN_ABORT_UMAC),
        .len = { sizeof(cmd), },
        .data = { &cmd, },
        .flags = 0,
    };
    uint32_t status = IWX_UMAC_SCAN_ABORT_STATUS_NOT_FOUND;
    AbsoluteTime deadline;
    int err;

    sc->sc_flags |= IWX_FLAG_SCAN_ABORTING;
    if (scan_v17) {
        iwx_del_task(sc, sc->sc_nswq, &sc->sc_scan_task);
        iwx_scan_state_reset(sc);
        if (!batch_pending) {
            iwx_endscan(sc, IWX_SCAN_OFFLOAD_COMPLETED, false);
            sc->sc_flags &= ~IWX_FLAG_SCAN_ABORTING;
            return 0;
        }
    }

    if (sc->sc_use_mld_api) {
        err = iwx_send_cmd_status(sc, &hcmd, &status);
        if (!err && status > IWX_UMAC_SCAN_ABORT_STATUS_NOT_FOUND)
            err = EIO;
    } else {
        err = iwx_umac_scan_abort(sc);
    }
    if (err)
        goto out;

    // UID 0 is reusable only after terminal completion, including NOT_FOUND.
    clock_interval_to_deadline(1, kSecondScale,
        reinterpret_cast<uint64_t *>(&deadline));
    while ((sc->sc_flags & (IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN)) &&
           generation == sc->sc_generation &&
           (sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0) {
        int result = getMainCommandGate()->commandSleep(&sc->sc_flags,
            deadline, THREAD_UNINT);
        if (result != THREAD_AWAKENED &&
            (sc->sc_flags & (IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN))) {
            err = (result == THREAD_TIMED_OUT) ? EWOULDBLOCK : EINTR;
            break;
        }
    }
    if (generation != sc->sc_generation ||
        (sc->sc_flags & IWX_FLAG_SHUTDOWN))
        err = ENXIO;
out:
    if (generation == sc->sc_generation)
        sc->sc_flags &= ~IWX_FLAG_SCAN_ABORTING;
    return err;
}

int ItlIwx::
iwx_enable_mgmt_queue(struct iwx_softc *sc)
{
    int err;
    int cmdver;

    cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_ADD_STA);
    if (sc->sc_use_mld_api ||
        (cmdver != IWX_FW_CMD_VER_UNKNOWN && cmdver >= 12))
        sc->first_data_qid = IWX_DQA_CMD_QUEUE + 1;
    else
        sc->first_data_qid = IWX_QID_MGMT;
    err = iwx_enable_txq(sc, IWX_STATION_ID,
                         sc->first_data_qid, IWX_MGMT_TID,
                         sc->txq[sc->first_data_qid].ring_count);
    if (err) {
        XYLog("%s: could not enable MGMT Tx queue %d (error %d)\n",
              DEVNAME(sc), sc->first_data_qid, err);
        return err;
    }
    
    return 0;
}

int ItlIwx::
iwx_rs_rval2idx(uint8_t rval)
{
   /* Firmware expects indices which match our 11g rate set. */
   const struct ieee80211_rateset *rs = &ieee80211_std_rateset_11g;
   int i;

   for (i = 0; i < rs->rs_nrates; i++) {
       if ((rs->rs_rates[i] & IEEE80211_RATE_VAL) == rval)
           return i;
   }

   return -1;
}

uint16_t ItlIwx::
iwx_rs_ht_rates(struct iwx_softc *sc, struct ieee80211_node *ni, int rsidx)
{
   struct ieee80211com *ic = &sc->sc_ic;
   const struct ieee80211_ht_rateset *rs;
   uint16_t htrates = 0;
   int mcs;

   rs = &ieee80211_std_ratesets_11n[rsidx];
   for (mcs = rs->min_mcs; mcs <= rs->max_mcs; mcs++) {
       if (!isset(ni->ni_rxmcs, mcs) ||
           !isset(ic->ic_sup_mcs, mcs))
           continue;
       htrates |= (1 << (mcs - rs->min_mcs));
   }

   return htrates;
}

static uint8_t iwx_rs_fw_bw_from_sta_bw(uint8_t bw)
{
    uint8_t fw_bw;
    switch (bw) {
        case IEEE80211_CHAN_WIDTH_20:
            fw_bw = IWX_TLC_MNG_CH_WIDTH_20MHZ;
            break;
        case IEEE80211_CHAN_WIDTH_40:
            fw_bw = IWX_TLC_MNG_CH_WIDTH_40MHZ;
            break;
        case IEEE80211_CHAN_WIDTH_80:
            fw_bw = IWX_TLC_MNG_CH_WIDTH_80MHZ;
            break;
        case IEEE80211_CHAN_WIDTH_80P80:
        case IEEE80211_CHAN_WIDTH_160:
            fw_bw = IWX_TLC_MNG_CH_WIDTH_160MHZ;
            break;
        case IEEE80211_CHAN_WIDTH_320:
            fw_bw = IWX_TLC_MNG_CH_WIDTH_320MHZ;
            break;
        default:
            fw_bw = IWX_TLC_MNG_CH_WIDTH_20MHZ;
            break;
    }
    return fw_bw;
}

uint16_t ItlIwx::
iwx_rs_fw_get_config_flags(struct iwx_softc *sc, struct ieee80211_node *ni)
{
    struct ieee80211com *ic = &sc->sc_ic;
    uint16_t flags = 0;
    
    if (ic->ic_state < IEEE80211_S_ASSOC) {
        return flags;
    }
    
    if (iwx_num_of_ant(iwx_fw_valid_tx_ant(sc)) > 1) {
        if (ni->ni_flags & IEEE80211_NODE_HE) {
            if (ni->ni_he_cap_elem.phy_cap_info[2] & IEEE80211_HE_PHY_CAP2_STBC_RX_UNDER_80MHZ)
                flags |= IWX_TLC_MNG_CFG_FLAGS_STBC_MSK;
        } else if (ni->ni_vhtcaps & IEEE80211_VHTCAP_RXSTBC_MASK)
            flags |= IWX_TLC_MNG_CFG_FLAGS_STBC_MSK;
        else if (ni->ni_htcaps & IEEE80211_HTCAP_RXSTBC_MASK)
            flags |= IWX_TLC_MNG_CFG_FLAGS_STBC_MSK;
    }
    
    if (((ni->ni_htcaps & IEEE80211_HTCAP_LDPC) ||
         ((ic->ic_flags & IEEE80211_F_VHTON) && (ni->ni_vhtcaps & IEEE80211_VHTCAP_RXLDPC))))
        flags |= IWX_TLC_MNG_CFG_FLAGS_LDPC_MSK;
    
    /* consider LDPC support in case of HE */
    if ((ni->ni_flags & IEEE80211_NODE_HE) &&
        (ni->ni_he_cap_elem.phy_cap_info[1] &
        IEEE80211_HE_PHY_CAP1_LDPC_CODING_IN_PAYLOAD))
        flags |= IWX_TLC_MNG_CFG_FLAGS_LDPC_MSK;
    
    if ((ni->ni_flags & IEEE80211_NODE_HE) &&
        !(ni->ni_he_cap_elem.phy_cap_info[1] &
         IEEE80211_HE_PHY_CAP1_LDPC_CODING_IN_PAYLOAD))
        flags &= ~IWX_TLC_MNG_CFG_FLAGS_LDPC_MSK;

    if ((ni->ni_flags & IEEE80211_NODE_HE) &&
        (ic->ic_he_cap_elem.phy_cap_info[3] & IEEE80211_HE_PHY_CAP3_DCM_MAX_CONST_TX_MASK) &&
        (ni->ni_he_cap_elem.phy_cap_info[3] &
         IEEE80211_HE_PHY_CAP3_DCM_MAX_CONST_RX_MASK))
        flags |= IWX_TLC_MNG_CFG_FLAGS_HE_DCM_NSS_1_MSK;
    
    return flags;
}

static
int rs_fw_vht_highest_rx_mcs_index(struct iwx_softc *sc,
                   int nss)
{
    uint16_t rx_mcs = le16toh(sc->sc_ic.ic_bss->ni_vht_mcsinfo.rx_mcs_map) &
        (0x3 << (2 * (nss - 1)));
    rx_mcs >>= (2 * (nss - 1));

    switch (rx_mcs) {
    case IEEE80211_VHT_MCS_SUPPORT_0_7:
        return IWX_TLC_MNG_HT_RATE_MCS7;
    case IEEE80211_VHT_MCS_SUPPORT_0_8:
        return IWX_TLC_MNG_HT_RATE_MCS8;
    case IEEE80211_VHT_MCS_SUPPORT_0_9:
        return IWX_TLC_MNG_HT_RATE_MCS9;
    default:
        WARN_ON_ONCE(1);
        break;
    }

    return 0;
}

static void
iwx_rs_fw_vht_set_enabled_rates(struct iwx_softc *sc,
                struct iwx_tlc_config_cmd_v4 *cmd)
{
    uint16_t supp;
    int i, highest_mcs;
    struct ieee80211com *ic = &sc->sc_ic;

    for (i = 0; i < IWX_TLC_NSS_MAX && i < ic->ic_bss->ni_rx_nss; i++) {
        highest_mcs = rs_fw_vht_highest_rx_mcs_index(sc, i + 1);
        if (!highest_mcs)
            continue;

        supp = (1 << (highest_mcs + 1)) - 1;
        if (ic->ic_bss->ni_chw == IEEE80211_CHAN_WIDTH_20)
            supp &= ~(1 << IWX_TLC_MNG_HT_RATE_MCS9);

        cmd->ht_rates[i][IWX_TLC_MCS_PER_BW_80] = htole16(supp);
        if (ic->ic_bss->ni_chw == IEEE80211_CHAN_WIDTH_80P80 || ic->ic_bss->ni_chw == IEEE80211_CHAN_WIDTH_160)
            cmd->ht_rates[i][1] = cmd->ht_rates[i][0];
    }
}

static uint16_t rs_fw_he_ieee80211_mcs_to_rs_mcs(uint16_t mcs)
{
    switch (mcs) {
    case IEEE80211_HE_MCS_SUPPORT_0_7:
        return BIT(IWX_TLC_MNG_HT_RATE_MCS7 + 1) - 1;
    case IEEE80211_HE_MCS_SUPPORT_0_9:
        return BIT(IWX_TLC_MNG_HT_RATE_MCS9 + 1) - 1;
    case IEEE80211_HE_MCS_SUPPORT_0_11:
        return BIT(IWX_TLC_MNG_HT_RATE_MCS11 + 1) - 1;
    case IEEE80211_HE_MCS_NOT_SUPPORTED:
        return 0;
    }

    XYLog("invalid HE MCS %d\n", mcs);
    return 0;
}

static uint8_t iwx_rs_fw_set_active_chains(uint8_t chains)
{
    uint8_t fw_chains = 0;

    if (chains & IWX_ANT_A)
        fw_chains |= IWX_TLC_MNG_CHAIN_A_MSK;
    if (chains & IWX_ANT_B)
        fw_chains |= IWX_TLC_MNG_CHAIN_B_MSK;

    return fw_chains;
}

static void
iwx_rs_fw_he_set_enabled_rates(struct iwx_softc *sc,
    struct ieee80211_node *ni, struct iwx_tlc_config_cmd_v4 *cmd)
{
    struct ieee80211com *ic = &sc->sc_ic;
    uint16_t maps[2] = {
        ieee80211_he_mcs_intersection(le16toh(ni->ni_he_mcs_nss_supp.rx_mcs_80),
            le16toh(ic->ic_he_mcs_nss_supp.tx_mcs_80)),
        ieee80211_he_mcs_intersection(le16toh(ni->ni_he_mcs_nss_supp.rx_mcs_160),
            le16toh(ic->ic_he_mcs_nss_supp.tx_mcs_160))
    };
    if (ni->ni_chw != IEEE80211_CHAN_WIDTH_160)
        maps[IWX_TLC_MCS_PER_BW_160] = 0xffff;
    bool ldpc = ni->ni_he_cap_elem.phy_cap_info[1] & IEEE80211_HE_PHY_CAP1_LDPC_CODING_IN_PAYLOAD;
    for (unsigned ss = 0; ss < IWX_TLC_NSS_MAX; ss++) {
        for (unsigned bw = 0; bw < 2; bw++) {
            uint16_t mask = ss < ni->ni_rx_nss ?
                rs_fw_he_ieee80211_mcs_to_rs_mcs((maps[bw] >> (2 * ss)) & 3) : 0;
            if (!ldpc)
                mask &= 0x03ff; /* HE MCS10/11 requires LDPC. */
            cmd->ht_rates[ss][bw] = htole16(mask);
        }
    }
}

static uint8_t
iwx_eht_peer_mcs_nss(const struct ieee80211_node *ni, unsigned int bw,
    unsigned int group)
{
    unsigned int offset;

    if (ni->ni_eht_mcs_nss_len == 4) {
        if (bw != IWX_TLC_MCS_PER_BW_80)
            return 0;
        offset = group;
    } else {
        if (ni->ni_eht_mcs_nss_len < (bw + 1) * 3)
            return 0;
        offset = bw * 3 + (group < 2 ? 0 : group - 1);
    }
    return ni->ni_eht_mcs_nss[offset];
}

static uint8_t
iwx_eht_local_mcs_nss(const struct ieee80211com *ic, unsigned int bw,
    unsigned int group)
{
    const uint8_t *mcs = (const uint8_t *)&ic->ic_eht_mcs_nss_supp;
    unsigned int offset = bw * 3 + (group < 2 ? 0 : group - 1);

    return mcs[offset];
}

static bool
iwx_rs_fw_eht_set_enabled_rates(const struct ieee80211com *ic,
    const struct ieee80211_node *ni, struct iwx_tlc_config_cmd_v6 *cmd)
{
    static const uint32_t eht_mcs_mask_80[] = {
        0x00ff, 0x0300, 0x0c00, 0x3000
    };
    static const uint32_t eht_mcs_mask_wide[] = {
        0x03ff, 0x0c00, 0x3000
    };
    unsigned int max_bw = MIN(cmd->max_ch_width,
        IWX_TLC_MNG_CH_WIDTH_320MHZ);
    unsigned int last_bw = max_bw > IWX_TLC_MNG_CH_WIDTH_80MHZ ?
        max_bw - IWX_TLC_MNG_CH_WIDTH_80MHZ : IWX_TLC_MCS_PER_BW_80;
    bool supported = false;

    for (unsigned int bw = IWX_TLC_MCS_PER_BW_80; bw <= last_bw; bw++) {
        unsigned int groups = bw == IWX_TLC_MCS_PER_BW_80 ? 4 : 3;
        for (unsigned int group = 0; group < groups; group++) {
            unsigned int mcs_group = bw == IWX_TLC_MCS_PER_BW_80 ?
                group : (group == 0 ? 0 : group + 1);
            uint8_t peer = iwx_eht_peer_mcs_nss(ni, bw, mcs_group);
            uint8_t local = iwx_eht_local_mcs_nss(ic, bw, mcs_group);
            unsigned int rx_nss = peer & 0x0f;
            unsigned int tx_nss = (local >> 4) & 0x0f;
            unsigned int max_nss = MIN(MIN(rx_nss, tx_nss), ni->ni_rx_nss);
            uint32_t mask = bw == IWX_TLC_MCS_PER_BW_80 ?
                eht_mcs_mask_80[group] : eht_mcs_mask_wide[group];

            if (max_nss >= 1) {
                cmd->ht_rates[IWX_TLC_NSS_1][bw] |= htole32(mask);
                supported = true;
            }
            if (max_nss >= 2)
                cmd->ht_rates[IWX_TLC_NSS_2][bw] |= htole32(mask);
        }
    }
    return supported;
}

static uint8_t
iwx_he_ppe_value(const uint8_t *ppe, unsigned bit)
{
    unsigned value = ppe[bit / 8] >> (bit % 8);
    if (bit % 8 > 5)
        value |= unsigned(ppe[bit / 8 + 1]) << (8 - bit % 8);
    return value & 7;
}

static void
iwx_build_he_sta(const struct ieee80211_node *ni, struct iwx_he_sta_context_cmd *cmd)
{
    memset(cmd, 0, sizeof(*cmd));
    cmd->sta_id = IWX_STATION_ID;
    cmd->tid_limit = 1; /* single TID aggregation */
    uint32_t flags = IWX_HE_NIC_NOT_ACK_ENABLED;
    uint32_t op = ni->ni_he_oper_params;
    cmd->bss_color = (op >> 24) & 0x3f;
    if (op & IEEE80211_HE_OPERATION_BSS_COLOR_DISABLED)
        flags |= IWX_HE_BSS_COLOR_DIS;
    if (op & IEEE80211_HE_OPERATION_PARTIAL_BSS_COLOR)
        flags |= IWX_HE_PARTIAL_BSS_COLOR;
    cmd->htc_trig_based_pkt_ext = op & 7;
    cmd->frame_time_rts_th = htole16((op >> 4) & 0x3ff);
    const uint8_t *mac = ni->ni_he_cap_elem.mac_cap_info;
    uint32_t htc = (mac[0] & IEEE80211_HE_MAC_CAP0_HTC_HE) ? 1 : 0;
    if (mac[2] & IEEE80211_HE_MAC_CAP2_BSR) htc |= 1U << 4;
    if (mac[3] & IEEE80211_HE_MAC_CAP3_OMI_CONTROL) htc |= 1U << 5;
    if (mac[4] & IEEE80211_HE_MAC_CAP4_BQR) htc |= 1U << 6;
    cmd->htc_flags = htole32(htc);
    if (mac[2] & IEEE80211_HE_MAC_CAP2_32BIT_BA_BITMAP) flags |= IWX_HE_32BIT_BA_BITMAP;
    if (mac[2] & IEEE80211_HE_MAC_CAP2_ACK_EN) flags |= IWX_HE_ACK_ENABLED;
    memset(cmd->pkt_ext, 7, sizeof(cmd->pkt_ext));
    if (ni->ni_he_cap_elem.phy_cap_info[6] & IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT) {
        unsigned nss = (ni->ni_ppe_thres[0] & 7) + 1;
        unsigned mask = (ni->ni_ppe_thres[0] >> 3) & 15;
        unsigned bit = 7;
        for (unsigned ss = 0; ss < nss && ss < 2; ss++) {
            for (unsigned bw = 0; bw < 4; bw++) {
                if (!(mask & (1U << bw))) continue;
                cmd->pkt_ext[ss][bw][1] = iwx_he_ppe_value(ni->ni_ppe_thres, bit);
                cmd->pkt_ext[ss][bw][0] = iwx_he_ppe_value(ni->ni_ppe_thres, bit + 3);
                bit += 6;
            }
        }
        flags |= IWX_HE_PACKET_EXT;
    } else {
        unsigned padding = (ni->ni_he_cap_elem.phy_cap_info[9] >> 6) & 3;
        if (padding != 3) {
            for (unsigned ss = 0; ss < 2; ss++)
                for (unsigned bw = 0; bw < 4; bw++) {
                    cmd->pkt_ext[ss][bw][0] = padding == 1 ? 0 : 7;
                    cmd->pkt_ext[ss][bw][1] = padding == 2 ? 0 : 7;
                }
            flags |= IWX_HE_PACKET_EXT;
        }
    }
    if (ni->ni_flags & IEEE80211_NODE_HE_MU_EDCA) {
        flags |= IWX_HE_MU_EDCA_CW;
        for (unsigned ac = 0; ac < 4; ac++) {
            const uint8_t *rec = ni->ni_he_mu_edca + 1 + 3 * ac;
            unsigned fw_ac = iwx_mvm_mac80211_ac_to_ucode_ac((enum ieee80211_edca_ac)ac);
            cmd->trig_based_txf[fw_ac].cwmin = htole16(rec[1] & 15);
            cmd->trig_based_txf[fw_ac].cwmax = htole16(rec[1] >> 4);
            cmd->trig_based_txf[fw_ac].aifsn = htole16(rec[0] & 15);
            cmd->trig_based_txf[fw_ac].mu_time = htole16(rec[2]);
        }
    }
    cmd->flags = htole32(flags);
}

int ItlIwx::
iwx_config_he_sta(struct iwx_softc *sc, struct ieee80211_node *ni)
{
    if (!(ni->ni_flags & IEEE80211_NODE_HE))
        return 0;
    if ((ni->ni_flags & (IEEE80211_NODE_HECAP | IEEE80211_NODE_HEOP)) !=
        (IEEE80211_NODE_HECAP | IEEE80211_NODE_HEOP))
        return EINVAL;
    struct iwx_he_sta_context_cmd cmd;
    static_assert(sizeof(cmd) == 88, "HE context v2 ABI");
    static_assert(__offsetof(struct iwx_he_sta_context_cmd, max_bssid_indicator) == 80, "HE context v1 ABI");
    uint8_t ver = iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP, IWX_STA_HE_CTXT_CMD);
    if (ver != 1 && ver != 2)
        return EOPNOTSUPP;
    iwx_build_he_sta(ni, &cmd);
    int err = iwx_send_cmd_pdu(sc, iwx_cmd_id(IWX_STA_HE_CTXT_CMD, IWX_DATA_PATH_GROUP, 0),
        0, ver == 1 ? 80 : sizeof(cmd), &cmd);
    XYLog("HE context: version=%u color=%u flags=%08x result=%d\n",
        ver, cmd.bss_color, le32toh(cmd.flags), err);
    return err;
}

static struct ieee80211_node *
iwx_mld_rate_node(struct iwx_softc *sc, uint32_t sta_id)
{
    struct ieee80211com *ic = &sc->sc_ic;

    if (!sc->sc_use_mld_api)
        return sta_id == IWX_STATION_ID ? ic->ic_bss : NULL;
    if (ic->ic_mld_link_count == 0)
        return sta_id == IWX_STATION_ID ? ic->ic_bss : NULL;
    for (int i = 0; i < ic->ic_mld_link_count; i++) {
        if (sc->sc_mld_sta_ids[i] != sta_id)
            continue;
        return i == 0 ? ic->ic_bss : ic->ic_mld_links[i].ni;
    }
    return NULL;
}

void ItlIwx::
iwx_rs_reset_amsdu(struct iwx_node *in)
{
    int s = splnet();
    in->in_max_mpdu_len = 0;
    in->in_amsdu_size = 0;
    in->in_amsdu_tids = 0;
    in->in_amsdu_generation = 0;
    splx(s);
}

int ItlIwx::
iwx_rs_init(struct iwx_softc *sc, struct iwx_node *in, bool update)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni = &in->in_ni;
    struct ieee80211_rateset *rs = &ni->ni_rates;
    struct iwx_tlc_config_cmd_v4 cfg_cmd;
    uint32_t cmd_id;
    int i;
    uint16_t cmd_size;
    uint8_t cmdver;
    uint8_t sta_id = IWX_STATION_ID;

    memset(&cfg_cmd, 0, sizeof(cfg_cmd));

    for (i = 0; i < rs->rs_nrates; i++) {
        uint8_t rval = rs->rs_rates[i] & IEEE80211_RATE_VAL;
        int idx = iwx_rs_rval2idx(rval);
        if (idx == -1)
            return EINVAL;
        cfg_cmd.non_ht_rates |= (1 << idx);
    }
    if (ni->ni_flags & IEEE80211_NODE_EHT) {
        if (!sc->sc_use_mld_api || !ic->ic_eht_cap_valid ||
            (ni->ni_flags & (IEEE80211_NODE_HE | IEEE80211_NODE_EHTCAP |
                IEEE80211_NODE_EHTOP)) != (IEEE80211_NODE_HE |
                IEEE80211_NODE_EHTCAP | IEEE80211_NODE_EHTOP))
            return EINVAL;
        cfg_cmd.mode = IWX_TLC_MNG_MODE_EHT;
    } else if (ni->ni_flags & IEEE80211_NODE_HE) {
        cfg_cmd.mode = IWX_TLC_MNG_MODE_HE;
        iwx_rs_fw_he_set_enabled_rates(sc, ni, &cfg_cmd);
    } else if (ni->ni_flags & IEEE80211_NODE_VHT) {
        cfg_cmd.mode = IWX_TLC_MNG_MODE_VHT;
        iwx_rs_fw_vht_set_enabled_rates(sc, &cfg_cmd);
    } else if (ni->ni_flags & IEEE80211_NODE_HT) {
        cfg_cmd.mode = IWX_TLC_MNG_MODE_HT;
        cfg_cmd.ht_rates[IWX_TLC_NSS_1][IWX_TLC_MCS_PER_BW_80] = htole16(iwx_rs_ht_rates(sc, ni, ni->ni_chw == IEEE80211_CHAN_WIDTH_40 ? IEEE80211_HT_RATESET_CBW40_SISO : IEEE80211_HT_RATESET_SISO));
        if (ni->ni_rx_nss > 1)
            cfg_cmd.ht_rates[IWX_TLC_NSS_2][IWX_TLC_MCS_PER_BW_80] = htole16(iwx_rs_ht_rates(sc, ni, ni->ni_chw == IEEE80211_CHAN_WIDTH_40 ? IEEE80211_HT_RATESET_CBW40_MIMO2 : IEEE80211_HT_RATESET_MIMO2));
    } else
        cfg_cmd.mode = IWX_TLC_MNG_MODE_NON_HT;

    if (ni->ni_flags & IEEE80211_NODE_HE)
        XYLog("HE TLC: mode=%u width=%s nss=%u rates80=%04x/%04x rates160=%04x/%04x\n",
            cfg_cmd.mode, ieee80211_chan_width_name[ni->ni_chw], ni->ni_rx_nss,
            le16toh(cfg_cmd.ht_rates[0][0]), le16toh(cfg_cmd.ht_rates[1][0]),
            le16toh(cfg_cmd.ht_rates[0][1]), le16toh(cfg_cmd.ht_rates[1][1]));
    if (sc->sc_use_mld_api) {
        sta_id = 0xff;
        if (ic->ic_mld_link_count == 0 && ni == ic->ic_bss)
            sta_id = IWX_STATION_ID;
        for (int link = 0; sta_id == 0xff && link < ic->ic_mld_link_count; link++)
            if ((link == 0 && ni == ic->ic_bss) ||
                (link != 0 && ni == ic->ic_mld_links[link].ni)) {
                sta_id = sc->sc_mld_sta_ids[link];
                break;
            }
        if (sta_id == 0xff)
            return ENOENT;
    }
    cfg_cmd.sta_id = sta_id;
    cfg_cmd.max_ch_width = update ? iwx_rs_fw_bw_from_sta_bw(ni->ni_chw) : IWX_RATE_MCS_CHAN_WIDTH_20;
    if (ni->ni_flags & (IEEE80211_NODE_HE | IEEE80211_NODE_EHT |
        IEEE80211_NODE_VHT))
        cfg_cmd.max_mpdu_len = htole16(3895);
    else if (ni->ni_flags & IEEE80211_NODE_HT)
        cfg_cmd.max_mpdu_len = htole16(3839);
    else
        cfg_cmd.max_mpdu_len = htole16(IEEE80211_MAX_LEN);
    in->in_max_mpdu_len = le16toh(cfg_cmd.max_mpdu_len);
    cfg_cmd.chains = iwx_rs_fw_set_active_chains(iwx_fw_valid_tx_ant(sc));
    cfg_cmd.flags = iwx_rs_fw_get_config_flags(sc, ni);
    if ((ni->ni_flags & IEEE80211_NODE_HE) == 0) {
        if (ieee80211_node_supports_ht_sgi20(ni))
            cfg_cmd.sgi_ch_width_supp = (1 << IWX_TLC_MNG_CH_WIDTH_20MHZ);

        if (ieee80211_node_supports_ht_sgi40(ni))
            cfg_cmd.sgi_ch_width_supp |= (1 << IWX_TLC_MNG_CH_WIDTH_40MHZ);
        
        if (ieee80211_node_supports_vht_sgi80(ni)) {
            cfg_cmd.sgi_ch_width_supp |= (1 << IWX_TLC_MNG_CH_WIDTH_80MHZ);
        }
        
        if (ieee80211_node_supports_vht_sgi160(ni)) {
            cfg_cmd.sgi_ch_width_supp |= (1 << IWX_TLC_MNG_CH_WIDTH_160MHZ);
        }
    }

    cmd_id = iwx_cmd_id(IWX_TLC_MNG_CONFIG_CMD, IWX_DATA_PATH_GROUP, 0);
    cmdver = iwx_lookup_cmd_ver(sc, IWX_DATA_PATH_GROUP, IWX_TLC_MNG_CONFIG_CMD);
    XYLog("%s cmdver %d\n", __FUNCTION__, cmdver);
    if ((ni->ni_flags & IEEE80211_NODE_EHT) && cmdver != 6 && cmdver != 4)
        return ENOTSUP;
    if ((ni->ni_flags & IEEE80211_NODE_EHT) && cmdver == 4) {
        struct iwx_tlc_config_cmd_v6 rates = {};
        rates.max_ch_width = cfg_cmd.max_ch_width;
        if (!iwx_rs_fw_eht_set_enabled_rates(ic, ni, &rates))
            return EINVAL;
        cfg_cmd.flags &= ~(IWX_TLC_MNG_CFG_FLAGS_STBC_MSK |
            IWX_TLC_MNG_CFG_FLAGS_HE_STBC_160MHZ_MSK |
            IWX_TLC_MNG_CFG_FLAGS_HE_DCM_NSS_1_MSK |
            IWX_TLC_MNG_CFG_FLAGS_HE_DCM_NSS_2_MSK);
        for (unsigned int ss = 0; ss < IWX_TLC_NSS_MAX; ss++)
            for (unsigned int bw = 0; bw < IWX_TLC_MCS_PER_BW_NUM_V4; bw++)
                cfg_cmd.ht_rates[ss][bw] = htole16(le32toh(rates.ht_rates[ss][bw]));
    }
    if (sc->sc_use_mld_api && cmdver == 6) {
        struct iwx_tlc_config_cmd_v6 cfg_cmd_v6 = {};

        cfg_cmd_v6.sta_mask = htole32(1U << sta_id);
        cfg_cmd_v6.phy_id = htole32(in->in_phyctxt ?
            in->in_phyctxt->id : IWX_FW_CTXT_INVALID);
        cfg_cmd_v6.max_ch_width = cfg_cmd.max_ch_width;
        cfg_cmd_v6.mode = cfg_cmd.mode;
        cfg_cmd_v6.chains = cfg_cmd.chains;
        cfg_cmd_v6.sgi_ch_width_supp = cfg_cmd.sgi_ch_width_supp;
        cfg_cmd_v6.flags = cfg_cmd.flags;
        cfg_cmd_v6.non_ht_rates = cfg_cmd.non_ht_rates;
        cfg_cmd_v6.max_mpdu_len = cfg_cmd.max_mpdu_len;
        cfg_cmd_v6.max_tx_op = cfg_cmd.max_tx_op;
        if (cfg_cmd.mode == IWX_TLC_MNG_MODE_EHT) {
            cfg_cmd_v6.flags &= ~(IWX_TLC_MNG_CFG_FLAGS_STBC_MSK |
                IWX_TLC_MNG_CFG_FLAGS_HE_STBC_160MHZ_MSK |
                IWX_TLC_MNG_CFG_FLAGS_HE_DCM_NSS_1_MSK |
                IWX_TLC_MNG_CFG_FLAGS_HE_DCM_NSS_2_MSK);
            if (!iwx_rs_fw_eht_set_enabled_rates(ic, ni, &cfg_cmd_v6))
                return EINVAL;
        } else {
            for (unsigned int ss = 0; ss < IWX_TLC_NSS_MAX; ss++)
                for (unsigned int bw = 0; bw < IWX_TLC_MCS_PER_BW_NUM_V3; bw++)
                    cfg_cmd_v6.ht_rates[ss][bw] =
                        htole32(le16toh(cfg_cmd.ht_rates[ss][bw]));
        }
        if (cfg_cmd_v6.phy_id == htole32(IWX_FW_CTXT_INVALID))
            return ENXIO;
        return iwx_send_cmd_pdu(sc, cmd_id, IWX_CMD_ASYNC,
            sizeof(cfg_cmd_v6), &cfg_cmd_v6);
    }
    if (cmdver == 4) {
        return iwx_send_cmd_pdu(sc, cmd_id, IWX_CMD_ASYNC,
                                sizeof(cfg_cmd), &cfg_cmd);
    } else if (cmdver < 4 || cmdver == IWX_FW_CMD_VER_UNKNOWN) {
        struct iwl_tlc_config_cmd_v3 cfg_cmd_v3 = {
            .sta_id = cfg_cmd.sta_id,
            .max_ch_width = cfg_cmd.max_ch_width,
            .mode = cfg_cmd.mode,
            .chains = cfg_cmd.chains,
            .amsdu = !!(ic->ic_caps & IEEE80211_C_TX_AMSDU),
            .flags = cfg_cmd.flags,
            .non_ht_rates = cfg_cmd.non_ht_rates,
            .ht_rates[0][0] = cfg_cmd.ht_rates[0][0],
            .ht_rates[0][1] = cfg_cmd.ht_rates[0][1],
            .ht_rates[1][0] = cfg_cmd.ht_rates[1][0],
            .ht_rates[1][1] = cfg_cmd.ht_rates[1][1],
            .sgi_ch_width_supp = cfg_cmd.sgi_ch_width_supp,
            .max_mpdu_len = cfg_cmd.max_mpdu_len,
        };
        
        cmd_size = sizeof(cfg_cmd_v3);
        
        /* In old versions of the API the struct is 4 bytes smaller */
        if (cmdver == IWX_FW_CMD_VER_UNKNOWN || cmdver < 3)
            cmd_size -= 4;
        
        return iwx_send_cmd_pdu(sc, cmd_id, IWX_CMD_ASYNC, cmd_size,
                                &cfg_cmd_v3);
    } else {
        return -EINVAL;
    }
}

static uint32_t iwx_new_rate_from_v1(uint32_t rate_v1)
{
    uint32_t rate_v2 = 0;
    uint32_t dup = 0;
    
    if (rate_v1 == 0)
        return rate_v1;
    /* convert rate */
    if (rate_v1 & IWX_RATE_MCS_HT_MSK_V1) {
        uint32_t nss = 0;
        
        rate_v2 |= IWX_RATE_MCS_HT_MSK;
        rate_v2 |=
        rate_v1 & IWX_RATE_HT_MCS_RATE_CODE_MSK_V1;
        nss = (rate_v1 & IWX_RATE_HT_MCS_MIMO2_MSK) >>
        IWX_RATE_HT_MCS_NSS_POS_V1;
        rate_v2 |= nss << IWX_RATE_MCS_NSS_POS;
    } else if (rate_v1 & IWX_RATE_MCS_VHT_MSK_V1 ||
               rate_v1 & IWX_RATE_MCS_HE_MSK_V1) {
        rate_v2 |= rate_v1 & IWX_RATE_VHT_MCS_RATE_CODE_MSK;
        
        rate_v2 |= rate_v1 & IWX_RATE_VHT_MCS_MIMO2_MSK;
        
        if (rate_v1 & IWX_RATE_MCS_HE_MSK_V1) {
            uint32_t he_type_bits = rate_v1 & IWX_RATE_MCS_HE_TYPE_MSK_V1;
            uint32_t he_type = he_type_bits >> IWX_RATE_MCS_HE_TYPE_POS_V1;
            uint32_t he_106t = (rate_v1 & IWX_RATE_MCS_HE_106T_MSK_V1) >>
            IWX_RATE_MCS_HE_106T_POS_V1;
            uint32_t he_gi_ltf = (rate_v1 & IWX_RATE_MCS_HE_GI_LTF_MSK_V1) >>
            IWX_RATE_MCS_HE_GI_LTF_POS;
            
            if ((he_type_bits == IWX_RATE_MCS_HE_TYPE_SU_V1 ||
                 he_type_bits == IWX_RATE_MCS_HE_TYPE_EXT_SU_V1) &&
                he_gi_ltf == IWX_RATE_MCS_HE_SU_4_LTF)
            /* the new rate have an additional bit to
             * represent the value 4 rather then using SGI
             * bit for this purpose - as it was done in the old
             * rate */
                he_gi_ltf += (rate_v1 & IWX_RATE_MCS_SGI_MSK_V1) >>
                IWX_RATE_MCS_SGI_POS_V1;
            
            rate_v2 |= he_gi_ltf << IWX_RATE_MCS_HE_GI_LTF_POS;
            rate_v2 |= he_type << IWX_RATE_MCS_HE_TYPE_POS;
            rate_v2 |= he_106t << IWX_RATE_MCS_HE_106T_POS;
            rate_v2 |= rate_v1 & IWX_RATE_HE_DUAL_CARRIER_MODE_MSK;
            rate_v2 |= IWX_RATE_MCS_HE_MSK;
        } else {
            rate_v2 |= IWX_RATE_MCS_VHT_MSK;
        }
        /* if legacy format */
    } else {
        uint32_t legacy_rate = iwx_hwrate_to_plcp_idx(rate_v1);
        
        WARN_ON(legacy_rate < 0);
        rate_v2 |= legacy_rate;
        if (!(rate_v1 & IWX_RATE_MCS_CCK_MSK_V1))
            rate_v2 |= IWX_RATE_MCS_LEGACY_OFDM_MSK;
    }
    
    /* convert flags */
    if (rate_v1 & IWX_RATE_MCS_LDPC_MSK_V1)
        rate_v2 |= IWX_RATE_MCS_LDPC_MSK;
    rate_v2 |= (rate_v1 & IWX_RATE_MCS_CHAN_WIDTH_MSK_V1) |
    (rate_v1 & IWX_RATE_MCS_ANT_AB_MSK) |
    (rate_v1 & IWX_RATE_MCS_STBC_MSK) |
    (rate_v1 & IWX_RATE_MCS_BF_MSK);
    
    dup = (rate_v1 & IWX_RATE_MCS_DUP_MSK_V1) >> IWX_RATE_MCS_DUP_POS_V1;
    if (dup) {
        rate_v2 |= IWX_RATE_MCS_DUP_MSK;
        rate_v2 |= dup << IWX_RATE_MCS_CHAN_WIDTH_POS;
    }
    
    if ((!(rate_v1 & IWX_RATE_MCS_HE_MSK_V1)) &&
        (rate_v1 & IWX_RATE_MCS_SGI_MSK_V1))
        rate_v2 |= IWX_RATE_MCS_SGI_MSK;
    
    return rate_v2;
}

/* HE SU bitrate from firmware-selected MCS/NSS/BW/GI, in kbit/s.
 * MU/TB needs an RU allocation absent from TLC notifications: report unknown. */
static uint32_t
iwx_he_rate_kbps(uint32_t rate)
{
    if ((rate & IWX_RATE_MCS_MOD_TYPE_MSK) != IWX_RATE_MCS_HE_MSK)
        return 0;
    unsigned type = (rate & IWX_RATE_MCS_HE_TYPE_MSK) >> IWX_RATE_MCS_HE_TYPE_POS;
    unsigned bw = (rate & IWX_RATE_MCS_CHAN_WIDTH_MSK) >> IWX_RATE_MCS_CHAN_WIDTH_POS;
    unsigned mcs = rate & IWX_RATE_MCS_CODE_MSK;
    unsigned gi = (rate & IWX_RATE_MCS_HE_GI_LTF_MSK) >> IWX_RATE_MCS_HE_GI_LTF_POS;
    unsigned nss = ((rate & IWX_RATE_MCS_NSS_MSK) >> IWX_RATE_MCS_NSS_POS) + 1;
    if (bw > 3 || mcs > 11 || gi > (type == 3 ? 2U : type == 2 ? 3U : 4U))
        return 0;
    static const unsigned tones[] = {234, 468, 980, 1960};
    static const unsigned bits[] = {1, 2, 2, 4, 4, 6, 6, 6, 8, 8, 10, 10};
    static const unsigned num[] = {1, 1, 3, 1, 3, 2, 3, 5, 3, 5, 3, 5};
    static const unsigned den[] = {2, 2, 4, 2, 4, 3, 4, 6, 4, 6, 4, 6};
    /* Linux iwl_mvm_rx_he(): trigger GI 0/1=1.6us, 2=3.2us. */
    unsigned guard = type == 3 ? (gi == 2 ? 32 : 16) :
        gi == 2 ? 16 : gi == 3 ? 32 : 8;
    unsigned symbol = 128 + guard;
    unsigned nsd = (rate & IWX_RATE_MCS_HE_106T_MSK) ? 102 : tones[bw];
    unsigned divisor = den[mcs] * symbol;
    if (rate & IWX_RATE_HE_DUAL_CARRIER_MODE_MSK) divisor *= 2;
    return nsd * nss * bits[mcs] * num[mcs] * 10000 / divisor;
}

/* Linux cfg80211_calculate_bitrate_eht(), full-bandwidth portion, in kbit/s.
 * TLC has no RU allocation; punctured and trigger-based rates remain unknown. */
static uint32_t
iwx_eht_rate_kbps(uint32_t rate, uint16_t puncture)
{
    if ((rate & IWX_RATE_MCS_MOD_TYPE_MSK) != IWX_RATE_MCS_EHT_MSK ||
        (rate & IWX_RATE_MCS_HE_TYPE_MSK) == IWX_RATE_MCS_HE_TYPE_TRIG ||
        (rate & IWX_RATE_MCS_HE_106T_MSK) || puncture)
        return 0;
    unsigned bw = (rate & IWX_RATE_MCS_CHAN_WIDTH_MSK) >> IWX_RATE_MCS_CHAN_WIDTH_POS;
    unsigned mcs = rate & IWX_RATE_MCS_CODE_MSK;
    unsigned gi = (rate & IWX_RATE_MCS_HE_GI_LTF_MSK) >> IWX_RATE_MCS_HE_GI_LTF_POS;
    unsigned nss = ((rate & IWX_RATE_MCS_NSS_MSK) >> IWX_RATE_MCS_NSS_POS) + 1;
    if (bw > 4 || gi > 3 || (mcs == 14 && bw < 2))
        return 0;
    /* Linux iwl_mvm_rx_eht(): non-trigger GI 0/2=0.8us, 1=1.6us, 3=3.2us. */
    unsigned guard = gi == 1 ? 1 : gi == 3 ? 2 : 0;
    static const uint32_t divisors[] = {102399, 51201, 34134, 25599,
        17067, 12801, 11377, 10239, 8532, 7680, 6828, 6144,
        5690, 5120, 409600, 204800};
    static const uint32_t rates_996[] = {480388888, 453700000, 408333333};
    static const uint32_t rates_484[] = {229411111, 216666666, 195000000};
    static const uint32_t rates_242[] = {114711111, 108333333, 97500000};
    uint32_t base = bw == 0 ? rates_242[guard] : bw == 1 ?
        rates_484[guard] : rates_996[guard] * (1U << (bw - 2));
    uint64_t result = uint64_t(base) * 6144 / divisors[mcs];
    return uint32_t(result * nss / 8 / 100);
}

void ItlIwx::
iwx_rs_update(struct iwx_softc *sc, struct iwx_tlc_update_notif *notif)
{
    struct ieee80211_node *ni;
    struct ieee80211_rateset *rs;
    uint32_t rate_n_flags;
    int i;
    char pretty_rate[100];
    uint8_t notifver;
    uint32_t format;

    uint32_t flags = le32toh(notif->flags);
    ni = iwx_mld_rate_node(sc, notif->sta_id);
    if (ni == NULL)
        return;
    struct iwx_node *in = (struct iwx_node *)ni;
    if (flags & IWX_TLC_NOTIF_FLAG_AMSDU) {
        uint32_t size = le32toh(notif->amsdu_size);
        uint32_t enabled = le32toh(notif->amsdu_enabled);
        if (size < 2000) {
            size = 0;
            enabled = 0;
        }
        /* Linux rs-fw.c rejects limits beyond the configured peer maximum. */
        if (size <= in->in_max_mpdu_len) {
            int s = splnet();
            in->in_amsdu_size = uint16_t(size);
            in->in_amsdu_tids = uint8_t(enabled & ((1U << IWX_MAX_TID_COUNT) - 1));
            in->in_amsdu_generation = sc->sc_generation;
            splx(s);
        } else {
            XYLog("%s: rejected A-MSDU size %u beyond configured MPDU %u\n",
                __FUNCTION__, size, in->in_max_mpdu_len);
        }
    }
    if (!(flags & IWX_TLC_NOTIF_FLAG_RATE))
        return;
    rs = &ni->ni_rates;

    rate_n_flags = le32toh(notif->rate);
    notifver = iwx_lookup_notif_ver(sc, IWX_DATA_PATH_GROUP, IWX_TLC_MNG_UPDATE_NOTIF);
    if (notifver < 3 || notifver == IWX_FW_CMD_VER_UNKNOWN) {
        iwx_rs_pretty_print_rate_v1(pretty_rate, sizeof(pretty_rate),
                                    rate_n_flags);
        rate_n_flags = iwx_new_rate_from_v1(rate_n_flags);
    } else {
        iwx_rs_pretty_print_rate(pretty_rate, sizeof(pretty_rate),
                                 rate_n_flags);
    }
    XYLog("%s new rate: %s\n", __FUNCTION__, pretty_rate);
    format = rate_n_flags & IWX_RATE_MCS_MOD_TYPE_MSK;
    ni->ni_he_txrate_kbps = format == IWX_RATE_MCS_EHT_MSK ?
        iwx_eht_rate_kbps(rate_n_flags, ni->ni_eht_puncture) :
        iwx_he_rate_kbps(rate_n_flags);
    ni->ni_he_tx_nss = (format == IWX_RATE_MCS_HE_MSK ||
        format == IWX_RATE_MCS_EHT_MSK) ?
        ((rate_n_flags & IWX_RATE_MCS_NSS_MSK) >> IWX_RATE_MCS_NSS_POS) + 1 : 0;
    if (format == IWX_RATE_MCS_VHT_MSK ||
        format == IWX_RATE_MCS_HE_MSK ||
        format == IWX_RATE_MCS_EHT_MSK) {
        ni->ni_txmcs = rate_n_flags & IWX_RATE_MCS_CODE_MSK;
    } else if (format == IWX_RATE_MCS_HT_MSK) {
        ni->ni_txmcs = IWX_RATE_HT_MCS_INDEX(rate_n_flags);
    } else {
        uint8_t plcp = (rate_n_flags & IWX_RATE_LEGACY_RATE_MSK_V1);
        uint8_t rval = 0;
        for (i = IWX_RATE_1M_INDEX; i < nitems(iwx_rates); i++) {
            if (iwx_rates[i].plcp == plcp) {
                rval = iwx_rates[i].rate;
                break;
            }
        }
        if (rval) {
            uint8_t rv;
            for (i = 0; i < rs->rs_nrates; i++) {
                rv = rs->rs_rates[i] & IEEE80211_RATE_VAL;
                if (rv == rval) {
                    ni->ni_txrate = i;
                    break;
                }
            }
        }
    }
}

int ItlIwx::
iwx_phy_ctxt_update(struct iwx_softc *sc, struct iwx_phy_ctxt *phyctxt,
                    struct ieee80211_channel *chan, uint8_t chains_static,
                    uint8_t chains_dynamic, uint32_t apply_time)
{
    uint32_t band_flags = (IEEE80211_CHAN_2GHZ | IEEE80211_CHAN_5GHZ |
        IEEE80211_CHAN_6GHZ);
    int err;
    
    if (isset(sc->sc_enabled_capa,
              IWX_UCODE_TLV_CAPA_BINDING_CDB_SUPPORT) &&
        (phyctxt->channel->ic_flags & band_flags) !=
        (chan->ic_flags & band_flags)) {
        err = iwx_phy_ctxt_cmd(sc, phyctxt, chains_static,
                               chains_dynamic, IWX_FW_CTXT_ACTION_REMOVE, apply_time);
        if (err) {
            printf("%s: could not remove PHY context "
                   "(error %d)\n", DEVNAME(sc), err);
            return err;
        }
        phyctxt->channel = chan;
        err = iwx_phy_ctxt_cmd(sc, phyctxt, chains_static,
                               chains_dynamic, IWX_FW_CTXT_ACTION_ADD, apply_time);
        if (err) {
            printf("%s: could not add PHY context "
                   "(error %d)\n", DEVNAME(sc), err);
            return err;
        }
    } else {
        phyctxt->channel = chan;
        err = iwx_phy_ctxt_cmd(sc, phyctxt, chains_static,
                               chains_dynamic, IWX_FW_CTXT_ACTION_MODIFY, apply_time);
        if (err) {
            printf("%s: could not update PHY context (error %d)\n",
                   DEVNAME(sc), err);
            return err;
        }
    }
    
    return 0;
}

int ItlIwx::
iwx_auth(struct iwx_softc *sc)
{
    struct iwx_node *rx_in = (struct iwx_node *)sc->sc_ic.ic_bss;
    memset(&rx_in->dup_data, 0xff, sizeof(rx_in->dup_data));
    if (sc->sc_use_mld_api)
        return iwx_mld_auth(sc);
    XYLog("%s\n", __FUNCTION__);
    iwx_awdl_listener_refit(sc);
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    uint32_t duration;
    int generation = sc->sc_generation, err = 0;
    
splassert(IPL_NET);

    /* OpenBSD iwx_auth does NOT reset the BSS node's ni_chw/HT/VHT/HE
     * capabilities; they are populated from the scanned beacon/probe and
     * must be retained so the MAC_CONTEXT carries the correct TGN/QoS state.
     * Resetting them here forced a non-HT (20_NOHT) MAC and the firmware
     * asserted (ASSERT 02FF). Keep the node's real capabilities. */
    in->in_ni.ni_flags &= ~(IEEE80211_NODE_HT_SGI20 |
                            IEEE80211_NODE_HT_SGI40 |
                            IEEE80211_NODE_VHT_SGI80 |
                            IEEE80211_NODE_VHT_SGI160);
    /* Match OpenBSD iwx_auth: the PHY does not exist yet after init, so add
     * it directly (no REMOVE). iwx_phy_ctxt_cmd_v3 sends the embedded RLC
     * after the ADD. Track it with PHY_ACTIVE so deauth can remove it. */
    if (ic->ic_opmode == IEEE80211_M_MONITOR)
        sc->sc_phyctxt[0].channel = ic->ic_ibss_chan;
    else
        sc->sc_phyctxt[0].channel = in->in_ni.ni_chan;
    err = iwx_phy_ctxt_cmd(sc, &sc->sc_phyctxt[0], 1, 1,
                           IWX_FW_CTXT_ACTION_ADD, 0);
    if (err) {
        XYLog("%s: could not add phy context (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
    sc->sc_flags |= IWX_FLAG_PHY_ACTIVE;
    in->in_phyctxt = &sc->sc_phyctxt[0];
    IEEE80211_ADDR_COPY(in->in_macaddr, in->in_ni.ni_macaddr);
    
    err = iwx_mac_ctxt_cmd(sc, in, IWX_FW_CTXT_ACTION_ADD, 0);
    if (err) {
        XYLog("%s: could not add MAC context (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
    sc->sc_flags |= IWX_FLAG_MAC_ACTIVE;
    
    err = iwx_binding_cmd(sc, in, IWX_FW_CTXT_ACTION_ADD);
    if (err) {
        XYLog("%s: could not add binding (error %d)\n",
              DEVNAME(sc), err);
        goto rm_mac_ctxt;
    }
    sc->sc_flags |= IWX_FLAG_BINDING_ACTIVE;
    
    err = iwx_add_sta_cmd(sc, in, 0);
    if (err) {
        XYLog("%s: could not add sta (error %d)\n",
              DEVNAME(sc), err);
        goto rm_binding;
    }
    
    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        err = iwx_enable_txq(sc, IWX_MONITOR_STA_ID,
                             IWX_DQA_INJECT_MONITOR_QUEUE, IWX_MGMT_TID,
                             sc->txq[IWX_DQA_INJECT_MONITOR_QUEUE].ring_count);
        if (err)
            goto rm_sta;
        return 0;
    }
    
    err = iwx_enable_mgmt_queue(sc);
    if (err)
        goto rm_sta;
    
    err = iwx_clear_statistics(sc);
    if (err)
        goto rm_sta;
    
    /*
     * Prevent the FW from wandering off channel during association
     * by "protecting" the session with a time event.
     */
    if (in->in_ni.ni_intval)
        duration = in->in_ni.ni_intval * 2;
    else
        duration = IEEE80211_DUR_TU;
    
    /* Try really hard to protect the session and hear a beacon
     * The new session protection command allows us to protect the
     * session for a much longer time since the firmware will internally
     * create two events: a 300TU one with a very high priority that
     * won't be fragmented which should be enough for 99% of the cases,
     * and another one (which we configure here to be 900TU long) which
     * will have a slightly lower priority, but more importantly, can be
     * fragmented so that it'll allow other activities to run.
     */
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD))
        err = iwx_schedule_protect_session(sc, in, duration);
    else
        iwx_protect_session(sc, in, duration, in->in_ni.ni_intval / 2);
    
    return err;
    
rm_sta:
    if (generation == sc->sc_generation)
        iwx_rm_sta_cmd(sc, in);
rm_binding:
    if (generation == sc->sc_generation) {
        iwx_binding_cmd(sc, in, IWX_FW_CTXT_ACTION_REMOVE);
        sc->sc_flags &= ~IWX_FLAG_BINDING_ACTIVE;
    }
rm_mac_ctxt:
    if (generation == sc->sc_generation) {
        iwx_mac_ctxt_cmd(sc, in, IWX_FW_CTXT_ACTION_REMOVE, 0);
        sc->sc_flags &= ~IWX_FLAG_MAC_ACTIVE;
    }
    return err;
}

int ItlIwx::
iwx_deauth(struct iwx_softc *sc)
{
    if (sc->sc_use_mld_api)
        return iwx_mld_deauth(sc);
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    int err, generation = sc->sc_generation;
    
    splassert(IPL_NET);
    
    if (!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD))
        iwx_unprotect_session(sc, in);
    else {
        err = iwx_cancel_session_protection(sc, in);
        if (err)
            return err;
    }
    if (generation != sc->sc_generation)
        return ENXIO;
    
    if (sc->sc_flags & IWX_FLAG_STA_ACTIVE) {
        err = iwx_rm_sta(sc, in);
        if (err)
            return err;
    }
    
    if (sc->sc_flags & IWX_FLAG_BINDING_ACTIVE) {
        err = iwx_binding_cmd(sc, in, IWX_FW_CTXT_ACTION_REMOVE);
        if (err) {
            XYLog("%s: could not remove binding (error %d)\n",
                  DEVNAME(sc), err);
            return err;
        }
        sc->sc_flags &= ~IWX_FLAG_BINDING_ACTIVE;
    }
    
    if (sc->sc_flags & IWX_FLAG_MAC_ACTIVE) {
        err = iwx_mac_ctxt_cmd(sc, in, IWX_FW_CTXT_ACTION_REMOVE, 0);
        if (err) {
            XYLog("%s: could not remove MAC context (error %d)\n",
                  DEVNAME(sc), err);
            return err;
        }
        sc->sc_flags &= ~IWX_FLAG_MAC_ACTIVE;
    }
    
    in->in_ni.ni_chw = IEEE80211_CHAN_WIDTH_20_NOHT;
    in->in_ni.ni_flags &= ~(IEEE80211_NODE_HT |
                            IEEE80211_NODE_QOS |
                            IEEE80211_NODE_HT_SGI20 |
                            IEEE80211_NODE_HT_SGI40 |
                            IEEE80211_NODE_VHT |
                            IEEE80211_NODE_VHT_SGI80 |
                            IEEE80211_NODE_VHT_SGI160 |
                            IEEE80211_NODE_HE);
    /* Match OpenBSD iwx_deauth: remove the PHY entirely so the firmware is
     * left with no PHY context; the next auth adds it fresh. */
    if (sc->sc_flags & IWX_FLAG_PHY_ACTIVE) {
        err = iwx_phy_ctxt_cmd(sc, &sc->sc_phyctxt[0], 1, 1,
                               IWX_FW_CTXT_ACTION_REMOVE, 0);
        if (err) {
            XYLog("%s: could not remove phy context (error %d)\n",
                  DEVNAME(sc), err);
            return err;
        }
        sc->sc_flags &= ~IWX_FLAG_PHY_ACTIVE;
    }

    return 0;
}

int ItlIwx::
iwx_run(struct iwx_softc *sc)
{
    if (sc->sc_use_mld_api)
        return iwx_mld_run(sc);
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    int err;
    int chains = iwx_mimo_enabled(sc) ? 2 : 1;
    
    splassert(IPL_NET);
    
    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        /* Add a MAC context and a sniffing STA. */
        err = iwx_auth(sc);
        if (err)
            return err;
    }
    
    if (in->in_ni.ni_chw == IEEE80211_CHAN_WIDTH_80P80) {
        /* Fallback to 20mhz VHT */
        in->in_ni.ni_chw = IEEE80211_CHAN_WIDTH_20;
    }
    
    /* Configure Rx chains for MIMO. */
    if ((ic->ic_opmode == IEEE80211_M_MONITOR ||
         (in->in_ni.ni_flags & IEEE80211_NODE_HT) ||
         (in->in_ni.ni_flags & IEEE80211_NODE_VHT) ||
         (in->in_ni.ni_flags & IEEE80211_NODE_HE))) {
        err = iwx_phy_ctxt_update(sc, &sc->sc_phyctxt[0],
                                  in->in_ni.ni_chan, chains, chains, 0);
        if (err) {
            XYLog("%s: failed to update PHY\n",
                  DEVNAME(sc));
            return err;
        }
    }
    
    /* We have now been assigned an associd by the AP. */
    err = iwx_mac_ctxt_cmd(sc, in, IWX_FW_CTXT_ACTION_MODIFY, 1);
    if (err) {
        XYLog("%s: failed to update MAC\n", DEVNAME(sc));
        return err;
    }
    
    err = iwx_sf_config(sc, IWX_SF_FULL_ON);
    if (err) {
        XYLog("%s: could not set sf full on (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
    
    err = iwx_allow_mcast(sc);
    if (err) {
        XYLog("%s: could not allow mcast (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
    
    err = iwx_power_update_device(sc);
    if (err) {
        XYLog("%s: could not send power command (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
#ifdef notyet
    /*
     * Disabled for now. Default beacon filter settings
     * prevent net80211 from getting ERP and HT protection
     * updates from beacons.
     */
    err = iwx_enable_beacon_filter(sc, in);
    if (err) {
        XYLog("%s: could not enable beacon filter\n",
              DEVNAME(sc));
        return err;
    }
#endif
    err = iwx_power_mac_update_mode(sc, in);
    if (err) {
        XYLog("%s: could not update MAC power (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
    
    if (!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA)) {
        err = iwx_update_quotas(sc, in, 1);
        if (err) {
            XYLog("%s: could not update quotas (error %d)\n",
                  DEVNAME(sc), err);
            return err;
        }
    }
    
    if (ic->ic_opmode == IEEE80211_M_MONITOR)
        return 0;
    
    /* Start at lowest available bit-rate. Firmware will raise. */
    in->in_ni.ni_txrate = 0;
    in->in_ni.ni_txmcs = 0;

    err = iwx_add_sta_cmd(sc, in, 1);
    if (err) {
        XYLog("%s: could not update sta (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
    
    err = iwx_config_he_sta(sc, &in->in_ni);
    if (err)
        return err;
    err = iwx_rs_init(sc, in, true);
    if (err) {
        XYLog("%s: could not update rate scaling (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
    return 0;
}

int ItlIwx::
iwx_run_stop(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *bss = ic->ic_bss;

    /*
     * A PMF AP ignores a deauth that is not protected, so it keeps this
     * station's MFP state until it times out - and refuses the next handshake
     * while it does. Send the deauth while the station is still programmed;
     * TX_MGMT_ONLY holds data frames back until the transition completes, and
     * ieee80211_newstate() clears it there.
     */
    if (bss != NULL && (ic->ic_flags & IEEE80211_F_RSNON) &&
        (bss->ni_flags & IEEE80211_NODE_MFP)) {
        ic->ic_xflags |= IEEE80211_F_TX_MGMT_ONLY;
        if (IEEE80211_SEND_MGMT(ic, bss, IEEE80211_FC0_SUBTYPE_DEAUTH,
            IEEE80211_REASON_AUTH_LEAVE) != 0)
            ic->ic_xflags &= ~IEEE80211_F_TX_MGMT_ONLY;
    }

    if (sc->sc_use_mld_api)
        return iwx_mld_run_stop(sc);
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    int err, i;
    
    splassert(IPL_NET);
    
    err = iwx_flush_sta(sc, in);
    if (err) {
        XYLog("%s: could not flush Tx path (error %d)\n",
              __FUNCTION__, err);
        return err;
    }
    
    /*
     * Stop Rx BA sessions now. We cannot rely on the BA task
     * for this when moving out of RUN state since it runs in a
     * separate thread.
     * Note that in->in_ni (struct ieee80211_node) already represents
     * our new access point in case we are roaming between APs.
     * This means we cannot rely on struct ieee802111_node to tell
     * us which BA sessions exist.
     */
    for (i = 0; i < nitems(sc->sc_rxba_data); i++) {
        struct iwx_rxba_data *rxba = &sc->sc_rxba_data[i];
        if (rxba->baid == IWX_RX_REORDER_DATA_INVALID_BAID)
            continue;
        err = iwx_sta_rx_agg(sc, ic->ic_bss, rxba->tid, 0, 0, 0, 0);
        if (err)
            return err;
    }
    
    err = iwx_sf_config(sc, IWX_SF_INIT_OFF);
    if (err)
        return err;
    
    err = iwx_disable_beacon_filter(sc);
    if (err) {
        XYLog("%s: could not disable beacon filter (error %d)\n",
              DEVNAME(sc), err);
        return err;
    }
    
    if (!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA)) {
        err = iwx_update_quotas(sc, in, 0);
        if (err) {
            XYLog("%s: could not update quotas (error %d)\n",
                  DEVNAME(sc), err);
            return err;
        }
    }
    
    err = iwx_mac_ctxt_cmd(sc, in, IWX_FW_CTXT_ACTION_MODIFY, 0);
    if (err) {
        XYLog("%s: failed to update MAC\n", DEVNAME(sc));
        return err;
    }
    
    /* Reset Tx chains in case MIMO was enabled. */
    if ((in->in_ni.ni_flags & IEEE80211_NODE_HT) &&
        iwx_mimo_enabled(sc)) {
        err = iwx_phy_ctxt_update(sc, &sc->sc_phyctxt[0],
                                  in->in_ni.ni_chan, 1, 1, 0);
        if (err) {
            XYLog("%s: failed to update PHY\n", DEVNAME(sc));
            return err;
        }
    }
    
    return 0;
}

struct ieee80211_node *ItlIwx::
iwx_node_alloc(struct ieee80211com *ic)
{
    return (struct ieee80211_node *)malloc(sizeof (struct iwx_node), 0, M_NOWAIT | M_ZERO);
}

int ItlIwx::
iwx_set_key(struct ieee80211com *ic, struct ieee80211_node *ni,
            struct ieee80211_key *k)
{
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;

    if (k->k_cipher != IEEE80211_CIPHER_CCMP &&
        !ieee80211_is_bip_cipher(k->k_cipher))
        return ieee80211_set_key(ic, ni, k);

    /*
     * Program the key while net80211 is still in the handshake. Answering
     * EBUSY for a key the device can take is not harmless: 4-way msg3 reacts
     * to EBUSY by skipping the port authorisation for that frame and nothing
     * re-runs this path by itself, so ni_port_valid never gets set and the
     * link never comes up - which is every CCMP network.
     *
     * Only a device that cannot take the key right now is deferred, and that
     * keeps the case this queue was added for: a key that arrives while the
     * device is not configured must not tear the handshake down.
     */
    // Read before the call: a failed BIP install clears the key on its way out.
    bool mgmt_key = ieee80211_is_bip_cipher(k->k_cipher);

    int err = iwx_set_key_hw(ic, ni, k);
    if (err == 0)
        return 0;

    /*
     * net80211 raises TXMGMTPROT/RXMGMTPROT and records ic_igtk_kid from the
     * value this call returns, so a retry that succeeds later has no way to
     * report it. Deferring a group management key therefore leaves the port
     * unauthorised with nothing left to authorise it; let the handshake fail
     * and restart instead.
     */
    if (mgmt_key || (k->k_flags & IEEE80211_KEY_MLO))
        return err;

    if (sc->sc_setkey_nkeys >= nitems(sc->sc_setkey_arg))
        return err;

    struct iwx_setkey_arg *a = &sc->sc_setkey_arg[sc->sc_setkey_cur];
    a->ni = ni;
    a->k = k;
    sc->sc_setkey_cur = (sc->sc_setkey_cur + 1) % nitems(sc->sc_setkey_arg);
    sc->sc_setkey_nkeys++;
    container_of(sc, ItlIwx, com)->iwx_add_task(sc, systq, &sc->sc_setkey_task);
    return EBUSY;
}

int ItlIwx::
iwx_set_key_hw(struct ieee80211com *ic, struct ieee80211_node *ni,
               struct ieee80211_key *k)
{
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    struct iwx_add_sta_key_cmd cmd;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    // TKIP uses the existing net80211 software key and packet processing.
    if (sc->sc_use_mld_api && k->k_cipher == IEEE80211_CIPHER_CCMP)
        return that->iwx_mld_set_key(sc, ni, k, 0);
    if (sc->sc_use_mld_api && ieee80211_is_bip_cipher(k->k_cipher) &&
        (k->k_flags & (IEEE80211_KEY_IGTK | IEEE80211_KEY_BIGTK))) {
        int err = 0;
        if (k->k_cipher == IEEE80211_CIPHER_BIP &&
            (k->k_flags & IEEE80211_KEY_IGTK)) {
            err = ieee80211_set_key(ic, ni, k);
            if (err)
                return err;
        }
        err = that->iwx_mld_set_key(sc, ni, k, 0);
        /*
         * Leave the slot empty for every BIP cipher, not just BIP-CMAC: a
         * half-populated slot still reads as "the same key" to
         * ieee80211_must_update_group_key() and the next message 3 would skip
         * the install instead of retrying it.
         */
        if (err)
            ieee80211_delete_key(ic, ni, k);
        return err;
    }

    if (k->k_cipher != IEEE80211_CIPHER_CCMP) {
        /* Fallback to software crypto for other ciphers. */
        return (ieee80211_set_key(ic, ni, k));
    }
    
    memset(&cmd, 0, sizeof(cmd));
    
    cmd.common.key_flags = htole16(IWX_STA_KEY_FLG_CCM |
                                   IWX_STA_KEY_FLG_WEP_KEY_MAP |
                                   ((k->k_id << IWX_STA_KEY_FLG_KEYID_POS) &
                                    IWX_STA_KEY_FLG_KEYID_MSK));
    if (k->k_flags & IEEE80211_KEY_GROUP) {
        cmd.common.key_offset = 1;
        cmd.common.key_flags |= htole16(IWX_STA_KEY_MULTICAST);
    } else
        cmd.common.key_offset = 0;
    
    memcpy(cmd.common.key, k->k_key, MIN(sizeof(cmd.common.key), k->k_len));
    cmd.common.sta_id = IWX_STATION_ID;
    
    cmd.transmit_seq_cnt = htole64(k->k_tsc);
    
    return that->iwx_send_cmd_pdu(sc, IWX_ADD_STA_KEY, IWX_CMD_ASYNC,
                            sizeof(cmd), &cmd);
}

static void
iwx_setkey_queue_reset(struct iwx_softc *sc)
{
    task_del(systq, &sc->sc_setkey_task);
    memset(sc->sc_setkey_arg, 0, sizeof(sc->sc_setkey_arg));
    sc->sc_setkey_cur = sc->sc_setkey_tail = sc->sc_setkey_nkeys = 0;
    sc->sc_setkey_epoch++;
}

void ItlIwx::
iwx_setkey_task(void *arg)
{
    struct iwx_softc *sc = (struct iwx_softc *)arg;
    ItlIwx *that = container_of(sc, ItlIwx, com);

    if (!that->getMainWorkLoop()->inGate()) {
        that->getMainCommandGate()->runAction(
            [](OSObject *, void *a, void *, void *, void *) -> IOReturn {
                iwx_setkey_task(a);
                return kIOReturnSuccess;
            }, arg);
        return;
    }

    /*
     * The firmware call below sleeps with the gate released, so a state
     * change can run iwx_setkey_queue_reset() underneath us and empty the
     * queue. If the epoch moved, this entry no longer exists: touching the
     * cursor or the counter would underflow them and hand the next iteration
     * a zeroed slot.
     */
    unsigned epoch = sc->sc_setkey_epoch;
    int err = 0, s = splnet();
    while (sc->sc_setkey_nkeys > 0) {
        if (err || (sc->sc_flags & IWX_FLAG_SHUTDOWN))
            break;
        struct iwx_setkey_arg *a = &sc->sc_setkey_arg[sc->sc_setkey_tail];
        err = that->iwx_set_key_hw(&sc->sc_ic, a->ni, a->k);
        if (epoch != sc->sc_setkey_epoch)
            break;
        a->ni = nullptr;
        a->k = nullptr;
        sc->sc_setkey_tail = (sc->sc_setkey_tail + 1) % nitems(sc->sc_setkey_arg);
        sc->sc_setkey_nkeys--;
    }
    splx(s);
}

void ItlIwx::
iwx_delete_key(struct ieee80211com *ic, struct ieee80211_node *ni,
               struct ieee80211_key *k)
{
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_softc;
    struct iwx_add_sta_key_cmd cmd;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    if (sc->sc_use_mld_api && k->k_cipher == IEEE80211_CIPHER_CCMP) {
        int err = that->iwx_mld_set_key(sc, ni, k, 1);
        if (err)
            XYLog("MLD key removal failed: %d\n", err);
        ieee80211_delete_key(ic, ni, k);
        return;
    }
    if (sc->sc_use_mld_api && ieee80211_is_bip_cipher(k->k_cipher) &&
        (k->k_flags & (IEEE80211_KEY_IGTK | IEEE80211_KEY_BIGTK))) {
        int err = that->iwx_mld_set_key(sc, ni, k, 1);
        if (err)
            XYLog("MLD management key removal failed: %d\n", err);
        ieee80211_delete_key(ic, ni, k);
        return;
    }

    if (k->k_cipher != IEEE80211_CIPHER_CCMP) {
        /* Fallback to software crypto for other ciphers. */
        ieee80211_delete_key(ic, ni, k);
        return;
    }
    
    memset(&cmd, 0, sizeof(cmd));
    
    cmd.common.key_flags = htole16(IWX_STA_KEY_NOT_VALID |
                                   IWX_STA_KEY_FLG_NO_ENC | IWX_STA_KEY_FLG_WEP_KEY_MAP |
                                   ((k->k_id << IWX_STA_KEY_FLG_KEYID_POS) &
                                    IWX_STA_KEY_FLG_KEYID_MSK));
    memcpy(cmd.common.key, k->k_key, MIN(sizeof(cmd.common.key), k->k_len));
    if (k->k_flags & IEEE80211_KEY_GROUP)
        cmd.common.key_offset = 1;
    else
        cmd.common.key_offset = 0;
    cmd.common.sta_id = IWX_STATION_ID;
    
    that->iwx_send_cmd_pdu(sc, IWX_ADD_STA_KEY, IWX_CMD_ASYNC, sizeof(cmd), &cmd);
    ieee80211_delete_key(ic, ni, k);
}

int ItlIwx::
iwx_media_change(struct _ifnet *ifp)
{
    struct iwx_softc *sc = (struct iwx_softc *)ifp->if_softc;
    struct ieee80211com *ic = &sc->sc_ic;
    uint8_t rate, ridx;
    int err;
    
    err = ieee80211_media_change(ifp);
    if (err != ENETRESET)
        return err;
    
    if (ic->ic_fixed_mcs != -1)
        sc->sc_fixed_ridx = iwx_mcs2ridx[ic->ic_fixed_mcs];
    else if (ic->ic_fixed_rate != -1) {
        rate = ic->ic_sup_rates[ic->ic_curmode].
        rs_rates[ic->ic_fixed_rate] & IEEE80211_RATE_VAL;
        /* Map 802.11 rate to HW rate index. */
        for (ridx = 0; ridx <= IWX_RIDX_MAX; ridx++)
            if (iwx_rates[ridx].rate == rate)
                break;
        sc->sc_fixed_ridx = ridx;
    }
    
    if ((ifp->if_flags & (IFF_UP | IFF_RUNNING)) ==
        (IFF_UP | IFF_RUNNING)) {
        iwx_stop(ifp);
        err = iwx_init(ifp);
    }
    return err;
}

void ItlIwx::
iwx_newstate_task(void *psc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_softc *sc = (struct iwx_softc *)psc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    if (!that->getMainWorkLoop()->inGate()) {
        that->getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *, void *, void *) -> IOReturn {
                iwx_newstate_task(arg0);
                return kIOReturnSuccess;
            }, psc);
        return;
    }
    struct ieee80211com *ic = &sc->sc_ic;
    enum ieee80211_state nstate = sc->ns_nstate;
    enum ieee80211_state ostate = ic->ic_state;
    int generation = sc->sc_generation;
    int arg = sc->ns_arg;
    int err = 0, s = splnet();
#ifdef AIRPORT_WCL
    iwx_publish_diagnostics(sc);
#endif
    
    XYLog("%s sc->sc_flags & IWX_FLAG_SHUTDOWN %s\n", __FUNCTION__, sc->sc_flags & IWX_FLAG_SHUTDOWN ? "true" : "false");
    if (sc->sc_flags & IWX_FLAG_SHUTDOWN) {
        /* iwx_stop() is waiting for us. */
        //        refcnt_rele_wake(&sc->task_refs);
        splx(s);
        return;
    }
    
    if (ostate == IEEE80211_S_SCAN) {
        if (nstate == ostate) {
            if (sc->sc_flags & IWX_FLAG_SCANNING) {
#ifdef AIRPORT_WCL
                if (ic->ic_wcl_scan_requested && !sc->sc_scan_active &&
                    !sc->sc_scan_batch_sent) {
                    splx(s);
                    return;
                }
                if ((ic->ic_wcl_join_requested && !ic->ic_wcl_scan_requested &&
                     !sc->sc_scan_wcl_join) ||
                    (ic->ic_wcl_scan_requested &&
                     (!sc->sc_scan_wcl_owned || ic->ic_wcl_scan_restart))) {
                    err = that->iwx_scan_abort(sc);
                    if (err)
                        goto out;
                } else
#endif
                {
                    //                refcnt_rele_wake(&sc->task_refs);
                    splx(s);
                    return;
                }
            }
        }
    }
    
    if (nstate <= ostate) {
        switch (ostate) {
            case IEEE80211_S_RUN:
                if (sc->sc_use_mld_api &&
                    (sc->sc_flags & IWX_FLAG_BGSCAN)) {
                    err = that->iwx_scan_abort(sc);
                    if (err)
                        goto out;
                }
                err = that->iwx_run_stop(sc);
                if (err)
                    goto out;
                /* FALLTHROUGH */
            case IEEE80211_S_ASSOC:
            case IEEE80211_S_AUTH:
                if (nstate <= IEEE80211_S_AUTH) {
                    err = that->iwx_deauth(sc);
                    if (err)
                        goto out;
                }
                /* FALLTHROUGH */
            case IEEE80211_S_SCAN:
            case IEEE80211_S_INIT:
                break;
        }
        
        /* Die now if iwx_stop() was called while we were sleeping. */
        if (generation != sc->sc_generation || (sc->sc_flags & IWX_FLAG_SHUTDOWN)) {
            //            refcnt_rele_wake(&sc->task_refs);
            splx(s);
            return;
        }

        if (nstate != sc->ns_nstate || arg != sc->ns_arg) {
            that->iwx_del_task(sc, sc->sc_nswq, &sc->newstate_task);
            nstate = sc->ns_nstate;
            arg = sc->ns_arg;
        }
    }
    
    switch (nstate) {
        case IEEE80211_S_INIT:
            break;
            
        case IEEE80211_S_SCAN:
            err = that->iwx_scan(sc);
            if (err)
                break;
            //        refcnt_rele_wake(&sc->task_refs);
            splx(s);
            return;
            
        case IEEE80211_S_AUTH:
            err = that->iwx_auth(sc);
            break;
            
        case IEEE80211_S_ASSOC:
            err = that->iwx_rs_init(sc, (iwx_node *)ic->ic_bss, false);
            if (err) {
                XYLog("%s: could not init rate scaling (error %d)\n",
                      DEVNAME(sc), err);
                goto out;
            }
            break;
            
        case IEEE80211_S_RUN:
            err = that->iwx_run(sc);
            break;
    }
    
out:
    if (generation == sc->sc_generation && (sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0) {
        if (err) {
#ifdef AIRPORT_WCL
            iwx_record_diagnostic(sc, "state-error", __FUNCTION__, __LINE__, err, 0, ostate, nstate);
            iwx_publish_diagnostics(sc);
#endif
            /* A scan refused before LAR settled is a deferral, not a fault:
             * restarting the firmware here is exactly what upstream's gate
             * exists to avoid. The flag stays set so the request can be issued
             * once the domain arrives; clearing it here dropped the scan. */
            if (!sc->sc_scan_lar_deferred)
                iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
        }
        else if (nstate == sc->ns_nstate && arg == sc->ns_arg)
            sc->sc_newstate(ic, nstate, arg);
    }
    //    refcnt_rele_wake(&sc->task_refs);
    splx(s);
}

int ItlIwx::
iwx_newstate(struct ieee80211com *ic, enum ieee80211_state nstate, int arg)
{
    struct _ifnet *ifp = IC2IFP(ic);
    struct iwx_softc *sc = (struct iwx_softc *)ifp->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    struct ieee80211_node *ni = ic->ic_bss;
    
    /*
     * Prevent attemps to transition towards the same state, unless
     * we are scanning in which case a SCAN -> SCAN transition
     * triggers another scan iteration. And AUTH -> AUTH is needed
     * to support band-steering.
     */
    if (sc->ns_nstate == nstate && nstate != IEEE80211_S_SCAN &&
        nstate != IEEE80211_S_AUTH)
        return 0;
    
    if (ic->ic_state == IEEE80211_S_RUN) {
        if (nstate == IEEE80211_S_SCAN) {
            /*
             * During RUN->SCAN we don't call sc_newstate() so
             * we must stop A-MPDU Tx ourselves in this case.
             */
            ieee80211_stop_ampdu_tx(ic, ni, -1);
            ieee80211_ba_del(ni);
        }
        that->iwx_del_task(sc, systq, &sc->ba_task);
        that->iwx_del_task(sc, systq, &sc->mac_ctxt_task);
        that->iwx_del_task(sc, systq, &sc->chan_ctxt_task);
        iwx_setkey_queue_reset(sc);
    }
    
    sc->ns_nstate = nstate;
    sc->ns_arg = arg;
    
    that->iwx_add_task(sc, sc->sc_nswq, &sc->newstate_task);
    
    return 0;
}

void ItlIwx::
iwx_sae_join_task(void *psc)
{
    struct iwx_softc *sc = static_cast<struct iwx_softc *>(psc);
    ItlIwx *that = container_of(sc, ItlIwx, com);
    struct SaeJoinWork {
        struct ieee80211_node *node;
        uint8_t bssid[IEEE80211_ADDR_LEN];
#ifdef IEEE80211_SAE_HNP_COMPAT
        uint8_t password[63];
#endif
        uint8_t pt[64];
        uint8_t ownaddr[IEEE80211_ADDR_LEN];
        struct ieee80211_sae_auth auth;
        bool auth_valid;
        uint8_t pwe[64];
#ifdef IEEE80211_SAE_HNP_COMPAT
        size_t password_len;
#endif
        uint32_t request_generation;
        uint32_t device_generation;
        uint32_t scan_generation;
        uint32_t password_generation;
        int expected_state;
        int force_reauth;
        int error;
        bool h2e;
        bool pt_valid;
        bool current;
    } work = {};
    work.error = -1;

    IOReturn result = that->getMainCommandGate()->runAction(
        [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
            ItlIwx *self = static_cast<ItlIwx *>(arg0);
            struct iwx_softc *softc = &self->com;
            struct ieee80211com *controller = &softc->sc_ic;
            auto *w = static_cast<SaeJoinWork *>(arg1);
            int s = splnet();
            if (!softc->sc_sae_join_pending) {
                splx(s);
                return kIOReturnNotReady;
            }
            softc->sc_sae_join_pending = 0;
            w->request_generation = softc->sc_sae_join_generation;
            w->device_generation = softc->sc_sae_join_device_generation;
            w->scan_generation = softc->sc_sae_join_scan_generation;
            w->password_generation = softc->sc_sae_join_password_generation;
            w->expected_state = softc->sc_sae_join_state;
            w->force_reauth = softc->sc_sae_join_force_reauth;
            memcpy(w->bssid, softc->sc_sae_join_bssid, sizeof(w->bssid));
            w->current = !(softc->sc_flags & IWX_FLAG_SHUTDOWN) &&
                softc->sc_generation == w->device_generation &&
                softc->sc_scan_generation == w->scan_generation &&
                controller->ic_sae_generation == w->password_generation &&
                controller->ic_state == w->expected_state &&
                (controller->ic_if.if_flags & IFF_RUNNING) != 0;
            if (w->current) {
                w->node = ieee80211_find_node(controller, w->bssid);
                if (w->node != nullptr) {
                    w->node = ieee80211_ref_node(w->node);
                    w->h2e = (w->node->ni_rsnxecaps &
                        IEEE80211_RSNXECAP_H2E) != 0;
                    memcpy(w->ownaddr, controller->ic_myaddr,
                        sizeof(w->ownaddr));
                    w->auth_valid = ieee80211_sae_select_auth(controller,
                        w->node, &w->auth) == 0;
                    if (w->h2e && controller->ic_sae_pt_valid) {
                        memcpy(w->pt, controller->ic_sae_pt,
                            sizeof(w->pt));
                        w->pt_valid = true;
#ifdef IEEE80211_SAE_HNP_COMPAT
                    } else if (w->node->ni_chan != nullptr &&
                        ieee80211_sae_hnp_compat_allowed(w->h2e,
                            w->node->ni_chan->ic_freq)) {
                        w->password_len = controller->ic_sae_password_len;
                        if (w->password_len <= sizeof(w->password))
                            memcpy(w->password, controller->ic_sae_password,
                                w->password_len);
                        else
                            w->password_len = 0;
#endif
                    }
                }
            }
            splx(s);
            return kIOReturnSuccess;
        }, that, &work);
    if (result == kIOReturnSuccess && work.current && work.node != nullptr && work.auth_valid) {
        if (work.h2e && work.pt_valid)
            work.error = ieee80211_sae_derive_password_elem(work.pwe,
                work.pt, work.auth.ownaddr, work.auth.peeraddr);
#ifdef IEEE80211_SAE_HNP_COMPAT
        else if (!work.h2e && work.password_len != 0 &&
            work.node->ni_chan != nullptr &&
            ieee80211_sae_hnp_compat_allowed(work.h2e,
                work.node->ni_chan->ic_freq))
            work.error = ieee80211_sae_derive_password_elem_hnp(work.pwe,
                work.password, work.password_len, work.auth.ownaddr, work.auth.peeraddr);
        explicit_bzero(work.password, sizeof(work.password));
        work.password_len = 0;
#endif
    }

    if (result == kIOReturnSuccess) {
        that->getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
                ItlIwx *self = static_cast<ItlIwx *>(arg0);
                struct iwx_softc *softc = &self->com;
                struct ieee80211com *controller = &softc->sc_ic;
                auto *w = static_cast<SaeJoinWork *>(arg1);
                int s = splnet();
                struct ieee80211_sae_auth auth;
                bool auth_current = w->auth_valid && w->node != nullptr &&
                    ieee80211_sae_select_auth(controller, w->node, &auth) == 0 &&
                    memcmp(&auth, &w->auth, sizeof(auth)) == 0;
                bool current = w->current && auth_current &&
                    !(softc->sc_flags & IWX_FLAG_SHUTDOWN) &&
                    softc->sc_generation == w->device_generation &&
                    softc->sc_scan_generation == w->scan_generation &&
                    softc->sc_sae_join_generation == w->request_generation &&
                    controller->ic_sae_generation == w->password_generation &&
                    controller->ic_state == w->expected_state &&
                    ieee80211_find_node(controller, w->bssid) == w->node &&
                    w->node != nullptr &&
                    (((w->node->ni_rsnxecaps & IEEE80211_RSNXECAP_H2E) != 0) ==
                        w->h2e) &&
                    memcmp(controller->ic_myaddr, w->ownaddr,
                        sizeof(w->ownaddr)) == 0;
                if (current && w->error == 0) {
                    memcpy(controller->ic_sae_pwe, w->pwe,
                        sizeof(controller->ic_sae_pwe));
                    controller->ic_sae_auth = w->auth;
                    controller->ic_sae_pwe_valid = 1;
                    controller->ic_xflags |= IEEE80211_F_SAE_PWE;
                    controller->ic_sae_defer_active = 1;
                    ieee80211_node_join_bss(controller, w->node,
                        w->force_reauth);
                    controller->ic_sae_defer_active = 0;
                } else if (current) {
                    explicit_bzero(controller->ic_sae_pwe,
                        sizeof(controller->ic_sae_pwe));
                    controller->ic_sae_pwe_valid = 0;
                    controller->ic_xflags &= ~IEEE80211_F_SAE_PWE;
                    ieee80211_new_state(controller, IEEE80211_S_SCAN, -1);
                } else if (softc->sc_sae_join_generation == w->request_generation &&
                    !(softc->sc_flags & IWX_FLAG_SHUTDOWN) &&
                    controller->ic_state == w->expected_state &&
                    (controller->ic_if.if_flags & IFF_UP)) {
                    /*
                     * Still the newest request and the state machine is where we
                     * left it, so nothing else will ever issue this join. The
                     * usual cause is the private address rotating while the
                     * element was being derived; start over from the scan so it
                     * is derived again for the address that is current now.
                     */
                    ieee80211_new_state(controller, IEEE80211_S_SCAN, -1);
                }
                splx(s);
                return kIOReturnSuccess;
            }, that, &work);
    }

    if (work.node != nullptr)
        ieee80211_unref_node(&work.node);
    explicit_bzero(&work, sizeof(work));
}

int ItlIwx::
iwx_defer_sae_join(struct ieee80211com *ic, const uint8_t *bssid,
    int force_reauth)
{
    struct iwx_softc *sc = (struct iwx_softc *)ic->ic_if.if_softc;
    int s;

    if (sc == nullptr || bssid == nullptr || sc->sc_nswq == nullptr)
        return EINVAL;
    s = splnet();
    if (sc->sc_flags & IWX_FLAG_SHUTDOWN) {
        splx(s);
        return EBUSY;
    }
    memcpy(sc->sc_sae_join_bssid, bssid, sizeof(sc->sc_sae_join_bssid));
    ++sc->sc_sae_join_generation;
    sc->sc_sae_join_device_generation = sc->sc_generation;
    sc->sc_sae_join_scan_generation = sc->sc_scan_generation;
    sc->sc_sae_join_password_generation = ic->ic_sae_generation;
    sc->sc_sae_join_state = ic->ic_state;
    sc->sc_sae_join_force_reauth = force_reauth;
    sc->sc_sae_join_pending = 1;
    task_add(sc->sc_nswq, &sc->sc_sae_join_task);
    splx(s);
    return 0;
}

void ItlIwx::
iwx_scan_task(void *psc)
{
    struct iwx_softc *sc = (struct iwx_softc *)psc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    if (!that->getMainWorkLoop()->inGate()) {
        that->getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *, void *, void *) -> IOReturn {
                iwx_scan_task(arg0);
                return kIOReturnSuccess;
            }, psc);
        return;
    }

#ifdef AIRPORT_WCL
    struct ieee80211com *ic = &sc->sc_ic;
#endif
    int scanGeneration = sc->sc_scan_task_generation;
    int deviceGeneration = sc->sc_scan_task_device_generation;
    int err;
    int s = splnet();
    if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) || !sc->sc_scan_active ||
        sc->sc_scan_batch_pending ||
        scanGeneration != sc->sc_scan_generation ||
        deviceGeneration != sc->sc_generation ||
        !(sc->sc_flags & (IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN)))
        goto out;

#ifdef AIRPORT_WCL
    if (sc->sc_scan_wcl_owned &&
        (sc->sc_scan_wcl_join ? !ic->ic_wcl_join_requested :
                                !ic->ic_wcl_scan_requested)) {
        that->iwx_scan_abort(sc);
        goto out;
    }
#endif

    err = that->iwx_umac_scan_v17(sc, sc->sc_scan_bgscan);
    if (!err && !sc->sc_scan_batch_sent) {
        that->iwx_endscan(sc, IWX_SCAN_OFFLOAD_COMPLETED, false);
    } else if (err) {
#ifdef AIRPORT_WCL
        iwx_record_diagnostic(sc, "scan-batch-error", __FUNCTION__, __LINE__,
                              err, 0, sc->sc_scan_batch);
        iwx_publish_diagnostics(sc);
#endif
        iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
    }

out:
    splx(s);
}

void ItlIwx::
iwx_endscan(struct iwx_softc *sc, uint8_t status, bool allowContinuation)
{
    struct ieee80211com *ic = &sc->sc_ic;
    
    if ((sc->sc_flags & (IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN)) == 0)
        return;

    
    if (sc->sc_scan_active && sc->sc_scan_batch_pending) {
        sc->sc_scan_batch_pending = 0;
        bool wclRequestActive = true;
#ifdef AIRPORT_WCL
        wclRequestActive = !sc->sc_scan_wcl_owned ||
            (sc->sc_scan_wcl_join ? ic->ic_wcl_join_requested :
                                    ic->ic_wcl_scan_requested);
#endif
        if (allowContinuation && status == IWX_SCAN_OFFLOAD_COMPLETED &&
            sc->sc_scan_next_channel <= IEEE80211_CHAN_MAX &&
            !(sc->sc_flags & IWX_FLAG_SCAN_ABORTING) && wclRequestActive) {
            sc->sc_scan_task_generation = sc->sc_scan_generation;
            sc->sc_scan_task_device_generation = sc->sc_generation;
            iwx_add_task(sc, sc->sc_nswq, &sc->sc_scan_task);
            return;
        }
    }

    bool scan_aborting = sc->sc_flags & IWX_FLAG_SCAN_ABORTING;
    if (sc->sc_scan_active && status != IWX_SCAN_OFFLOAD_COMPLETED)
        scan_aborting = true;
    if (sc->sc_scan_active) {
        iwx_del_task(sc, sc->sc_nswq, &sc->sc_scan_task);
        iwx_scan_state_reset(sc);
    }
    sc->sc_flags &= ~(IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN);
    getMainCommandGate()->commandWakeup(&sc->sc_flags);
    const bool mlo_scan = sc->sc_scan_mlo;
    sc->sc_scan_mlo = 0;
    if (scan_aborting) {
        ic->ic_flags &= ~(IEEE80211_F_BGSCAN |
                          IEEE80211_F_DISABLE_BG_AUTO_CONNECT);
        return;
    }
    ieee80211_end_scan(&ic->ic_if);
    if (mlo_scan)
        iwx_mld_mlo_scan_done(sc);
}


/*
 * Aging and idle timeouts for the different possible scenarios
 * in default configuration
 */
static const uint32_t
iwx_sf_full_timeout_def[IWX_SF_NUM_SCENARIO][IWX_SF_NUM_TIMEOUT_TYPES] = {
    {
        htole32(IWX_SF_SINGLE_UNICAST_AGING_TIMER_DEF),
        htole32(IWX_SF_SINGLE_UNICAST_IDLE_TIMER_DEF)
    },
    {
        htole32(IWX_SF_AGG_UNICAST_AGING_TIMER_DEF),
        htole32(IWX_SF_AGG_UNICAST_IDLE_TIMER_DEF)
    },
    {
        htole32(IWX_SF_MCAST_AGING_TIMER_DEF),
        htole32(IWX_SF_MCAST_IDLE_TIMER_DEF)
    },
    {
        htole32(IWX_SF_BA_AGING_TIMER_DEF),
        htole32(IWX_SF_BA_IDLE_TIMER_DEF)
    },
    {
        htole32(IWX_SF_TX_RE_AGING_TIMER_DEF),
        htole32(IWX_SF_TX_RE_IDLE_TIMER_DEF)
    },
};

/*
 * Aging and idle timeouts for the different possible scenarios
 * in single BSS MAC configuration.
 */
static const uint32_t
iwx_sf_full_timeout[IWX_SF_NUM_SCENARIO][IWX_SF_NUM_TIMEOUT_TYPES] = {
    {
        htole32(IWX_SF_SINGLE_UNICAST_AGING_TIMER),
        htole32(IWX_SF_SINGLE_UNICAST_IDLE_TIMER)
    },
    {
        htole32(IWX_SF_AGG_UNICAST_AGING_TIMER),
        htole32(IWX_SF_AGG_UNICAST_IDLE_TIMER)
    },
    {
        htole32(IWX_SF_MCAST_AGING_TIMER),
        htole32(IWX_SF_MCAST_IDLE_TIMER)
    },
    {
        htole32(IWX_SF_BA_AGING_TIMER),
        htole32(IWX_SF_BA_IDLE_TIMER)
    },
    {
        htole32(IWX_SF_TX_RE_AGING_TIMER),
        htole32(IWX_SF_TX_RE_IDLE_TIMER)
    },
};

void ItlIwx::
iwx_fill_sf_command(struct iwx_softc *sc, struct iwx_sf_cfg_cmd *sf_cmd,
                    struct ieee80211_node *ni)
{
    int i, j, watermark;
    
    sf_cmd->watermark[IWX_SF_LONG_DELAY_ON] = htole32(IWX_SF_W_MARK_SCAN);
    
    /*
     * If we are in association flow - check antenna configuration
     * capabilities of the AP station, and choose the watermark accordingly.
     */
    if (ni) {
        if (ni->ni_flags & IEEE80211_NODE_HT || ni->ni_flags & IEEE80211_NODE_VHT || ni->ni_flags & IEEE80211_NODE_HE) {
            if (ni->ni_rxmcs[1] != 0)
                watermark = IWX_SF_W_MARK_MIMO2;
            else
                watermark = IWX_SF_W_MARK_SISO;
        } else {
            watermark = IWX_SF_W_MARK_LEGACY;
        }
        /* default watermark value for unassociated mode. */
    } else {
        watermark = IWX_SF_W_MARK_MIMO2;
    }
    sf_cmd->watermark[IWX_SF_FULL_ON] = htole32(watermark);
    
    for (i = 0; i < IWX_SF_NUM_SCENARIO; i++) {
        for (j = 0; j < IWX_SF_NUM_TIMEOUT_TYPES; j++) {
            sf_cmd->long_delay_timeouts[i][j] =
            htole32(IWX_SF_LONG_DELAY_AGING_TIMER);
        }
    }
    
    if (ni) {
        memcpy(sf_cmd->full_on_timeouts, iwx_sf_full_timeout,
               sizeof(iwx_sf_full_timeout));
    } else {
        memcpy(sf_cmd->full_on_timeouts, iwx_sf_full_timeout_def,
               sizeof(iwx_sf_full_timeout_def));
    }
    
}

int ItlIwx::
iwx_sf_config(struct iwx_softc *sc, int new_state)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_sf_cfg_cmd sf_cmd = {
        .state = htole32(new_state),
    };
    int err = 0;
    
    switch (new_state) {
        case IWX_SF_UNINIT:
        case IWX_SF_INIT_OFF:
            iwx_fill_sf_command(sc, &sf_cmd, NULL);
            break;
        case IWX_SF_FULL_ON:
            iwx_fill_sf_command(sc, &sf_cmd, ic->ic_bss);
            break;
        default:
            return EINVAL;
    }
    
    err = iwx_send_cmd_pdu(sc, IWX_REPLY_SF_CFG_CMD, IWX_CMD_ASYNC,
                           sizeof(sf_cmd), &sf_cmd);
    return err;
}

int ItlIwx::
iwx_send_bt_init_conf(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_bt_coex_cmd bt_cmd;
    
    bt_cmd.mode = htole32(IWX_BT_COEX_WIFI);
    bt_cmd.enabled_modules = 0;
    
    return iwx_send_cmd_pdu(sc, IWX_BT_CONFIG, 0, sizeof(bt_cmd),
                            &bt_cmd);
}

int ItlIwx::
iwx_send_soc_conf(struct iwx_softc *sc)
{
   struct iwx_soc_configuration_cmd cmd;
   int err;
   uint32_t cmd_id, flags = 0;

   memset(&cmd, 0, sizeof(cmd));

   /*
    * In VER_1 of this command, the discrete value is considered
    * an integer; In VER_2, it's a bitmask.  Since we have only 2
    * values in VER_1, this is backwards-compatible with VER_2,
    * as long as we don't set any other flag bits.
    */
   if (!sc->sc_integrated) { /* VER_1 */
       flags = IWX_SOC_CONFIG_CMD_FLAGS_DISCRETE;
   } else { /* VER_2 */
       uint8_t scan_cmd_ver;
       if (sc->sc_ltr_delay != IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE)
           flags |= (sc->sc_ltr_delay &
               IWX_SOC_FLAGS_LTR_APPLY_DELAY_MASK);
       scan_cmd_ver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP,
           IWX_SCAN_REQ_UMAC);
       if (scan_cmd_ver != IWX_FW_CMD_VER_UNKNOWN &&
           scan_cmd_ver >= 2 && sc->sc_low_latency_xtal)
           flags |= IWX_SOC_CONFIG_CMD_FLAGS_LOW_LATENCY;
   }
   cmd.flags = htole32(flags);

   cmd.latency = htole32(sc->sc_xtal_latency);

   cmd_id = iwx_cmd_id(IWX_SOC_CONFIGURATION_CMD, IWX_SYSTEM_GROUP, 0);
   err = iwx_send_cmd_pdu(sc, cmd_id, 0, sizeof(cmd), &cmd);
   if (err)
       XYLog("%s: failed to set soc latency: %d\n", DEVNAME(sc), err);
   return err;
}

struct iwx_mcc_response_view {
    uint32_t status;
    uint16_t mcc;
    uint32_t cap;
    uint16_t time;
    uint16_t geo_info;
    uint8_t source_id;
    uint32_t n_channels;
    const uint32_t *channels;
    bool header_valid;
};

static uint8_t
iwx_mcc_response_version_for_parse(uint8_t response_version)
{
    return response_version == IWX_FW_CMD_VER_UNKNOWN ? 0 : response_version;
}

static int
iwx_parse_mcc_update_response(const struct iwx_rx_packet *pkt,
                              uint8_t response_version, bool v4_supported,
                              struct iwx_mcc_response_view *view)
{
    size_t payload_len;

    if (!pkt || !view)
        return EIO;

    payload_len = iwx_rx_packet_payload_len(pkt);
    if (response_version >= 8) {
        const struct iwx_mcc_update_resp_v8 *resp;
        size_t channels_len;

        if (payload_len < sizeof(*resp))
            return EIO;
        resp = (const struct iwx_mcc_update_resp_v8 *)pkt->data;
        view->header_valid = true;
        view->status = le32toh(resp->status);
        view->mcc = le16toh(resp->mcc);
        view->cap = le32toh(resp->cap);
        view->time = le16toh(resp->time);
        view->geo_info = le16toh(resp->geo_info);
        view->source_id = resp->source_id;
        view->n_channels = le32toh(resp->n_channels);
        channels_len = payload_len - sizeof(*resp);
        if (view->status == IWX_MCC_RESP_ILLEGAL) {
            view->n_channels = 0;
            view->channels = NULL;
            return 0;
        }
        if (view->n_channels > channels_len / sizeof(resp->channels[0]) ||
            channels_len != (size_t)view->n_channels * sizeof(resp->channels[0]))
            return EIO;

        view->channels = resp->channels;
        return 0;
    }

    if (v4_supported) {
        const struct iwx_mcc_update_resp *resp;
        size_t channels_len;

        if (payload_len < sizeof(*resp))
            return EIO;
        resp = (const struct iwx_mcc_update_resp *)pkt->data;
        view->header_valid = true;
        view->status = le32toh(resp->status);
        view->mcc = le16toh(resp->mcc);
        view->cap = le16toh(resp->cap);
        view->time = le16toh(resp->time);
        view->geo_info = le16toh(resp->geo_info);
        view->source_id = resp->source_id;
        view->n_channels = le32toh(resp->n_channels);
        channels_len = payload_len - sizeof(*resp);
        if (view->status == IWX_MCC_RESP_ILLEGAL) {
            view->n_channels = 0;
            view->channels = NULL;
            return 0;
        }
        if (view->n_channels > channels_len / sizeof(resp->channels[0]) ||
            channels_len != (size_t)view->n_channels * sizeof(resp->channels[0]))
            return EIO;

        view->channels = resp->channels;
        return 0;
    }

    {
        const struct iwx_mcc_update_resp_v3 *resp;
        size_t channels_len;

        if (payload_len < sizeof(*resp))
            return EIO;
        resp = (const struct iwx_mcc_update_resp_v3 *)pkt->data;
        view->header_valid = true;
        view->status = le32toh(resp->status);
        view->mcc = le16toh(resp->mcc);
        view->cap = resp->cap;
        view->time = le16toh(resp->time);
        view->geo_info = le16toh(resp->geo_info);
        view->source_id = resp->source_id;
        view->n_channels = le32toh(resp->n_channels);
        channels_len = payload_len - sizeof(*resp);
        if (view->status == IWX_MCC_RESP_ILLEGAL) {
            view->n_channels = 0;
            view->channels = NULL;
            return 0;
        }
        if (view->n_channels > channels_len / sizeof(resp->channels[0]) ||
            channels_len != (size_t)view->n_channels * sizeof(resp->channels[0]))
            return EIO;

        view->channels = resp->channels;
    }
    return 0;
}

static bool
iwx_mcc_profile_changed(uint32_t status)
{
    return status == IWX_MCC_RESP_NEW_CHAN_PROFILE ||
        status == IWX_MCC_RESP_ILLEGAL;
}

static bool
iwx_mcc_profile_needs_apply(uint32_t status, bool profileSynced)
{
    return !profileSynced || status == IWX_MCC_RESP_NEW_CHAN_PROFILE;
}

static int
iwx_apply_mcc_update_response(const struct iwx_rx_packet *pkt,
                              uint8_t response_version, bool v4_supported,
                              struct iwx_mcc_response_view *view)
{
    int err = iwx_parse_mcc_update_response(pkt, response_version,
                                             v4_supported, view);
    if (err)
        return err;
    if (view->status == IWX_MCC_RESP_ILLEGAL) {
        view->mcc = 0x3030;
        view->cap = 0;
        view->time = 0;
        view->geo_info = 0;
        view->source_id = 0;
        view->n_channels = 0;
        view->channels = NULL;
        view->header_valid = false;
        return 0;
    }
    if (!view->n_channels || view->n_channels > IWX_NUM_CHANNELS)
        return EIO;
    bool hasValidChannel = false;
    for (uint32_t i = 0; i < view->n_channels; ++i)
        hasValidChannel |= (le32toh(view->channels[i]) & IWX_NVM_CHANNEL_VALID) != 0;
    if (!hasValidChannel)
        return EIO;
    return 0;
}

int ItlIwx::
iwx_send_lari_config(struct iwx_softc *sc)
{
    /*
     * Send the platform OEM approval bitmaps. Without them a LAR-enabled
     * firmware keeps the world domain and never marks 6 GHz channels valid.
     * The firmware advertises one LARI version and its layout does not have
     * to match any version we know, so the same buffer is offered at three
     * lengths, longest first. Whatever comes back, the adapter stays up: a
     * missing approval only costs 6 GHz, it must not cost the connection.
     */
    struct iwx_lari_config_change_cmd_v12 cmd = {};
    const uint8_t cmdVer = iwx_lookup_cmd_ver(sc,
        IWX_REGULATORY_AND_NVM_GROUP, IWX_LARI_CONFIG_CHANGE);
    uint32_t uhbValue = 0x00080001;
    uint32_t numericUhb;
    char uhbArg[16] = {};
    int err = EOPNOTSUPP;
    uint16_t usedLen = 0;

    /*
     * v29: the LARI command is not sent unless "itlwm_lari=1" asks for it.
     * It carries an "OEM UHB allow" bitmap of MCC sets, i.e. it tells the
     * firmware in which countries this platform may use 6 GHz at all. With
     * a BIOS table that is the platform's own answer; made up here, it
     * either names the wrong sets or, as measured on v28 (US accepted, 110
     * channels, 0 valid 6 GHz entries), takes 6 GHz away from a country the
     * firmware would otherwise grant it to. The Eric tree sends no LARI and
     * gets the full US table, so the default now matches that. A missing
     * LARI only means the firmware keeps its own platform defaults.
     */
    int lariSwitch = 0;
    if (!PE_parse_boot_argn("itlwm_lari", &lariSwitch, sizeof(lariSwitch)) &&
        !PE_parse_boot_argn("-itlwm_lari", NULL, 0)) {
        sc->sc_pcitag->setProperty("AirportItlwm-LARIConfigSent",
            kOSBooleanFalse);
        sc->sc_pcitag->setProperty("AirportItlwm-LARISkipped", kOSBooleanTrue);
        return 0;
    }
    sc->sc_pcitag->setProperty("AirportItlwm-LARISkipped", kOSBooleanFalse);

    if (PE_parse_boot_argn("itlwm_uhb", &numericUhb, sizeof(numericUhb)))
        uhbValue = numericUhb;
    else if (PE_parse_boot_argn("itlwm_uhb", uhbArg, sizeof(uhbArg)) &&
        uhbArg[0] != '\0')
        uhbValue = (uint32_t)strtoul(uhbArg, NULL, 0);

    cmd.oem_uhb_allow_bitmap = htole32(uhbValue);
    cmd.oem_11ax_allow_bitmap = htole32(0xffffffff);
    cmd.oem_unii4_allow_bitmap = htole32(0xffffffff);
    cmd.chan_state_active_bitmap = htole32(0xffffffff);
    cmd.oem_320mhz_allow_bitmap = htole32(0xffffffff);
    cmd.oem_11be_allow_bitmap = htole32(0xffffffff);

    if (cmdVer != 0) {
        static const uint16_t candidateLens[] = {
            sizeof(struct iwx_lari_config_change_cmd_v12),
            sizeof(struct iwx_lari_config_change_cmd_v8),
            sizeof(struct iwx_lari_config_change_cmd_v5)
        };
        for (unsigned i = 0;
             i < sizeof(candidateLens) / sizeof(candidateLens[0]); i++) {
            usedLen = candidateLens[i];
            err = iwx_send_cmd_pdu(sc,
                iwx_cmd_id(IWX_LARI_CONFIG_CHANGE,
                    IWX_REGULATORY_AND_NVM_GROUP, cmdVer),
                0, usedLen, &cmd);
            if (!err)
                break;
        }
    }

    {
        OSNumber *statusNumber = OSNumber::withNumber((uint64_t)err, 32);
        OSNumber *versionNumber = OSNumber::withNumber((uint64_t)cmdVer, 32);
        OSNumber *uhbNumber = OSNumber::withNumber((uint64_t)uhbValue, 32);
        OSNumber *lenNumber = OSNumber::withNumber((uint64_t)usedLen, 32);
        if (statusNumber != NULL) {
            sc->sc_pcitag->setProperty("AirportItlwm-LARIConfigStatus",
                statusNumber);
            statusNumber->release();
        }
        if (versionNumber != NULL) {
            sc->sc_pcitag->setProperty("AirportItlwm-LARIAdvertisedVersion",
                versionNumber);
            versionNumber->release();
        }
        if (uhbNumber != NULL) {
            sc->sc_pcitag->setProperty("AirportItlwm-LARIUHBValue",
                uhbNumber);
            uhbNumber->release();
        }
        if (lenNumber != NULL) {
            sc->sc_pcitag->setProperty("AirportItlwm-LARIUsedLength",
                lenNumber);
            lenNumber->release();
        }
        sc->sc_pcitag->setProperty("AirportItlwm-LARIConfigSent",
            err ? kOSBooleanFalse : kOSBooleanTrue);
    }
    if (err) {
        iwx_record_diagnostic(sc, "lari-cfg-error", __FUNCTION__, __LINE__,
            err, usedLen);
        iwx_publish_diagnostics(sc);
    }
    return 0;
}

/*
 * TAS configuration (Linux iwl_mvm_tas_init). The firmware gates 6 GHz in the
 * United States and Canada on it: the US profile only carries valid 6 GHz
 * entries when "USA UHB allowed" is set. Linux reads that from the BIOS WTAS
 * table; a machine without one gets nothing, which is where the v28 result
 * (US accepted, no valid 6 GHz) leaves us. Off by default; "-itlwm_tas"
 * sends a table with no blocked countries and USA UHB allowed.
 */
int ItlIwx::
iwx_send_tas_config(struct iwx_softc *sc)
{
    /* Linux struct iwl_tas_config_cmd_common / _v3 / _v4. */
    struct tas_common {
        uint32_t block_list_size;
        uint32_t block_list_array[16];
    } __packed;
    struct tas_v3 {
        uint16_t override_tas_iec;
        uint16_t enable_tas_iec;
        struct tas_common common;
    } __packed;
    struct tas_v4 {
        uint8_t override_tas_iec;
        uint8_t enable_tas_iec;
        uint8_t usa_tas_uhb_allowed;
        uint8_t uhb_allowed_flags;
        struct tas_common common;
    } __packed;

    int err = 0;
    int tasSwitch = 0;
    const bool requested = PE_parse_boot_argn("-itlwm_tas", NULL, 0) ||
        PE_parse_boot_argn("itlwm_tas", &tasSwitch, sizeof(tasSwitch));
    const bool capable = isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_TAS_CFG);
    const uint8_t cmdVer = iwx_lookup_cmd_ver(sc,
        IWX_REGULATORY_AND_NVM_GROUP, IWX_TAS_CONFIG);

    if (requested && capable && (cmdVer == 2 || cmdVer == 3 || cmdVer == 4)) {
        uint8_t buffer[sizeof(struct tas_v4)] = {};
        uint16_t len;

        if (cmdVer == 4) {
            struct tas_v4 *cmd = reinterpret_cast<struct tas_v4 *>(buffer);
            cmd->usa_tas_uhb_allowed = 1;
            len = sizeof(*cmd);
        } else if (cmdVer == 3) {
            len = sizeof(struct tas_v3);
        } else {
            len = sizeof(struct tas_common);
        }
        err = iwx_send_cmd_pdu(sc,
            iwx_cmd_id(IWX_TAS_CONFIG, IWX_REGULATORY_AND_NVM_GROUP, cmdVer),
            0, len, buffer);
    }

    {
        OSNumber *statusNumber = OSNumber::withNumber((uint64_t)(err ? err : 0), 32);
        OSNumber *versionNumber = OSNumber::withNumber((uint64_t)cmdVer, 32);
        if (statusNumber) {
            sc->sc_pcitag->setProperty("AirportItlwm-TASConfigStatus",
                statusNumber);
            statusNumber->release();
        }
        if (versionNumber) {
            sc->sc_pcitag->setProperty("AirportItlwm-TASConfigVersion",
                versionNumber);
            versionNumber->release();
        }
        sc->sc_pcitag->setProperty("AirportItlwm-TASConfigSent",
            (requested && capable && !err &&
             (cmdVer == 2 || cmdVer == 3 || cmdVer == 4)) ?
                kOSBooleanTrue : kOSBooleanFalse);
        sc->sc_pcitag->setProperty("AirportItlwm-TASCapable", capable ?
            kOSBooleanTrue : kOSBooleanFalse);
    }
    if (err) {
        iwx_record_diagnostic(sc, "tas-cfg-error", __FUNCTION__, __LINE__,
            err, cmdVer);
        iwx_publish_diagnostics(sc);
    }
    return err;
}

int ItlIwx::
iwx_send_update_mcc_cmd(struct iwx_softc *sc, const char *alpha2,
                        uint8_t sourceId, bool manual)
{
    if (!getMainWorkLoop()->inGate())
        return getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *arg2, void *arg3) -> IOReturn {
                const auto request = reinterpret_cast<uintptr_t>(arg3);
                return static_cast<ItlIwx *>(arg0)->iwx_send_update_mcc_cmd(
                    static_cast<struct iwx_softc *>(arg1),
                    static_cast<const char *>(arg2),
                    static_cast<uint8_t>(request), (request >> 8) != 0);
            }, this, sc, const_cast<char *>(alpha2),
            reinterpret_cast<void *>(uintptr_t(sourceId) |
                (uintptr_t(manual) << 8)));

    if (sc->sc_flags & IWX_FLAG_SHUTDOWN)
        return ENXIO;
    if (sc->sc_scan_active) {
        int scanErr = iwx_scan_abort(sc);
        if (scanErr)
            return scanErr;
    }

    XYLog("%s\n", __FUNCTION__);
    struct iwx_mcc_update_cmd mcc_cmd;
    struct iwx_host_cmd hcmd = {
        .id = IWX_MCC_UPDATE_CMD,
        .flags = IWX_CMD_WANT_RESP,
        .data = { &mcc_cmd },
        .len = { sizeof(mcc_cmd), 0 },
    };
    struct iwx_rx_packet *pkt;
    uint8_t response_version;
    uint8_t parse_version;
    struct iwx_mcc_response_view response{};
    struct iwx_mcc_chub_notif notif = {};
    bool profileChanged = false;
    bool countryChanged = false;
    bool applyProfile = false;
    char effectiveMcc[3] = {};
    const bool profileWasSynced = sc->sc_mcc_profile_synced;
    /*
     * Ported from the Eric tree: "manual" marks a country the host chose on
     * purpose (boot argument, compiled-in default, framework request) as
     * opposed to one an access point announced. The OEM path is such a
     * request under Intel's MCC API source.
     */
    const bool oem = manual && sourceId == IWX_MCC_SOURCE_MCC_API;
    bool profileUsable = false;
    int err;

    response_version = iwx_lookup_notif_ver(sc, IWX_LONG_GROUP,
                                             IWX_MCC_UPDATE_CMD);
    parse_version = iwx_mcc_response_version_for_parse(response_version);
    
    memset(&mcc_cmd, 0, sizeof(mcc_cmd));
    mcc_cmd.mcc = htole16(alpha2[0] << 8 | alpha2[1]);
    mcc_cmd.source_id =
        (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_WIFI_MCC_UPDATE) ||
         isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_LAR_MULTI_MCC)) ?
            sourceId : IWX_MCC_SOURCE_OLD_FW;
    /*
     * Intel's own LAR path (Netwtw larForceMccApi) sends the OEM MCC under
     * the MCC API source with this test key; without it the firmware answers
     * ILLEGAL for every country. The key has to follow the source assignment
     * above, otherwise the frame goes out with source 0 and no key at all.
     */
    if (mcc_cmd.source_id == IWX_MCC_SOURCE_MCC_API)
        mcc_cmd.key = htole32(0xdeadbee1);
    if (oem) {
        if (mcc_cmd.source_id != IWX_MCC_SOURCE_MCC_API)
            return EOPNOTSUPP;
        sc->sc_mcc_oem_attempted = 1;
    }
    {
        OSNumber *sourceNumber;
#define IWX_PUBLISH_SOURCE_NUMBER(key, value)                    \
        do {                                                    \
            sourceNumber = OSNumber::withNumber((uint64_t)(value), 32); \
            if (sourceNumber != NULL) {                         \
                sc->sc_pcitag->setProperty(key, sourceNumber);  \
                sourceNumber->release();                        \
            }                                                   \
        } while (0)
        IWX_PUBLISH_SOURCE_NUMBER("AirportItlwm-RequestedMCCSource", sourceId);
        IWX_PUBLISH_SOURCE_NUMBER("AirportItlwm-CommandMCCSource", mcc_cmd.source_id);
        IWX_PUBLISH_SOURCE_NUMBER("AirportItlwm-WifiMccApi",
            isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_WIFI_MCC_UPDATE));
        IWX_PUBLISH_SOURCE_NUMBER("AirportItlwm-LarMultiMccCapa",
            isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_LAR_MULTI_MCC));
#undef IWX_PUBLISH_SOURCE_NUMBER
    }
    {
        char requested[3] = { alpha2[0], alpha2[1], 0 };
        OSString *requestedString = OSString::withCString(requested);
        if (requestedString != NULL) {
            sc->sc_pcitag->setProperty("AirportItlwm-MCCAttemptAlpha2",
                requestedString);
            requestedString->release();
        }
    }

    hcmd.len[0] = sizeof(struct iwx_mcc_update_cmd);
    hcmd.resp_pkt_len = IWX_CMD_RESP_MAX;
    
    err = iwx_send_cmd(sc, &hcmd);
    if (err) {
        iwx_record_diagnostic(sc, "mcc-send-error", __FUNCTION__, __LINE__, err, hcmd.id);
        iwx_publish_diagnostics(sc);
        return err;
    }
    
    pkt = hcmd.resp_pkt;
    if (!pkt || (pkt->hdr.group_id & IWX_CMD_FAILED_MSK)) {
        err = EIO;
        iwx_record_diagnostic(sc, "mcc-packet-failed", __FUNCTION__, __LINE__, err,
            pkt ? pkt->hdr.group_id : 0);
        iwx_publish_diagnostics(sc);
        goto out;
    }

    {
        size_t plen = iwx_rx_packet_payload_len(pkt);
        bool v4cap = isset(sc->sc_enabled_capa,
                           IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT);
        uint32_t nc_v3 = plen >= 16 ? le32toh(*(const uint32_t *)(pkt->data + 12)) : 0;
        uint32_t nc_v4 = plen >= 20 ? le32toh(*(const uint32_t *)(pkt->data + 16)) : 0;
        uint32_t nc_v8 = plen >= 24 ? le32toh(*(const uint32_t *)(pkt->data + 20)) : 0;
        sc->sc_pcitag->setProperty("AirportItlwm-MCCPayloadLen", (uint32_t)plen, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MCCRespVersion", parse_version, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MCCV4Capa", v4cap ? 1 : 0, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MCCNChanV3", nc_v3, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MCCNChanV4", nc_v4, 32);
        sc->sc_pcitag->setProperty("AirportItlwm-MCCNChanV8", nc_v8, 32);
    }
    
    err = iwx_apply_mcc_update_response(
        pkt, parse_version,
        isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT),
        &response);
    if (err) {
        iwx_record_diagnostic(sc, "mcc-parse-error", __FUNCTION__, __LINE__, err,
            pkt->hdr.group_id);
        iwx_publish_diagnostics(sc);
        goto out;
    }

    if (response.mcc == 0)
        response.mcc = 0x3030;
    effectiveMcc[0] = static_cast<char>((response.mcc >> 8) & 0xff);
    effectiveMcc[1] = static_cast<char>(response.mcc & 0xff);

    /* Keep the last few attempts so one reboot shows the whole conversation. */
    {
        static char attemptHistory[8][24];
        static unsigned attemptIndex;
        snprintf(attemptHistory[attemptIndex % 8],
            sizeof(attemptHistory[0]), "%c%c/s%u/st%u/n%u",
            alpha2[0], alpha2[1], (unsigned)mcc_cmd.source_id,
            (unsigned)response.status, (unsigned)response.n_channels);
        attemptIndex++;
        char joined[240] = {};
        unsigned limit = attemptIndex < 8 ? attemptIndex : 8;
        for (unsigned i = 0; i < limit; i++) {
            unsigned slot = (attemptIndex - limit + i) % 8;
            if (i)
                strncat(joined, " | ",
                    sizeof(joined) - strlen(joined) - 1);
            strncat(joined, attemptHistory[slot],
                sizeof(joined) - strlen(joined) - 1);
        }
        OSString *historyString = OSString::withCString(joined);
        if (historyString != NULL) {
            sc->sc_pcitag->setProperty("AirportItlwm-MCCAttempts",
                historyString);
            historyString->release();
        }
    }

    DPRINTF(("MCC status=0x%x mcc=0x%x cap=0x%x time=0x%x geo_info=0x%x source_id=0x%d n_channels=%u\n",
             response.status, response.mcc, response.cap, response.time,
             response.geo_info, response.source_id, response.n_channels));

    {
        OSString *mccString = OSString::withCString(effectiveMcc);
        if (mccString != NULL) {
            sc->sc_pcitag->setProperty("AirportItlwm-FirmwareMCC", mccString);
            mccString->release();
        }
        OSNumber *mccNumber;
#define IWX_PUBLISH_MCC_NUMBER(key, value)                      \
        do {                                                    \
            mccNumber = OSNumber::withNumber((uint64_t)(value), 32); \
            if (mccNumber != NULL) {                            \
                sc->sc_pcitag->setProperty(key, mccNumber);     \
                mccNumber->release();                           \
            }                                                   \
        } while (0)
        IWX_PUBLISH_MCC_NUMBER("AirportItlwm-MCCResponseStatus", response.status);
        IWX_PUBLISH_MCC_NUMBER("AirportItlwm-MCCResponseVersion", parse_version);
        IWX_PUBLISH_MCC_NUMBER("AirportItlwm-MCCResponseSource", response.source_id);
        IWX_PUBLISH_MCC_NUMBER("AirportItlwm-MCCResponseCap", response.cap);
        IWX_PUBLISH_MCC_NUMBER("AirportItlwm-MCCResponseChannelCount", response.n_channels);
        IWX_PUBLISH_MCC_NUMBER("AirportItlwm-LAREnabled", sc->sc_nvm.lar_enabled);
#undef IWX_PUBLISH_MCC_NUMBER
    }

    if (response.status != IWX_MCC_RESP_NEW_CHAN_PROFILE &&
        response.status != IWX_MCC_RESP_SAME_CHAN_PROFILE &&
        response.status != IWX_MCC_RESP_ILLEGAL &&
        response.status != IWX_MCC_RESP_TEST_MODE_ACTIVE) {
        err = EIO;
        iwx_record_diagnostic(sc, "mcc-unknown-status", __FUNCTION__, __LINE__, err,
            response.status);
        iwx_publish_diagnostics(sc);
        goto out;
    }

    if (oem && (response.status != IWX_MCC_RESP_TEST_MODE_ACTIVE ||
        memcmp(effectiveMcc, alpha2, 2) != 0)) {
        err = EOPNOTSUPP;
        goto out;
    }

    /*
     * Ported from the Eric tree (iwx_validate_mcc_profile): a declined
     * request comes back as ILLEGAL with an empty table. Applying that wipes
     * every channel - and once tripped a firmware assert on API 68 - so an
     * answer without a usable table is never applied. The OEM test-mode
     * answer may carry no table; the caller then reads the real one back
     * through GET_CURRENT, so that case is not an error.
     */
    profileUsable = response.n_channels != 0 &&
        response.n_channels <= IWX_NUM_CHANNELS;
    if (profileUsable) {
        bool hasValidChannel = false;
        for (uint32_t i = 0; i < response.n_channels; ++i)
            hasValidChannel |=
                (le32toh(response.channels[i]) & IWX_NVM_CHANNEL_VALID) != 0;
        profileUsable = hasValidChannel;
    }
    if (!profileUsable) {
        iwx_record_diagnostic(sc, "mcc-empty-profile", __FUNCTION__, __LINE__,
            response.status, response.n_channels);
        iwx_publish_diagnostics(sc);
        if (!oem) {
            err = manual ? EOPNOTSUPP : EIO;
            goto out;
        }
    }

    /*
     * Only a request the firmware took from the host pins the domain; the
     * test-mode answer and a refusal do not, which is the Eric semantics.
     */
    if (manual && !oem)
        sc->sc_mcc_fixed = profileUsable &&
            response.status != IWX_MCC_RESP_ILLEGAL &&
            response.status != IWX_MCC_RESP_TEST_MODE_ACTIVE &&
            memcmp(effectiveMcc, alpha2, 2) == 0;

    profileChanged = iwx_mcc_profile_changed(response.status);
    applyProfile = profileUsable &&
        iwx_mcc_profile_needs_apply(response.status, profileWasSynced);
    if (applyProfile) {
        struct ieee80211com *ic = &sc->sc_ic;
        iwx_init_channel_map(sc, NULL,
            const_cast<uint32_t *>(response.channels), response.n_channels, "mcc");
        for (unsigned i = 1; i <= IEEE80211_CHAN_MAX; i++) {
            auto channel = &ic->ic_channels[i];
            if (!channel->ic_freq)
                continue;
            channel->ic_reg_flags |= iwx_mcc_channel_restrictions(response.cap,
                parse_version, IEEE80211_IS_CHAN_2GHZ(channel));
            if (channel->ic_reg_flags & IEEE80211_CHAN_NO_40MHZ)
                channel->ic_flags &= ~(IEEE80211_CHAN_HT40 | IEEE80211_CHAN_VHT40);
            if (channel->ic_reg_flags & IEEE80211_CHAN_NO_80MHZ)
                channel->ic_flags &= ~IEEE80211_CHAN_VHT80;
            if (channel->ic_reg_flags & IEEE80211_CHAN_NO_160MHZ)
                channel->ic_flags &= ~IEEE80211_CHAN_VHT160;
        }
        ieee80211_channel_init(IC2IFP(ic));
        ieee80211_setmode(ic, static_cast<enum ieee80211_phymode>(ic->ic_curmode));
        /*
         * Only a channel that is gone ends the link here. A narrower answer
         * from the regulatory domain is not a reason to drop a connection that
         * is already up - Linux narrows the channel instead of disconnecting -
         * so record the mismatch and leave the link alone.
         */
        const bool channelUsable = iwx_mld_associated_channel_usable(sc);
        bool disconnect = ic->ic_state == IEEE80211_S_RUN && !channelUsable;
        sc->sc_mcc_profile_synced = 1;
        /*
         * A scan asked for while the domain was still unknown was refused, not
         * failed. Now that the domain is in, that request is due - which is the
         * case right after wake, where the framework's first scan lands inside
         * this window and, without this, is never tried again.
         */
        if (sc->sc_scan_lar_deferred) {
            sc->sc_scan_lar_deferred = 0;
            if (ic->ic_state != IEEE80211_S_RUN &&
                (IC2IFP(ic)->if_flags & IFF_UP))
                ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        }
        if (disconnect) {
            iwx_del_task(sc, sc->sc_nswq, &sc->mld_link_task);
            int s = splnet();
            sc->sc_mld_link_update_pending = 0;
            sc->sc_mld_disconnect_pending = 0;
            splx(s);
            ieee80211_new_state(ic, IEEE80211_S_INIT, -1);
        }
    }

    countryChanged = memcmp(sc->sc_fw_mcc, effectiveMcc, 2) != 0;
    /*
     * Beacon hints were heard under the old country's rules; Linux drops them on a regulatory change too.
     * A detour through the world domain is not a change of country, so only a resolved one counts.
     */
    if (iwx_resolved_mcc(effectiveMcc) && memcmp(sc->sc_beacon_hint_mcc, effectiveMcc, 2) != 0) {
        memset(sc->sc_ic.ic_beacon_hint, 0, sizeof(sc->sc_ic.ic_beacon_hint));
        memcpy(sc->sc_beacon_hint_mcc, effectiveMcc, 2);
    }
    notif.mcc = htole16(response.mcc);
    notif.source_id = response.source_id;
    iwx_mcc_update(sc, &notif);
    /*
     * Hand the initial domain to the framework as well. Upstream does the same
     * with regulatory_set_wiphy_regd_sync() and it is what starts the second
     * round: without it the boot profile is never questioned again, which is
     * why 6 GHz only showed up after the user toggled Wi-Fi. Country changes
     * also refresh the native cache when the channel profile stays the same.
     * Unchanged replies stay quiet.
     */
    /*
     * The framework can only re-read the country code once it considers this
     * driver available, and that happens at the end of iwx_init(), long after
     * this response is processed. Posting here made airportd ask with
     * isDriverAvailable=0 and drop the answer, so nothing ever asked again and
     * the boot-time 6 GHz channels stayed out of the WCL table until the user
     * toggled Wi-Fi. Hold the notification until the driver is ready.
     */
    if ((countryChanged || profileChanged || (!profileWasSynced && applyProfile)) &&
        sc->sc_ic.ic_event_handler) {
        if (sc->sc_driver_ready)
            (*sc->sc_ic.ic_event_handler)(&sc->sc_ic,
                IEEE80211_EVT_COUNTRY_CODE_UPDATE, NULL);
        else
            sc->sc_mcc_notify_pending = 1;
    }


    
out:
    iwx_record_diagnostic(sc, "mcc-return", __FUNCTION__, __LINE__, err, hcmd.id);
    iwx_publish_diagnostics(sc);
    iwx_free_resp(sc, &hcmd);
    
    /* Eric semantics: a manual request under a regular source that the
     * firmware did not take is reported as unsupported so the caller can try
     * the next path. */
    return !err && manual && !oem && !sc->sc_mcc_fixed ? EOPNOTSUPP : err;
}

int ItlIwx::
iwx_process_mcc_request(struct iwx_softc *sc, const char *alpha2,
                        uint8_t sourceId)
{
    if (!getMainWorkLoop()->inGate())
        return getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *arg2, void *arg3) -> IOReturn {
                return static_cast<ItlIwx *>(arg0)->iwx_process_mcc_request(
                    static_cast<struct iwx_softc *>(arg1),
                    static_cast<const char *>(arg2),
                    static_cast<uint8_t>(reinterpret_cast<uintptr_t>(arg3)));
            }, this, sc, const_cast<char *>(alpha2),
            reinterpret_cast<void *>(uintptr_t(sourceId)));

    if (sc->sc_flags & IWX_FLAG_SHUTDOWN)
        return ENXIO;
    if (!(sc->sc_ic.ic_if.if_flags & IFF_RUNNING))
        return EBUSY;

    /*
     * Ported from the Eric tree. The boot-argument country was already handed
     * to the firmware at init (OEM path); repeating it here under the wifi
     * source on every access-point notice is what drew ILLEGAL answers. Once
     * the firmware took a host request the domain is fixed and access-point
     * notices are ignored.
     */
    if (sc->sc_mcc_fixed)
        return 0;
    if (sourceId == IWX_MCC_SOURCE_MCC_API)
        return iwx_send_update_mcc_cmd(sc, "ZZ", IWX_MCC_SOURCE_GET_CURRENT);
    if (!iwx_resolved_mcc(alpha2) && sc->sc_mcc_last_valid) {
        alpha2 = sc->sc_mcc_last;
        sourceId = sc->sc_mcc_last_source;
    }

    if (!sc->sc_nvm.lar_enabled) {
        if (sc->sc_ic.ic_event_handler)
            sc->sc_ic.ic_event_handler(&sc->sc_ic,
                IEEE80211_EVT_COUNTRY_CODE_UPDATE,
                !sc->sc_nvm.lar_enabled && sc->sc_fw_mcc[0] == 'Z' &&
                    sc->sc_fw_mcc[1] == 'Z' ? const_cast<char *>(alpha2) : NULL);
        return 0;
    }

    if (sourceId == IWX_MCC_SOURCE_WIFI &&
        sc->sc_ic.ic_state == IEEE80211_S_RUN)
        return 0;

    return iwx_send_update_mcc_cmd(sc, alpha2, sourceId);
}

int ItlIwx::
iwx_send_temp_report_ths_cmd(struct iwx_softc *sc)
{
    struct iwx_temp_report_ths_cmd cmd;
    int err;
    
    /*
     * In order to give responsibility for critical-temperature-kill
     * and TX backoff to FW we need to send an empty temperature
     * reporting command at init time.
     */
    memset(&cmd, 0, sizeof(cmd));
    
    err = iwx_send_cmd_pdu(sc,
                           IWX_WIDE_ID(IWX_PHY_OPS_GROUP, IWX_TEMP_REPORTING_THRESHOLDS_CMD),
                           0, sizeof(cmd), &cmd);
    if (err)
        XYLog("%s: TEMP_REPORT_THS_CMD command failed (error %d)\n",
               DEVNAME(sc), err);
    
    return err;
}

#define TX_FIFO_MAX_NUM            15
#define RX_FIFO_MAX_NUM            2
#define TX_FIFO_INTERNAL_MAX_NUM    6

int ItlIwx::
iwx_init_hw(struct iwx_softc *sc)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = &sc->sc_ic;
    int err, i, generation = sc->sc_generation;
#ifdef AIRPORT_WCL
#define IWX_INIT_STAGE(stage) iwx_mark_init_progress(sc, stage, __LINE__, 0)
#define IWX_INIT_FAIL(stage, error) do { \
    iwx_mark_init_progress(sc, stage "-failed", __LINE__, error); \
    iwx_record_diagnostic(sc, stage "-failed", __FUNCTION__, __LINE__, error, 0); \
    iwx_publish_diagnostics(sc); \
} while (0)
#else
#define IWX_INIT_STAGE(stage)
#define IWX_INIT_FAIL(stage, error)
#endif
    sc->sc_mcc_fixed = 0;
    sc->sc_mcc_profile_synced = 0;

    IWX_INIT_STAGE("preinit");
    err = iwx_preinit(sc);
    if (err) {
        IWX_INIT_FAIL("preinit", err);
        return err;
    }
    
    IWX_INIT_STAGE("start-hw");
    err = iwx_start_hw(sc);
    if (err) {
        XYLog("%s: could not initialize hardware\n", DEVNAME(sc));
        IWX_INIT_FAIL("start-hw", err);
        return err;
    }
    
    IWX_INIT_STAGE("init-mvm-ucode");
    err = iwx_run_init_mvm_ucode(sc, 0);
    if (err) {
        IWX_INIT_FAIL("init-mvm-ucode", err);
        return err;
    }
    
    if (!iwx_nic_lock(sc)) {
        IWX_INIT_FAIL("nic-lock", EBUSY);
        return EBUSY;
    }
    
    IWX_INIT_STAGE("tx-ant-cfg");
    err = iwx_send_tx_ant_cfg(sc, iwx_fw_valid_tx_ant(sc));
    if (err) {
        XYLog("%s: could not init tx ant config (error %d)\n",
               DEVNAME(sc), err);
        IWX_INIT_FAIL("tx-ant-cfg", err);
        goto err;
    }
    
    iwx_toggle_tx_ant(sc, &sc->sc_mgmt_last_antenna_idx);
    
    if (sc->sc_tx_with_siso_diversity) {
        IWX_INIT_STAGE("phy-cfg");
        err = iwx_send_phy_cfg_cmd(sc);
        if (err) {
            XYLog("%s: could not send phy config (error %d)\n",
                   DEVNAME(sc), err);
            IWX_INIT_FAIL("phy-cfg", err);
            goto err;
        }
    }
    
    IWX_INIT_STAGE("bt-init");
    err = iwx_send_bt_init_conf(sc);
    if (err) {
        XYLog("%s: could not init bt coex (error %d)\n",
               DEVNAME(sc), err);
        IWX_INIT_FAIL("bt-init", err);
        goto err;
    }
    
    IWX_INIT_STAGE("soc-conf");
    err = iwx_send_soc_conf(sc);
    if (err) {
        IWX_INIT_FAIL("soc-conf", err);
        goto err;
    }
    
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DQA_SUPPORT)){
        IWX_INIT_STAGE("dqa");
        err = iwx_send_dqa_cmd(sc);
        if (err) {
            IWX_INIT_FAIL("dqa", err);
            goto err;
        }
    }
    
    /* Add auxiliary station for scanning */
    IWX_INIT_STAGE("add-aux-sta");
    err = sc->sc_use_mld_api ? 0 : iwx_add_aux_sta(sc);
    if (err) {
        XYLog("%s: could not add aux station (error %d)\n",
              DEVNAME(sc), err);
        IWX_INIT_FAIL("add-aux-sta", err);
        goto err;
    }
    
    /* OpenBSD iwx_init does NOT send PHY_CONTEXT commands: it only assigns
     * each context's id and leaves its channel undefined. The first PHY is
     * added in iwx_auth (and removed in iwx_deauth), so the firmware never
     * carries placeholder PHY contexts. Sending ADD here for all contexts
     * with a placeholder channel diverged from OpenBSD and left the firmware
     * in a state where MAC_CONTEXT asserted (ASSERT 02FF). */
    for (i = 0; i < IWX_NUM_PHY_CTX; i++) {
        sc->sc_phyctxt[i].id = i;
        sc->sc_phyctxt[i].channel = &ic->ic_channels[1];
    }
    
    if (!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_SET_LTR_GEN2)) {
        IWX_INIT_STAGE("ltr");
        err = iwx_config_ltr(sc);
        if (err) {
            XYLog("%s: PCIe LTR configuration failed (error %d)\n",
                  DEVNAME(sc), err);
            IWX_INIT_FAIL("ltr", err);
            goto err;
        }
    }
    
    if (isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CT_KILL_BY_FW)) {
        IWX_INIT_STAGE("temp-report");
        err = iwx_send_temp_report_ths_cmd(sc);
        if (err) {
            IWX_INIT_FAIL("temp-report", err);
            goto err;
        }
    }
    
    IWX_INIT_STAGE("power-update");
    err = iwx_power_update_device(sc);
    if (err) {
        XYLog("%s: could not send power command (error %d)\n",
               DEVNAME(sc), err);
        IWX_INIT_FAIL("power-update", err);
        goto err;
    }

    /*
     * TAS: the firmware's switch for 6 GHz in the US. Off unless
     * "-itlwm_tas" is given; a refusal is not fatal.
     */
    IWX_INIT_STAGE("tas");
    if (iwx_send_tas_config(sc))
        XYLog("%s: could not send TAS configuration\n", DEVNAME(sc));

    if (sc->sc_uhb_supported) {
        IWX_INIT_STAGE("lari");
        err = iwx_send_lari_config(sc);
        if (err) {
            XYLog("%s: could not send LARI configuration (error %d)\n",
                   DEVNAME(sc), err);
            IWX_INIT_FAIL("lari", err);
            goto err;
        }
    }

    if (sc->sc_nvm.lar_enabled) {
        char lastMcc[3] = {};
        uint8_t lastSource = IWX_MCC_SOURCE_OLD_FW;
        bool restoreLastMcc = sc->sc_mcc_last_valid != 0;
        if (restoreLastMcc) {
            memcpy(lastMcc, sc->sc_mcc_last, sizeof(lastMcc));
            lastSource = sc->sc_mcc_last_source;
        }

        char overrideMcc[3] = {};
        /*
         * Default regulatory domain (compiled in). macOS never hands this
         * driver a real country - CoreWLAN only sends the "00" reset - so
         * without a boot argument the firmware stays in the world domain,
         * whose channel table has no 6 GHz at all. The Eric tree gets a full
         * table only with itlwm_cc=XX; here the same request is made by
         * default for the Wi-Fi 7 (BZ) family, and itlwm_cc=XX still chooses
         * another country. "-itlwm_lar" turns the default off and keeps the
         * natural location-aware flow. Older families keep that flow, because
         * their firmware refuses a host request (API 68 answered ILLEGAL for
         * every source, once with a firmware assert).
         */
        bool naturalLar = PE_parse_boot_argn("-itlwm_lar", NULL, 0) ||
            PE_parse_boot_argn("itlwm_lar", NULL, 0);
        bool userOverride = PE_parse_boot_argn("itlwm_cc", overrideMcc,
            sizeof(overrideMcc));
        if (userOverride) {
            for (int i = 0; i < 2 && i < (int)sizeof(overrideMcc); i++) {
                if (overrideMcc[i] >= 'a' && overrideMcc[i] <= 'z')
                    overrideMcc[i] = overrideMcc[i] - 'a' + 'A';
            }
        }
        if (!iwx_resolved_mcc(overrideMcc)) {
            memset(overrideMcc, 0, sizeof(overrideMcc));
            if (!naturalLar &&
                sc->sc_device_family == IWX_DEVICE_FAMILY_BZ) {
                memcpy(overrideMcc, IWX_DEFAULT_MCC, sizeof(overrideMcc));
            }
        }
        const bool hasOverride = iwx_resolved_mcc(overrideMcc);
        if (hasOverride) {
            memcpy(sc->sc_mcc_override, overrideMcc,
                sizeof(sc->sc_mcc_override));
        } else {
            memset(sc->sc_mcc_override, 0, sizeof(sc->sc_mcc_override));
        }
        {
            char requested[4] = { overrideMcc[0], overrideMcc[1], 0, 0 };
            OSString *originString = OSString::withCString(
                !hasOverride ? "none" : (userOverride ? "boot-arg" : "default"));
            OSString *requestedString = OSString::withCString(
                hasOverride ? requested : "none");
            if (originString) {
                sc->sc_pcitag->setProperty("AirportItlwm-MCCOrigin", originString);
                originString->release();
            }
            if (requestedString) {
                sc->sc_pcitag->setProperty("AirportItlwm-MCCRequested",
                    requestedString);
                requestedString->release();
            }
        }

        /*
         * Two steps on every firmware init, in upstream's order: the world
         * domain through GET_CURRENT, which is also how the firmware is told
         * that this driver takes wifi location updates at all, and then the
         * domain it reported last time under the source it reported it under,
         * or the requested country when there is one. Choosing one of the three
         * skipped the first step after every re-init.
         */
        IWX_INIT_STAGE("mcc-world");
        err = iwx_send_update_mcc_cmd(sc, "ZZ",
            isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_WIFI_MCC_UPDATE) ||
            isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_LAR_MULTI_MCC) ?
                IWX_MCC_SOURCE_GET_CURRENT : IWX_MCC_SOURCE_OLD_FW);
        if (err) {
            XYLog("%s: could not init LAR (error %d)\n",
                   DEVNAME(sc), err);
            IWX_INIT_FAIL("mcc-world", err);
            goto err;
        }

        if (hasOverride) {
            /*
             * Ported from the Eric tree. The requested country goes through
             * Intel's OEM path (MCC API source with the factory test key),
             * which is the only source this firmware takes a country from.
             * The answer is read back with GET_CURRENT: a mismatch means the
             * firmware never took it even though it did not answer ILLEGAL.
             * A declined OEM request is offered once more under the ME
             * source, the way Intel's own driver falls back.
             */
            const bool oem = isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_WIFI_MCC_UPDATE) ||
                isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_LAR_MULTI_MCC);
            const bool firmwareHoldsIt =
                memcmp(sc->sc_fw_mcc, overrideMcc, 2) == 0;
            if (!oem || !sc->sc_mcc_oem_attempted || !firmwareHoldsIt) {
                IWX_INIT_STAGE(oem ? "mcc-oem-api" : "mcc-oldfw");
                err = iwx_send_update_mcc_cmd(sc, overrideMcc,
                    oem ? IWX_MCC_SOURCE_MCC_API : IWX_MCC_SOURCE_OLD_FW, true);
                if (oem && !err && generation == sc->sc_generation) {
                    IWX_INIT_STAGE("mcc-oem-readback");
                    err = iwx_send_update_mcc_cmd(sc, "ZZ",
                        IWX_MCC_SOURCE_GET_CURRENT);
                    if (!err && memcmp(sc->sc_fw_mcc, overrideMcc, 2) != 0)
                        err = EOPNOTSUPP;
                }
                if (generation != sc->sc_generation) {
                    err = ENXIO;
                    goto err;
                }
                if (oem && err == EOPNOTSUPP &&
                    !iwx_resolved_mcc(sc->sc_fw_mcc)) {
                    /* Intel falls back to the ME source when OEM is declined. */
                    IWX_INIT_STAGE("mcc-oem-fallback-me");
                    err = iwx_send_update_mcc_cmd(sc, overrideMcc,
                        IWX_MCC_SOURCE_ME, true);
                    if (generation != sc->sc_generation) {
                        err = ENXIO;
                        goto err;
                    }
                }
                {
                    /* A refused country is not fatal: the firmware keeps the
                     * domain it has and networking goes on. Record it. */
                    OSNumber *acceptedNumber = OSNumber::withNumber(
                        err == 0 && memcmp(sc->sc_fw_mcc, overrideMcc, 2) == 0, 32);
                    if (acceptedNumber) {
                        sc->sc_pcitag->setProperty("AirportItlwm-MCCAccepted",
                            acceptedNumber);
                        acceptedNumber->release();
                    }
                }
                if (err) {
                    XYLog("%s: firmware did not accept itlwm country %c%c (error %d)\n",
                        DEVNAME(sc), overrideMcc[0], overrideMcc[1], err);
                    err = 0;
                }
            }

            /*
             * Diagnostic: offer the same code under every other source we
             * know, one after another, and let MCCAttempts record what each
             * said. "-itlwm_mccprobe" only.
             */
            int probeSwitch = 0;
            if (PE_parse_boot_argn("-itlwm_mccprobe", &probeSwitch,
                                   sizeof(probeSwitch))) {
                static const uint8_t probeSources[] = { 1, 2, 3, 4, 7, 5 };
                IWX_INIT_STAGE("mcc-probe");
                for (unsigned i = 0;
                     i < sizeof(probeSources) / sizeof(probeSources[0]); i++) {
                    iwx_send_update_mcc_cmd(sc, overrideMcc,
                        probeSources[i]);
                }
            }
        } else if (restoreLastMcc) {
            char requestedMcc[3];
            uint8_t sourceId;

            memcpy(requestedMcc, lastMcc, sizeof(requestedMcc));
            sourceId = lastSource;
            IWX_INIT_STAGE("mcc-restore");
            err = iwx_send_update_mcc_cmd(sc, requestedMcc, sourceId);
            if (err) {
                XYLog("%s: could not restore LAR MCC (error %d)\n",
                       DEVNAME(sc), err);
                IWX_INIT_FAIL("mcc-restore", err);
                goto err;
            }
        }
    }
    
    IWX_INIT_STAGE("umac-scan");
    err = iwx_config_umac_scan(sc);
    if (err) {
        XYLog("%s: could not configure scan (error %d)\n",
               DEVNAME(sc), err);
        IWX_INIT_FAIL("umac-scan", err);
        goto err;
    }
    
    IWX_INIT_STAGE("beacon-filter");
    err = iwx_disable_beacon_filter(sc);
    if (err) {
        XYLog("%s: could not disable beacon filter (error %d)\n",
               DEVNAME(sc), err);
        IWX_INIT_FAIL("beacon-filter", err);
        goto err;
    }
    IWX_INIT_STAGE("init-hw-complete");
    
err:
#undef IWX_INIT_STAGE
#undef IWX_INIT_FAIL
    if (generation == sc->sc_generation)
        iwx_nic_unlock(sc);
    return err;
}

/* Allow multicast from our BSSID. */
int ItlIwx::
iwx_allow_mcast(struct iwx_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    struct iwx_mcast_filter_cmd *cmd;
    size_t size;
    int err;
    
    size = roundup(sizeof(*cmd), 4);
    cmd = (struct iwx_mcast_filter_cmd *)malloc(size, 0, M_NOWAIT | M_ZERO);
    if (cmd == NULL)
        return ENOMEM;
    cmd->filter_own = 1;
    cmd->port_id = 0;
    cmd->count = 0;
    cmd->pass_all = 1;
    IEEE80211_ADDR_COPY(cmd->bssid, in->in_macaddr);
    
    err = iwx_send_cmd_pdu(sc, IWX_MCAST_FILTER_CMD,
                           0, size, cmd);
    ::free(cmd);
    return err;
}

int ItlIwx::
iwx_init(struct _ifnet *ifp)
{
    if (!getMainWorkLoop()->inGate()) {
        return getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
                ItlIwx *that = (ItlIwx *)arg0;
                return that->iwx_init((struct _ifnet *)arg1);
            }, this, ifp);
    }

    XYLog("%s\n", __FUNCTION__);
    struct iwx_softc *sc = (struct iwx_softc *)ifp->if_softc;
    struct ieee80211com *ic = &sc->sc_ic;
    int err, generation;
    int i;

    memset(sc->sc_tid_data, 0, sizeof(sc->sc_tid_data));
    for (i = 0; i < ARRAY_SIZE(sc->sc_tid_data); i++) {
        sc->sc_tid_data[i].qid = IWX_INVALID_QUEUE;
    }
    
    //    rw_assert_wrlock(&sc->ioctl_rwl);
    
#ifdef AIRPORT_WCL
    iwx_record_diagnostic(sc, "init-entry", __FUNCTION__, __LINE__, 0, 0);
    iwx_publish_diagnostics(sc);
    iwx_mark_init_progress(sc, "init-entry", __LINE__, 0);
#endif
    generation = ++sc->sc_generation;
    sc->sc_driver_ready = 0;
    sc->sc_mcc_notify_pending = 0;
    
    //    KASSERT(sc->task_refs.refs == 0);
    //    refcnt_init(&sc->task_refs);
    
#ifdef AIRPORT_WCL
    if (ic->ic_event_handler)
        ic->ic_event_handler(ic, IEEE80211_EVT_DRIVER_RESET_BEGIN, NULL);
#endif
    for (int attempt = 0; ; attempt++) {
        err = iwx_init_hw(sc);
        if (generation != sc->sc_generation) {
#ifdef AIRPORT_WCL
            iwx_mark_init_progress(sc, "generation-change-init-hw", __LINE__, ENXIO);
#endif
            return ENXIO;
        }
        if (!err) {
#ifdef AIRPORT_WCL
            iwx_mark_init_progress(sc, "init-hw-complete", __LINE__, 0);
#endif
            break;
        }
#ifdef AIRPORT_WCL
        iwx_mark_init_progress(sc, "init-hw-failed", __LINE__, err);
#endif
        generation = ++sc->sc_generation;
        iwx_stop_device(sc);
        if (attempt != 0 || err == ENXIO || !(ifp->if_flags & IFF_UP) ||
            (sc->sc_flags & (IWX_FLAG_RFKILL | IWX_FLAG_HW_ERR))) {
#ifdef AIRPORT_WCL
            iwx_mark_init_progress(sc, "init-return-init-hw", __LINE__, err);
#endif
            return err;
        }
        XYLog("%s: retrying firmware initialization after error %d\n", DEVNAME(sc), err);
    }
    
    if (sc->sc_nvm.sku_cap_11n_enable)
        iwx_setup_ht_rates(sc);
    
    if (sc->sc_nvm.sku_cap_11ac_enable)
        iwx_setup_vht_rates(sc);
    
    if (sc->sc_nvm.sku_cap_11ax_enable &&
        (sc->sc_device_family != IWX_DEVICE_FAMILY_AX210 || sc->sc_wifi6_plus_enabled))
        iwx_setup_he_rates(sc);
    
    ifq_clr_oactive(&ifp->if_snd);
    ifq_flush(&ifp->if_snd);
    ifp->if_flags |= IFF_RUNNING;
    if (ifp->iface && ifp->iface->getIfnet()) {
        ifnet_t netif = ifp->iface->getIfnet();
        ifnet_set_flags(netif, ifnet_flags(netif) | IFF_RUNNING, IFF_RUNNING);
    }
#ifdef AIRPORT_WCL
    iwx_mark_init_progress(sc, "interface-running", __LINE__, 0);
#endif
    
    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        ic->ic_bss->ni_chan = ic->ic_ibss_chan;
        ieee80211_new_state(ic, IEEE80211_S_RUN, -1);
        if (sc->sc_mcc_request_pending)
            iwx_add_task(sc, systq, &sc->mcc_task);
#ifdef AIRPORT_WCL
        iwx_mark_init_progress(sc, "init-return-monitor", __LINE__, 0);
#endif
        return 0;
    }
    
#ifdef AIRPORT_WCL
    iwx_mark_init_progress(sc, "wcl-driver-ready", __LINE__, 0);
    if (ic->ic_event_handler) {
        ic->ic_event_handler(ic, IEEE80211_EVT_DRIVER_READY, NULL);
        sc->sc_driver_ready = 1;
        if (sc->sc_mcc_notify_pending) {
            sc->sc_mcc_notify_pending = 0;
            ieee80211_channel_init(IC2IFP(ic));
            ieee80211_setmode(ic, static_cast<enum ieee80211_phymode>(ic->ic_curmode));
            ic->ic_event_handler(ic, IEEE80211_EVT_COUNTRY_CODE_UPDATE, NULL);
        }
    }
    if (sc->sc_mcc_request_pending)
        iwx_add_task(sc, systq, &sc->mcc_task);
    iwx_mark_init_progress(sc, "init-complete", __LINE__, 0);
    return 0;
#else
    ieee80211_begin_scan(ifp);
    
    /*
     * ieee80211_begin_scan() ends up scheduling iwx_newstate_task().
     * Wait until the transition to SCAN state has completed.
     */
    AbsoluteTime deadline;
    clock_interval_to_deadline(1, kSecondScale,
        reinterpret_cast<uint64_t *>(&deadline));
    while (ic->ic_state != IEEE80211_S_SCAN) {
        int result = getMainCommandGate()->commandSleep(&ic->ic_state, deadline, THREAD_UNINT);
        if (generation != sc->sc_generation)
            return ENXIO;
        if (result != THREAD_AWAKENED && ic->ic_state != IEEE80211_S_SCAN) {
            iwx_stop(ifp);
            return (result == THREAD_TIMED_OUT) ? EWOULDBLOCK : EINTR;
        }
    }
    if (generation != sc->sc_generation)
        return ENXIO;
#endif

#ifndef AIRPORT_WCL
    /* Legacy (non-WCL) path: WCL builds returned above after their own
     * DRIVER_READY hand-over. */
    if (sc->sc_mcc_request_pending)
        iwx_add_task(sc, systq, &sc->mcc_task);
#endif
    return 0;
}

IOReturn ItlIwx::
_iwx_start_task(OSObject *target, void *arg0, void *arg1, void *arg2, void *arg3)
{
    struct _ifnet *ifp = (struct _ifnet *)arg0;
    struct iwx_softc *sc = (struct iwx_softc *)ifp->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    struct ieee80211com *ic = &sc->sc_ic;
    struct ieee80211_node *ni;
    struct ether_header *eh;
    mbuf_t m;
    int ac = EDCA_AC_BE; /* XXX */
    
    if (!(ifp->if_flags & IFF_RUNNING) || ifq_is_oactive(&ifp->if_snd) ||
        (sc->sc_flags & (IWX_FLAG_SHUTDOWN | IWX_FLAG_TXFLUSH |
                         IWX_FLAG_HW_ERR | IWX_FLAG_RFKILL)) ||
        (ic->ic_state == IEEE80211_S_RUN && sc->ns_nstate != IEEE80211_S_RUN)) {
        return kIOReturnError;
    }
    
    for (;;) {
        /* why isn't this done per-queue? */
        if (!sc->qfullmsk.empty()) {
            ifq_set_oactive(&ifp->if_snd);
            break;
        }

        /* Leave software packets queued until firmware can accept them. */
        if (sc->sc_flags & (IWX_FLAG_TXFLUSH | IWX_FLAG_SHUTDOWN |
                            IWX_FLAG_HW_ERR | IWX_FLAG_RFKILL))
            break;
        
        /* need to send management frames even if we're not RUNning */
        m = mq_dequeue(&ic->ic_mgtq);
        if (m) {
            //            ni = m->m_pkthdr.ph_cookie;
            ni = (struct ieee80211_node *)mbuf_pkthdr_rcvif(m);
            goto sendit;
        }
        
        if (
#ifndef AIRPORT
            ic->ic_state != IEEE80211_S_RUN ||
#endif
            (ic->ic_xflags & IEEE80211_F_TX_MGMT_ONLY))
            break;
        
        m = ifq_dequeue(&ifp->if_snd);
        if (!m)
            break;
        if (mbuf_len(m) < sizeof (*eh) &&
            mbuf_pullup(&m, sizeof (*eh)) != 0) {
            ifp->netStat->outputErrors++;
            continue;
        }
#if NBPFILTER > 0
        if (ifp->if_bpf != NULL)
            bpf_mtap(ifp->if_bpf, m, BPF_DIRECTION_OUT);
#endif
        if ((m = ieee80211_encap(ifp, m, &ni)) == NULL) {
            ifp->netStat->outputErrors++;
            continue;
        }
        
    sendit:
        ;
#if NBPFILTER > 0
        if (ic->ic_rawbpf != NULL)
            bpf_mtap(ic->ic_rawbpf, m, BPF_DIRECTION_OUT);
#endif
        int txError = that->iwx_tx(sc, m, ni, ac);
        if (txError != 0) {
            ieee80211_release_node(ic, ni);
            ifp->netStat->outputErrors++;
            continue;
        }
        ifp->netStat->outputPackets++;
        
        if (ifp->if_flags & IFF_UP) {
            sc->sc_tx_timer = 15;
            ifp->if_timer = 1;
        }
    }
    
    return kIOReturnSuccess;
}

void ItlIwx::
iwx_start(struct _ifnet *ifp)
{
    struct iwx_softc *sc = (struct iwx_softc*)ifp->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
#ifdef AIRPORT_WCL
    if (that->getMainWorkLoop()->inGate()) {
        _iwx_start_task(that, &that->com.sc_ic.ic_ac.ac_if,
                        nullptr, nullptr, nullptr);
        return;
    }
    // NDRV/DLIL output callbacks must not wait on the controller command gate.
    that->iwx_add_task(sc, sc->sc_nswq, &sc->start_task);
#else
    that->getMainCommandGate()->attemptAction(_iwx_start_task, &that->com.sc_ic.ic_ac.ac_if);
#endif
}

void ItlIwx::
iwx_start_deferred(void *arg)
{
    struct iwx_softc *sc = static_cast<struct iwx_softc *>(arg);
    ItlIwx *that = container_of(sc, ItlIwx, com);
    that->getMainCommandGate()->runAction(_iwx_start_task,
        &that->com.sc_ic.ic_ac.ac_if);
}

void ItlIwx::
iwx_stop(struct _ifnet *ifp)
{
    if (!getMainWorkLoop()->inGate()) {
        getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
                ItlIwx *that = (ItlIwx *)arg0;
                that->iwx_stop((struct _ifnet *)arg1);
                return kIOReturnSuccess;
            }, this, ifp);
        return;
    }

    struct iwx_softc *sc = (struct iwx_softc *)ifp->if_softc;
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node *in = (struct iwx_node *)ic->ic_bss;
    int i, s = splnet();
    
    //    rw_assert_wrlock(&sc->ioctl_rwl);
    
#ifdef AIRPORT_WCL
    iwx_record_diagnostic(sc, "stop-entry", __FUNCTION__, __LINE__, 0, 0);
    iwx_publish_diagnostics(sc);
#endif
    sc->sc_flags |= IWX_FLAG_SHUTDOWN; /* Disallow new tasks. */
    sc->sc_generation++;
    sc->sc_mld_mac_associated = 0;
    getMainCommandGate()->commandWakeup(&sc->sc_flags);
    getMainCommandGate()->commandWakeup(&sc->sc_uc.uc_intr);
    getMainCommandGate()->commandWakeup(&sc->sc_init_complete);
    getMainCommandGate()->commandWakeup(&ic->ic_state);
    
    /* Cancel scheduled tasks and let any stale tasks finish up. */
    task_del(systq, &sc->init_task);
    iwx_del_task(sc, sc->sc_nswq, &sc->newstate_task);
    iwx_del_task(sc, sc->sc_nswq, &sc->start_task);
    iwx_del_task(sc, sc->sc_nswq, &sc->mld_link_task);
    iwx_mld_emlsr_stop(sc);
    iwx_del_task(sc, sc->sc_nswq, &sc->sc_scan_task);
    iwx_del_task(sc, sc->sc_nswq, &sc->sc_sae_join_task);
    sc->sc_sae_join_pending = 0;
    ++sc->sc_sae_join_generation;
    explicit_bzero(sc->sc_sae_join_bssid,
        sizeof(sc->sc_sae_join_bssid));
    ic->ic_sae_defer_active = 0;
#ifdef AIRPORT_WCL
    ++ic->ic_sae_generation;
    explicit_bzero(ic->ic_sae_pt, sizeof(ic->ic_sae_pt));
    explicit_bzero(ic->ic_sae_pwe, sizeof(ic->ic_sae_pwe));
    explicit_bzero(ic->ic_sae_password, sizeof(ic->ic_sae_password));
    ic->ic_sae_password_len = 0;
    ic->ic_sae_pt_valid = ic->ic_sae_pwe_valid = 0;
    ic->ic_xflags &= ~IEEE80211_F_SAE_PWE;
#endif
    iwx_scan_state_reset(sc);
    iwx_del_task(sc, systq, &sc->ba_task);
    iwx_del_task(sc, systq, &sc->mac_ctxt_task);
    iwx_del_task(sc, systq, &sc->chan_ctxt_task);
    iwx_del_task(sc, systq, &sc->mcc_task);
    KASSERT(sc->task_refs.refs >= 1, "sc->task_refs.refs >= 1");
    //    refcnt_finalize(&sc->task_refs, "iwxstop");
    
    iwx_stop_device(sc);
    
    /* Reset soft state. */
    
    ifp->if_flags &= ~IFF_RUNNING;
#ifdef AIRPORT_WCL
    // A stopped firmware scan cannot deliver its completion event.
    ic->ic_flags &= ~(IEEE80211_F_BGSCAN | IEEE80211_F_ASCAN);
    ic->ic_wcl_scan_requested = false;
    ic->ic_wcl_scan_active = ic->ic_wcl_scan_restart = false;
    ic->ic_wcl_scan_ssid_length = 0;
    if (ic->ic_event_handler)
        ic->ic_event_handler(ic, IEEE80211_EVT_DRIVER_STOPPED, NULL);
#endif

    ifq_clr_oactive(&ifp->if_snd);
    ifq_flush(&ifp->if_snd);
    
    if (in != NULL) {
        in->in_phyctxt = NULL;
        in->in_ni.ni_chw = IEEE80211_CHAN_WIDTH_20_NOHT;
        IEEE80211_ADDR_COPY(in->in_macaddr, etheranyaddr);
    }
    
    sc->sc_flags &= ~(IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN |
                      IWX_FLAG_SCAN_ABORTING);
    sc->sc_awdl_listen_active = 0;
    sc->sc_aux_roc_pending = 0;
    sc->sc_aux_roc_running = 0;
    sc->sc_aux_roc_sta = 0;
    sc->sc_p2p_mac = 0;
    sc->sc_p2p_promisc = 0;
    sc->sc_p2p_bound = 0;
    sc->sc_p2p_sta = 0;
    sc->sc_p2p_queue = 0;
    sc->sc_listener_up = 0;
    sc->sc_ic.ic_awdl_listener_chan = 0;
    sc->sc_flags &= ~IWX_FLAG_MAC_ACTIVE;
    sc->sc_flags &= ~IWX_FLAG_BINDING_ACTIVE;
    sc->sc_flags &= ~IWX_FLAG_STA_ACTIVE;
    sc->sc_flags &= ~IWX_FLAG_PHY_ACTIVE;
    sc->sc_flags &= ~IWX_FLAG_TE_ACTIVE;
    sc->sc_flags &= ~IWX_FLAG_HW_ERR;
    sc->sc_flags &= ~IWX_FLAG_TXFLUSH;

    sc->sc_rx_ba_sessions = 0;
    sc->ba_rx.start_tidmask = 0;
    sc->ba_rx.stop_tidmask = 0;
    sc->ba_tx.start_tidmask = 0;
    sc->ba_tx.stop_tidmask = 0;
    
    sc->sc_newstate(ic, IEEE80211_S_INIT, -1);
    sc->ns_nstate = IEEE80211_S_INIT;
    
    for (i = 0; i < nitems(sc->sc_rxba_data); i++) {
        struct iwx_rxba_data *rxba = &sc->sc_rxba_data[i];
        iwx_clear_reorder_buffer(sc, rxba);
    }
    
    ifp->if_timer = sc->sc_tx_timer = 0;
    sc->sc_flags &= ~IWX_FLAG_SHUTDOWN;
    
    splx(s);
}

void ItlIwx::
iwx_watchdog(struct _ifnet *ifp)
{
    struct iwx_softc *sc = (struct iwx_softc *)ifp->if_softc;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    ifp->if_timer = 0;
    if (sc->sc_tx_timer > 0) {
        if (--sc->sc_tx_timer == 0) {
            XYLog("%s: device timeout\n", DEVNAME(sc));
#ifdef IWX_DEBUG
            int i;

            /* Dump driver status (TX and RX rings) while we're here. */
            XYLog("driver status:\n");
            for (i = 0; i < IWX_MAX_QUEUES; i++) {
                struct iwx_tx_ring *ring = &sc->txq[i];
                XYLog("  tx ring %2d: qid=%-2d cur=%-3d "
                      "queued=%-3d\n",
                      i, ring->qid, ring->cur, ring->queued);
            }
            XYLog("  rx ring: cur=%d\n", sc->rxq.cur);
            XYLog("  802.11 state %s\n",
                  ieee80211_state_name[sc->sc_ic.ic_state]);

            that->iwx_nic_error(sc);
#endif
            if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0)
                iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
            ifp->netStat->outputErrors++;
            return;
        }
        ifp->if_timer = 1;
    }

    ieee80211_watchdog(ifp);
}

int ItlIwx::
iwx_ioctl(struct _ifnet *ifp, u_long cmd, caddr_t data)
{
    struct iwx_softc *sc = (struct iwx_softc *)ifp->if_softc;
    int s, err = 0, generation = sc->sc_generation;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    
    /*
     * Prevent processes from entering this function while another
     * process is tsleep'ing in it.
     */
    //    err = rw_enter(&sc->ioctl_rwl, RW_WRITE | RW_INTR);
    if (err == 0 && generation != sc->sc_generation) {
        //        rw_exit(&sc->ioctl_rwl);
        return ENXIO;
    }
    if (err)
        return err;
    s = splnet();
    
    switch (cmd) {
        case SIOCSIFADDR:
            ifp->if_flags |= IFF_UP;
            /* FALLTHROUGH */
        case SIOCSIFFLAGS:
            if (ifp->if_flags & IFF_UP) {
                if (!(ifp->if_flags & IFF_RUNNING)) {
                    err = that->iwx_init(ifp);
                }
            } else {
                if (ifp->if_flags & IFF_RUNNING)
                    that->iwx_stop(ifp);
            }
            break;
            
        default:
            err = ieee80211_ioctl(ifp, cmd, data);
    }
    
    if (err == ENETRESET) {
        err = 0;
        if ((ifp->if_flags & (IFF_UP | IFF_RUNNING)) ==
            (IFF_UP | IFF_RUNNING)) {
            that->iwx_stop(ifp);
            err = that->iwx_init(ifp);
        }
    }
    
    splx(s);
    //    rw_exit(&sc->ioctl_rwl);
    
    return err;
}

#if 1 /* usually #ifdef IWX_DEBUG but always enabled for now */
/*
 * Note: This structure is read from the device with IO accesses,
 * and the reading already does the endian conversion. As it is
 * read with uint32_t-sized accesses, any members with a different size
 * need to be ordered correctly though!
 */
struct iwx_error_event_table {
    uint32_t valid;        /* (nonzero) valid, (0) log is empty */
    uint32_t error_id;        /* type of error */
    uint32_t trm_hw_status0;    /* TRM HW status */
    uint32_t trm_hw_status1;    /* TRM HW status */
    uint32_t blink2;        /* branch link */
    uint32_t ilink1;        /* interrupt link */
    uint32_t ilink2;        /* interrupt link */
    uint32_t data1;        /* error-specific data */
    uint32_t data2;        /* error-specific data */
    uint32_t data3;        /* error-specific data */
    uint32_t bcon_time;        /* beacon timer */
    uint32_t tsf_low;        /* network timestamp function timer */
    uint32_t tsf_hi;        /* network timestamp function timer */
    uint32_t gp1;        /* GP1 timer register */
    uint32_t gp2;        /* GP2 timer register */
    uint32_t fw_rev_type;    /* firmware revision type */
    uint32_t major;        /* uCode version major */
    uint32_t minor;        /* uCode version minor */
    uint32_t hw_ver;        /* HW Silicon version */
    uint32_t brd_ver;        /* HW board version */
    uint32_t log_pc;        /* log program counter */
    uint32_t frame_ptr;        /* frame pointer */
    uint32_t stack_ptr;        /* stack pointer */
    uint32_t hcmd;        /* last host command header */
    uint32_t isr0;        /* isr status register LMPM_NIC_ISR0:
                         * rxtx_flag */
    uint32_t isr1;        /* isr status register LMPM_NIC_ISR1:
                         * host_flag */
    uint32_t isr2;        /* isr status register LMPM_NIC_ISR2:
                         * enc_flag */
    uint32_t isr3;        /* isr status register LMPM_NIC_ISR3:
                         * time_flag */
    uint32_t isr4;        /* isr status register LMPM_NIC_ISR4:
                         * wico interrupt */
    uint32_t last_cmd_id;    /* last HCMD id handled by the firmware */
    uint32_t wait_event;        /* wait event() caller address */
    uint32_t l2p_control;    /* L2pControlField */
    uint32_t l2p_duration;    /* L2pDurationField */
    uint32_t l2p_mhvalid;    /* L2pMhValidBits */
    uint32_t l2p_addr_match;    /* L2pAddrMatchStat */
    uint32_t lmpm_pmg_sel;    /* indicate which clocks are turned on
                             * (LMPM_PMG_SEL) */
    uint32_t u_timestamp;    /* indicate when the date and time of the
                             * compilation */
    uint32_t flow_handler;    /* FH read/write pointers, RX credit */
} __packed /* LOG_ERROR_TABLE_API_S_VER_3 */;

/*
 * UMAC error struct - relevant starting from family 8000 chip.
 * Note: This structure is read from the device with IO accesses,
 * and the reading already does the endian conversion. As it is
 * read with u32-sized accesses, any members with a different size
 * need to be ordered correctly though!
 */
struct iwx_umac_error_event_table {
    uint32_t valid;        /* (nonzero) valid, (0) log is empty */
    uint32_t error_id;    /* type of error */
    uint32_t blink1;    /* branch link */
    uint32_t blink2;    /* branch link */
    uint32_t ilink1;    /* interrupt link */
    uint32_t ilink2;    /* interrupt link */
    uint32_t data1;        /* error-specific data */
    uint32_t data2;        /* error-specific data */
    uint32_t data3;        /* error-specific data */
    uint32_t umac_major;
    uint32_t umac_minor;
    uint32_t frame_pointer;    /* core register 27*/
    uint32_t stack_pointer;    /* core register 28 */
    uint32_t cmd_header;    /* latest host cmd sent to UMAC */
    uint32_t nic_isr_pref;    /* ISR status register */
} __packed;

#define ERROR_START_OFFSET  (1 * sizeof(uint32_t))
#define ERROR_ELEM_SIZE     (7 * sizeof(uint32_t))

void ItlIwx::
iwx_nic_umac_error(struct iwx_softc *sc)
{
    struct iwx_umac_error_event_table table;
    uint32_t base;
    
    base = sc->sc_uc.uc_umac_error_event_table;
    
    if (base < (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ ? 0xd0000U : 0x400000U)) {
        XYLog("%s: Invalid error log pointer 0x%08x\n",
              DEVNAME(sc), base);
#ifdef AIRPORT_WCL
        sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorUm",
            "invalid-pointer");
#endif
        return;
    }

    if (iwx_read_mem(sc, base, &table, sizeof(table)/sizeof(uint32_t))) {
        XYLog("%s: reading errlog failed\n", DEVNAME(sc));
#ifdef AIRPORT_WCL
        sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorUm",
            "read-failed");
#endif
        return;
    }

    if (ERROR_START_OFFSET <= table.valid * ERROR_ELEM_SIZE) {
        XYLog("%s: Start UMAC Error Log Dump:\n", DEVNAME(sc));
        XYLog("%s: Status: 0x%x, count: %d\n", DEVNAME(sc),
              sc->sc_flags, table.valid);
    }
    
    XYLog("%s: 0x%08X | %s\n", DEVNAME(sc), table.error_id,
          iwx_desc_lookup(table.error_id));
    XYLog("%s: 0x%08X | umac branchlink1\n", DEVNAME(sc), table.blink1);
    XYLog("%s: 0x%08X | umac branchlink2\n", DEVNAME(sc), table.blink2);
    XYLog("%s: 0x%08X | umac interruptlink1\n", DEVNAME(sc), table.ilink1);
    XYLog("%s: 0x%08X | umac interruptlink2\n", DEVNAME(sc), table.ilink2);
    XYLog("%s: 0x%08X | umac data1\n", DEVNAME(sc), table.data1);
    XYLog("%s: 0x%08X | umac data2\n", DEVNAME(sc), table.data2);
    XYLog("%s: 0x%08X | umac data3\n", DEVNAME(sc), table.data3);
    XYLog("%s: 0x%08X | umac major\n", DEVNAME(sc), table.umac_major);
    XYLog("%s: 0x%08X | umac minor\n", DEVNAME(sc), table.umac_minor);
    XYLog("%s: 0x%08X | frame pointer\n", DEVNAME(sc),
          table.frame_pointer);
    XYLog("%s: 0x%08X | stack pointer\n", DEVNAME(sc),
          table.stack_pointer);
    XYLog("%s: 0x%08X | last host cmd\n", DEVNAME(sc), table.cmd_header);
    XYLog("%s: 0x%08X | isr status reg\n", DEVNAME(sc),
          table.nic_isr_pref);
#ifdef AIRPORT_WCL
    char error_umac[384];
    snprintf(error_umac, sizeof(error_umac),
        "id=0x%08x name=%s data1=0x%08x data2=0x%08x data3=0x%08x "
        "blink1=0x%08x blink2=0x%08x ilink1=0x%08x ilink2=0x%08x "
        "last_hcmd=0x%08x fp=0x%08x sp=0x%08x isr=0x%08x ucode=%u.%08x",
        table.error_id, iwx_desc_lookup(table.error_id),
        table.data1, table.data2, table.data3, table.blink1, table.blink2,
        table.ilink1, table.ilink2, table.cmd_header, table.frame_pointer,
        table.stack_pointer, table.nic_isr_pref, table.umac_major,
        table.umac_minor);
    sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorUm", error_umac);
    if (sc->sc_fw_error_count == 1)
        sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorFirstUm", error_umac);

    /*
     * Dump raw DCCM around the stack and frame pointers so the saved
     * call chain (return addresses) can be recovered offline. Only the
     * first assert is kept; later retries reuse the same stack region.
     */
    if (sc->sc_stackdump_valid == 0) {
        uint32_t spbase = (table.stack_pointer - 512) & ~3u;
        uint32_t fpbase = (table.frame_pointer - 256) & ~3u;
        if (iwx_read_mem(sc, spbase, sc->sc_stackdump, 128) == 0 &&
            iwx_read_mem(sc, fpbase, &sc->sc_stackdump[128], 64) == 0) {
            sc->sc_stackdump_base = spbase;
            sc->sc_stackdump_sp = table.stack_pointer;
            sc->sc_stackdump_fp = table.frame_pointer;
            sc->sc_stackdump_valid = 1;
            OSData *sd = OSData::withBytes(sc->sc_stackdump,
                sizeof(sc->sc_stackdump));
            sc->sc_pcitag->setProperty("AirportItlwm-StackDump", sd);
            sc->sc_pcitag->setProperty("AirportItlwm-StackDumpBase",
                spbase);
            sc->sc_pcitag->setProperty("AirportItlwm-StackDumpSP",
                table.stack_pointer);
            sc->sc_pcitag->setProperty("AirportItlwm-StackDumpFP",
                table.frame_pointer);
            sc->sc_pcitag->setProperty("AirportItlwm-StackDumpFPBase",
                fpbase);
            sd->release();
        }
    }
#endif
}

#define IWX_FW_SYSASSERT_CPU_MASK 0xf0000000
static struct {
    const char *name;
    uint8_t num;
} advanced_lookup[] = {
    { "NMI_INTERRUPT_WDG", 0x34 },
    { "SYSASSERT", 0x35 },
    { "UCODE_VERSION_MISMATCH", 0x37 },
    { "BAD_COMMAND", 0x38 },
    { "BAD_COMMAND", 0x39 },
    { "NMI_INTERRUPT_DATA_ACTION_PT", 0x3C },
    { "FATAL_ERROR", 0x3D },
    { "NMI_TRM_HW_ERR", 0x46 },
    { "NMI_INTERRUPT_TRM", 0x4C },
    { "NMI_INTERRUPT_BREAK_POINT", 0x54 },
    { "NMI_INTERRUPT_WDG_RXF_FULL", 0x5C },
    { "NMI_INTERRUPT_WDG_NO_RBD_RXF_FULL", 0x64 },
    { "NMI_INTERRUPT_HOST", 0x66 },
    { "NMI_INTERRUPT_LMAC_FATAL", 0x70 },
    { "NMI_INTERRUPT_UMAC_FATAL", 0x71 },
    { "NMI_INTERRUPT_OTHER_LMAC_FATAL", 0x73 },
    { "NMI_INTERRUPT_ACTION_PT", 0x7C },
    { "NMI_INTERRUPT_UNKNOWN", 0x84 },
    { "NMI_INTERRUPT_INST_ACTION_PT", 0x86 },
    { "ADVANCED_SYSASSERT", 0 },
};

const char *ItlIwx::
iwx_desc_lookup(uint32_t num)
{
    int i;
    
    for (i = 0; i < nitems(advanced_lookup) - 1; i++)
        if (advanced_lookup[i].num ==
            (num & ~IWX_FW_SYSASSERT_CPU_MASK))
            return advanced_lookup[i].name;
    
    /* No entry matches 'num', so it is the last: ADVANCED_SYSASSERT */
    return advanced_lookup[i].name;
}

/*
 * Support for dumping the error log seemed like a good idea ...
 * but it's mostly hex junk and the only sensible thing is the
 * hw/ucode revision (which we know anyway).  Since it's here,
 * I'll just leave it in, just in case e.g. the Intel guys want to
 * help us decipher some "ADVANCED_SYSASSERT" later.
 */
void ItlIwx::
iwx_nic_error(struct iwx_softc *sc)
{
    struct iwx_error_event_table table;
    uint32_t base;
    
    XYLog("%s: dumping device error log\n", DEVNAME(sc));
#ifdef AIRPORT_WCL
    /*
     * dmesg is a ring buffer: the dump below survives only until the next
     * few seconds of output, and a fatal assert usually arrives together
     * with a flood of recovery traffic. Mirror the fields that identify the
     * assert into the registry so a later report still has them.
     */
    sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorCount",
        ++sc->sc_fw_error_count, 32);
    char error_driver[96];
    snprintf(error_driver, sizeof(error_driver),
        "flags=0x%x state=%d ifflags=0x%x gen=%d",
        (unsigned)sc->sc_flags, sc->sc_ic.ic_state,
        (unsigned)sc->sc_ic.ic_if.if_flags, sc->sc_generation);
    sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorDriver", error_driver);
    if (sc->sc_fw_error_count == 1) {
        sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorFirstDriver", error_driver);
        if (auto setup = sc->sc_pcitag->getProperty("AirportItlwm-AWDLSetupStage"))
            sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorFirstSetupStage", setup);
    }
#endif
    base = sc->sc_uc.uc_lmac_error_event_table[0];
    if (base < (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ ? 0xd0000U : 0x400000U)) {
        XYLog("%s: Invalid error log pointer 0x%08x\n",
              DEVNAME(sc), base);
#ifdef AIRPORT_WCL
        sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorLmac",
            "invalid-pointer");
#endif
        return;
    }

    if (iwx_read_mem(sc, base, &table, sizeof(table)/sizeof(uint32_t))) {
        XYLog("%s: reading errlog failed\n", DEVNAME(sc));
#ifdef AIRPORT_WCL
        sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorLmac",
            "read-failed");
#endif
        return;
    }

    if (!table.valid) {
        XYLog("%s: errlog not found, skipping\n", DEVNAME(sc));
#ifdef AIRPORT_WCL
        sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorLmac",
            "no-errlog");
#endif
        return;
    }

    if (ERROR_START_OFFSET <= table.valid * ERROR_ELEM_SIZE) {
        XYLog("%s: Start Error Log Dump:\n", DEVNAME(sc));
        XYLog("%s: Status: 0x%x, count: %d\n", DEVNAME(sc),
              sc->sc_flags, table.valid);
    }
    
    XYLog("%s: 0x%08X | %-28s\n", DEVNAME(sc), table.error_id,
          iwx_desc_lookup(table.error_id));
    XYLog("%s: %08X | trm_hw_status0\n", DEVNAME(sc),
          table.trm_hw_status0);
    XYLog("%s: %08X | trm_hw_status1\n", DEVNAME(sc),
          table.trm_hw_status1);
    XYLog("%s: %08X | branchlink2\n", DEVNAME(sc), table.blink2);
    XYLog("%s: %08X | interruptlink1\n", DEVNAME(sc), table.ilink1);
    XYLog("%s: %08X | interruptlink2\n", DEVNAME(sc), table.ilink2);
    XYLog("%s: %08X | data1\n", DEVNAME(sc), table.data1);
    XYLog("%s: %08X | data2\n", DEVNAME(sc), table.data2);
    XYLog("%s: %08X | data3\n", DEVNAME(sc), table.data3);
    XYLog("%s: %08X | beacon time\n", DEVNAME(sc), table.bcon_time);
    XYLog("%s: %08X | tsf low\n", DEVNAME(sc), table.tsf_low);
    XYLog("%s: %08X | tsf hi\n", DEVNAME(sc), table.tsf_hi);
    XYLog("%s: %08X | time gp1\n", DEVNAME(sc), table.gp1);
    XYLog("%s: %08X | time gp2\n", DEVNAME(sc), table.gp2);
    XYLog("%s: %08X | uCode revision type\n", DEVNAME(sc),
          table.fw_rev_type);
    XYLog("%s: %08X | uCode version major\n", DEVNAME(sc),
          table.major);
    XYLog("%s: %08X | uCode version minor\n", DEVNAME(sc),
          table.minor);
    XYLog("%s: %08X | hw version\n", DEVNAME(sc), table.hw_ver);
    XYLog("%s: %08X | board version\n", DEVNAME(sc), table.brd_ver);
    XYLog("%s: %08X | hcmd\n", DEVNAME(sc), table.hcmd);
    XYLog("%s: %08X | isr0\n", DEVNAME(sc), table.isr0);
    XYLog("%s: %08X | isr1\n", DEVNAME(sc), table.isr1);
    XYLog("%s: %08X | isr2\n", DEVNAME(sc), table.isr2);
    XYLog("%s: %08X | isr3\n", DEVNAME(sc), table.isr3);
    XYLog("%s: %08X | isr4\n", DEVNAME(sc), table.isr4);
    XYLog("%s: %08X | last cmd Id\n", DEVNAME(sc), table.last_cmd_id);
    XYLog("%s: %08X | wait_event\n", DEVNAME(sc), table.wait_event);
    XYLog("%s: %08X | l2p_control\n", DEVNAME(sc), table.l2p_control);
    XYLog("%s: %08X | l2p_duration\n", DEVNAME(sc), table.l2p_duration);
    XYLog("%s: %08X | l2p_mhvalid\n", DEVNAME(sc), table.l2p_mhvalid);
    XYLog("%s: %08X | l2p_addr_match\n", DEVNAME(sc), table.l2p_addr_match);
    XYLog("%s: %08X | lmpm_pmg_sel\n", DEVNAME(sc), table.lmpm_pmg_sel);
    XYLog("%s: %08X | timestamp\n", DEVNAME(sc), table.u_timestamp);
    XYLog("%s: %08X | flow_handler\n", DEVNAME(sc), table.flow_handler);
#ifdef AIRPORT_WCL
    char error_lmac[384];
    snprintf(error_lmac, sizeof(error_lmac),
        "id=0x%08x name=%s data1=0x%08x data2=0x%08x hcmd=0x%08x "
        "last_cmd=0x%08x wait=0x%08x isr=%08x/%08x/%08x/%08x/%08x "
        "rtype=0x%x ucode=%u.%08x hw=0x%08x brd=0x%08x",
        table.error_id, iwx_desc_lookup(table.error_id),
        table.data1, table.data2, table.hcmd, table.last_cmd_id,
        table.wait_event, table.isr0, table.isr1, table.isr2, table.isr3,
        table.isr4, table.fw_rev_type, table.major, table.minor,
        table.hw_ver, table.brd_ver);
    sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorLmac", error_lmac);
    if (sc->sc_fw_error_count == 1)
        sc->sc_pcitag->setProperty("AirportItlwm-FirmwareErrorFirstLmac", error_lmac);
#endif

    if (sc->sc_uc.uc_umac_error_event_table)
        iwx_nic_umac_error(sc);
}
#endif

//#define SYNC_RESP_STRUCT(_var_, _pkt_)                    \
//do {                                    \
//    bus_dmamap_sync(sc->sc_dmat, data->map, sizeof(*(_pkt_)),    \
//        sizeof(*(_var_)), BUS_DMASYNC_POSTREAD);            \
//    _var_ = (void *)((_pkt_)+1);                    \
//} while (/*CONSTCOND*/0)
//
//#define SYNC_RESP_PTR(_ptr_, _len_, _pkt_)                \
//do {                                    \
//    bus_dmamap_sync(sc->sc_dmat, data->map, sizeof(*(_pkt_)),    \
//        sizeof(len), BUS_DMASYNC_POSTREAD);                \
//    _ptr_ = (void *)((_pkt_)+1);                    \
//} while (/*CONSTCOND*/0)

#define SYNC_RESP_STRUCT(_var_, _pkt_, t)                    \
do {                                    \
bus_dmamap_sync(sc->sc_dmat, data->map, sizeof(*(_pkt_)),    \
sizeof(*(_var_)), BUS_DMASYNC_POSTREAD);            \
_var_ = (t)((_pkt_)+1);                    \
} while (/*CONSTCOND*/0)

int ItlIwx::
iwx_rx_pkt_valid(struct iwx_rx_packet *pkt)
{
    int qid, idx, code;
    
    qid = pkt->hdr.qid & ~0x80;
    idx = pkt->hdr.idx;
    code = IWX_WIDE_ID(pkt->hdr.group_id, pkt->hdr.cmd);
    
    return (!(qid == 0 && idx == 0 && code == 0) &&
            pkt->len_n_flags != htole32(IWX_FH_RSCSR_FRAME_INVALID));
}

/**
 * struct iwl_pnvm_init_complete_ntfy - PNVM initialization complete
 * @status: PNVM image loading status
 */
struct iwl_pnvm_init_complete_ntfy {
    uint32_t status;
} __packed; /* PNVM_INIT_COMPLETE_NTFY_S_VER_1 */

static void
iwx_record_pnvm_notification(struct iwx_softc *sc, struct iwx_rx_packet *pkt)
{
    struct iwl_pnvm_init_complete_ntfy *pnvm_ntf;
    sc->sc_pnvm_payload_len = (uint32_t)iwx_rx_packet_payload_len(pkt);
    sc->sc_pnvm_status = UINT32_MAX;
    if (sc->sc_pnvm_payload_len == sizeof(*pnvm_ntf)) {
        pnvm_ntf = (struct iwl_pnvm_init_complete_ntfy *)pkt->data;
        sc->sc_pnvm_status = le32toh(pnvm_ntf->status);
    }
}

/*
 * Number of bytes of an RX buffer that iwx_rx_pkt() will consume. Must
 * stop exactly where the packet loop in iwx_rx_pkt() stops; the bytes
 * after this point are zeroed instead of copied from the bounce buffer.
 */
size_t ItlIwx::
iwx_rx_buf_used(struct iwx_softc *sc, const uint8_t *buf)
{
    struct iwx_rx_packet *pkt;
    const size_t minsz = sizeof(pkt->len_n_flags) + sizeof(pkt->hdr);
    uint32_t offset = 0, len;

    while (offset + minsz < IWX_RBUF_SIZE) {
        pkt = (struct iwx_rx_packet *)(buf + offset);
        if (!iwx_rx_pkt_valid(pkt))
            break;
        len = sizeof(pkt->len_n_flags) + iwx_rx_packet_len(pkt);
        if (len < minsz || len > (IWX_RBUF_SIZE - offset))
            break;
        offset += roundup(len, IWX_FH_RSCSR_FRAME_ALIGN);
        if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
            break;
    }
    return MIN(offset, IWX_RBUF_SIZE);
}

void ItlIwx::
iwx_rx_pkt(struct iwx_softc *sc, struct iwx_rx_data *data, struct mbuf_list *ml)
{
    struct _ifnet *ifp = IC2IFP(&sc->sc_ic);
    struct iwx_rx_packet *pkt, *nextpkt;
    uint32_t offset = 0, nextoff = 0, nmpdu = 0, len;
    mbuf_t m0, m;
    const size_t minsz = sizeof(pkt->len_n_flags) + sizeof(pkt->hdr);
    int qid, idx, code, handled;
    const int generation = sc->sc_generation;
    const uint64_t cookie = sc->sc_rx_service_cookie;
    
    //    bus_dmamap_sync(sc->sc_dmat, data->map, 0, IWX_RBUF_SIZE,
    //        BUS_DMASYNC_POSTREAD);
    
    const uint8_t *rxbuf = (const uint8_t *)bus_dmamap_rx_data(data->map, IWX_RBUF_SIZE);
    if (rxbuf) {
        /* Copy only the packets the firmware wrote, zero the rest. */
        if (!bus_dmamap_read_used(data->map, data->m,
            iwx_rx_buf_used(sc, rxbuf), IWX_RBUF_SIZE)) {
            ifp->netStat->inputErrors++;
            return;
        }
    } else if (!bus_dmamap_read(data->map, data->m, IWX_RBUF_SIZE)) {
        ifp->netStat->inputErrors++;
        return;
    }
    m0 = data->m;
    while (m0 && offset + minsz < IWX_RBUF_SIZE) {
        handled = 1;
        pkt = (struct iwx_rx_packet *)((uint8_t*)mbuf_data(m0) + offset);
        qid = pkt->hdr.qid;
        idx = pkt->hdr.idx;
        
        code = IWX_WIDE_ID(pkt->hdr.group_id, pkt->hdr.cmd);
        
        DPRINTFN(3, ("%s gid=%d cmd=%d code=0x%02x qid=%d idx=%d packet_len=%d payload_len=%d\n", __FUNCTION__, pkt->hdr.group_id, pkt->hdr.cmd, code, qid, idx, iwx_rx_packet_len(pkt), iwx_rx_packet_payload_len(pkt)));
        
        if (!iwx_rx_pkt_valid(pkt))
            break;
#ifdef AIRPORT_WCL
        iwx_record_diagnostic(sc, "rx-packet", __FUNCTION__, __LINE__, 0,
            code, -1, -1, pkt);
        if (!(qid & 0x80) && qid == IWX_DQA_CMD_QUEUE &&
            idx < sc->txq[qid].ring_count &&
            (sc->txq[qid].data[idx].flags & IWX_TXDATA_FLAG_CMD_PENDING)) {
            uint32_t context_code = IWX_WIDE_ID(pkt->hdr.group_id & ~(uint32_t)IWX_CMD_FAILED_MSK, pkt->hdr.cmd);
            if (context_code == IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_MAC_CONFIG_CMD) ||
                context_code == IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_LINK_CONFIG_CMD) ||
                context_code == IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_STA_CONFIG_CMD))
                iwx_record_diagnostic(sc, "context-response", __FUNCTION__, __LINE__,
                    (pkt->hdr.group_id & IWX_CMD_FAILED_MSK) ? EIO : 0,
                    context_code, -1, -1, pkt);
        }
#endif
        
        /*
         * Non-migrated group 0 host commands keep group_id = 0 (they are
         * sent with the wide header but the group is not rewritten), so the
         * response's pkt->hdr.group_id is 0 and code = WIDE_ID(0, opcode)
         * equals the raw opcode. No LONG_GROUP -> legacy conversion needed.
         */

        len = sizeof(pkt->len_n_flags) + iwx_rx_packet_len(pkt);
        if (len < minsz || len > (IWX_RBUF_SIZE - offset))
            break;
        
        if (code == IWX_REPLY_RX_MPDU_CMD && ++nmpdu == 1) {
            /* Take mbuf m0 off the RX ring. */
            if (iwx_rx_addbuf(sc, IWX_RBUF_SIZE, (int)(data - sc->rxq.data))) {
                ifp->netStat->inputErrors++;
                break;
            }
            KASSERT(data->m != m0, "data->m != m0");
        }
        
        switch (code) {
            case IWX_REPLY_RX_PHY_CMD:
                iwx_rx_rx_phy_cmd(sc, pkt, data);
                break;
                
            case IWX_REPLY_RX_MPDU_CMD: {
                nextoff = offset +
                roundup(len, IWX_FH_RSCSR_FRAME_ALIGN);
                nextpkt = (struct iwx_rx_packet *)
                ((uint8_t*)mbuf_data(m0) + nextoff);
                if (nextoff + minsz >= IWX_RBUF_SIZE ||
                    !iwx_rx_pkt_valid(nextpkt)) {
                    /* No need to copy last frame in buffer. */
                    if (offset > 0)
                        mbuf_adj(m0, offset);
                    iwx_rx_mpdu_mq(sc, m0, pkt->data,
                        iwx_rx_packet_payload_len(pkt), ml);
                    m0 = NULL; /* stack owns m0 now; abort loop */
                } else {
                    /*
                     * Create an mbuf which points to the current
                     * packet. Always copy from offset zero to
                     * preserve m_pkthdr.
                     */
                    mbuf_copym(m0, 0, MBUF_COPYALL, MBUF_DONTWAIT, &m);
                    if (m == NULL) {
                        ifp->netStat->inputErrors++;
                        mbuf_freem(m0);
                        m0 = NULL;
                        break;
                    }
                    mbuf_adj(m, offset);
                    iwx_rx_mpdu_mq(sc, m, pkt->data,
                        iwx_rx_packet_payload_len(pkt), ml);
                }
                break;
            }
            case IWX_BA_NOTIF:
                iwx_rx_tx_ba_notif(sc, pkt, data);
                break;
                
            case IWX_TX_CMD:
                iwx_rx_tx_cmd(sc, pkt, data);
                break;
                
            case IWX_MISSED_BEACONS_NOTIFICATION:
                iwx_rx_bmiss(sc, pkt, data);
                break;
                
            case IWX_MFUART_LOAD_NOTIFICATION:
                break;
                
            case IWX_ALIVE: {
                struct iwx_alive_resp_v4 *resp4;
                struct iwx_alive_resp_v5 *resp5;
                uint8_t alive_ver = iwx_lookup_notif_ver(sc, IWX_LEGACY_GROUP, IWX_ALIVE);
                size_t alive_len = iwx_rx_packet_payload_len(pkt);
                sc->sc_uc.uc_ok = 0;
                sc->sc_pcitag->setProperty("AirportItlwm-Fw89AliveNotifVer", alive_ver, 32);
                sc->sc_pcitag->setProperty("AirportItlwm-Fw89AlivePayloadLen", (uint32_t)alive_len, 32);
                if (alive_len != sizeof(*resp4) && alive_len != sizeof(*resp5) &&
                    !((alive_ver == 6 || alive_ver == 7) && alive_len == sizeof(struct iwx_alive_resp_v6)) &&
                    !(alive_ver == 8 && alive_len == sizeof(struct iwx_alive_resp_v7))) {
                    XYLog("Invalid ALIVE payload: version %u size %zu\n", alive_ver, alive_len);
                    sc->sc_uc.uc_intr = 1;
                    getMainCommandGate()->commandWakeup(&sc->sc_uc.uc_intr);
                    break;
                }
                
                DPRINTF(("%s: firmware alive, size=%d\n", __FUNCTION__, iwx_rx_packet_payload_len(pkt)));
                if (iwx_rx_packet_payload_len(pkt) == sizeof(*resp4)) {
                    SYNC_RESP_STRUCT(resp4, pkt, struct iwx_alive_resp_v4 *);
                    sc->sc_uc.uc_lmac_error_event_table[0] = le32toh(
                                                                     resp4->lmac_data[0].dbg_ptrs.error_event_table_ptr);
                    sc->sc_uc.uc_lmac_error_event_table[1] = le32toh(
                                                                     resp4->lmac_data[1].dbg_ptrs.error_event_table_ptr);
                    sc->sc_uc.uc_log_event_table = le32toh(
                                                           resp4->lmac_data[0].dbg_ptrs.log_event_table_ptr);
                    sc->sc_uc.uc_umac_error_event_table = le32toh(
                                                                  resp4->umac_data.dbg_ptrs.error_info_addr);
                    if (resp4->status == IWX_ALIVE_STATUS_OK)
                        sc->sc_uc.uc_ok = 1;
                    else
                        sc->sc_uc.uc_ok = 0;
                } else {
                    SYNC_RESP_STRUCT(resp5, pkt, struct iwx_alive_resp_v5 *);
                    sc->sc_uc.uc_lmac_error_event_table[0] = le32toh(
                                                                     resp5->lmac_data[0].dbg_ptrs.error_event_table_ptr);
                    sc->sc_uc.uc_lmac_error_event_table[1] = le32toh(
                                                                     resp5->lmac_data[1].dbg_ptrs.error_event_table_ptr);
                    sc->sc_uc.uc_log_event_table = le32toh(
                                                           resp5->lmac_data[0].dbg_ptrs.log_event_table_ptr);
                    sc->sc_uc.uc_umac_error_event_table = le32toh(
                                                                  resp5->umac_data.dbg_ptrs.error_info_addr);
                    if (resp5->status == IWX_ALIVE_STATUS_OK)
                        sc->sc_uc.uc_ok = 1;
                    else
                        sc->sc_uc.uc_ok = 0;
                    
                    sc->sku_id[0] = le32toh(resp5->sku_id.data[0]);
                    sc->sku_id[1] = le32toh(resp5->sku_id.data[1]);
                    sc->sku_id[2] = le32toh(resp5->sku_id.data[2]);
                    
                    XYLog("Got sku_id: 0x0%x 0x0%x 0x0%x\n",
                                 sc->sku_id[0],
                                 sc->sku_id[1],
                                 sc->sku_id[2]);
                }
                
                sc->sc_uc.uc_intr = 1;
                getMainCommandGate()->commandWakeup(&sc->sc_uc.uc_intr);
                break;
            }
                
            case IWX_STATISTICS_NOTIFICATION: {
                struct iwx_notif_statistics *stats;
                struct iwx_notif_statistics_v11 *stats_v11;
                if (isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_NEW_RX_STATS)) {
                    SYNC_RESP_STRUCT(stats, pkt, struct iwx_notif_statistics *);
                    sc->sc_noise = iwx_get_noise((uint8_t *)&stats->rx.general.beacon_silence_rssi_a);
                } else {
                    SYNC_RESP_STRUCT(stats_v11, pkt, struct iwx_notif_statistics_v11 *);
                    sc->sc_noise = iwx_get_noise((uint8_t *)&stats_v11->rx.general.beacon_silence_rssi_a);
                }
                break;
            }
                
            case IWX_DTS_MEASUREMENT_NOTIFICATION:
            case IWX_WIDE_ID(IWX_PHY_OPS_GROUP,
                             IWX_DTS_MEASUREMENT_NOTIF_WIDE):
            case IWX_WIDE_ID(IWX_PHY_OPS_GROUP,
                             IWX_TEMP_REPORTING_THRESHOLDS_CMD):
                break;
                
            case IWX_WIDE_ID(IWX_PHY_OPS_GROUP,
                             IWX_CT_KILL_NOTIFICATION): {
                struct iwx_ct_kill_notif *notif;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_ct_kill_notif *);
                XYLog("%s: device at critical temperature (%u degC), "
                       "stopping device\n",
                       DEVNAME(sc), le16toh(notif->temperature));
                sc->sc_flags |= IWX_FLAG_HW_ERR;
                iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
                break;
            }
                
            case IWX_WIDE_ID(IWX_REGULATORY_AND_NVM_GROUP,
                IWX_NVM_GET_INFO):
            case IWX_ADD_STA_KEY:
            case IWX_PHY_CONFIGURATION_CMD:
            case IWX_TX_ANT_CONFIGURATION_CMD:
            case IWX_ADD_STA:
            case IWX_MAC_CONTEXT_CMD:
            case IWX_REPLY_SF_CFG_CMD:
            case IWX_POWER_TABLE_CMD:
            case IWX_LTR_CONFIG:
            case IWX_PHY_CONTEXT_CMD:
            case IWX_BINDING_CONTEXT_CMD:
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_SCAN_CFG_CMD):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_SCAN_REQ_UMAC):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_SCAN_ABORT_UMAC):
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_SESSION_PROTECTION_CMD):
            case IWX_REPLY_BEACON_FILTERING_CMD:
            case IWX_MAC_PM_POWER_TABLE:
            case IWX_TIME_QUOTA_CMD:
            case IWX_REMOVE_STA:
            case IWX_TXPATH_FLUSH:
            case IWX_BT_CONFIG:
            case IWX_MCC_UPDATE_CMD:
            case IWX_TIME_EVENT_CMD:
            case IWX_STATISTICS_CMD:
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_MAC_CONFIG_CMD):
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_LINK_CONFIG_CMD):
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_STA_CONFIG_CMD):
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_STA_REMOVE_CMD):
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_AUX_STA_CMD):
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_ROC_CMD):
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_MLD_SEC_KEY_CMD):
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_MLD_SCD_QUEUE_CONFIG_CMD):
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_MLD_RX_BAID_CONFIG_CMD):
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_MLD_RLC_CONFIG_CMD):
            /*
             * Group 0 commands that the TLV48 smart-routing migrates into the
             * LONG_GROUP are answered with group_id = LONG_GROUP. Match the
             * wide response ids so their payload is copied into the synchronous
             * command's response buffer; otherwise WANT_RESP callers get a
             * zeroed buffer and fail (e.g. MCC_UPDATE_CMD).
             */
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_POWER_TABLE_CMD):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_TXPATH_FLUSH):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_MAC_PM_POWER_TABLE):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_MAC_CONTEXT_CMD):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_MCC_UPDATE_CMD):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_REPLY_SF_CFG_CMD):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_LTR_CONFIG):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_REPLY_BEACON_FILTERING_CMD):
            case IWX_WIDE_ID(IWX_LONG_GROUP, IWX_BT_CONFIG):
            case IWX_SCD_QUEUE_CFG: {
                size_t pkt_len;
                
                if (qid != IWX_DQA_CMD_QUEUE ||
                    idx >= sc->txq[IWX_DQA_CMD_QUEUE].ring_count ||
                    !(sc->txq[IWX_DQA_CMD_QUEUE].data[idx].flags & IWX_TXDATA_FLAG_CMD_PENDING) ||
                    sc->sc_cmd_resp_pkt[idx] == NULL)
                    break;
                
                //            bus_dmamap_sync(sc->sc_dmat, data->map, 0,
                //                sizeof(*pkt), BUS_DMASYNC_POSTREAD);
                
                pkt_len = sizeof(pkt->len_n_flags) +
                iwx_rx_packet_len(pkt);
                
                if ((pkt->hdr.group_id & IWX_CMD_FAILED_MSK) ||
                    pkt_len < sizeof(*pkt) ||
                    pkt_len > sc->sc_cmd_resp_len[idx]) {
                    ::free(sc->sc_cmd_resp_pkt[idx]);
                    sc->sc_cmd_resp_pkt[idx] = NULL;
                    break;
                }
                
                //            bus_dmamap_sync(sc->sc_dmat, data->map, sizeof(*pkt),
                //                pkt_len - sizeof(*pkt), BUS_DMASYNC_POSTREAD);
                memcpy(sc->sc_cmd_resp_pkt[idx], pkt, pkt_len);
                break;
            }
                
            case IWX_WIDE_ID(IWX_REGULATORY_AND_NVM_GROUP, IWX_PNVM_INIT_COMPLETE_NTFY): {
                iwx_record_pnvm_notification(sc, pkt);
                sc->sc_init_complete |= IWX_PNVM_COMPLETE;
                getMainCommandGate()->commandWakeup(&sc->sc_init_complete);
                XYLog("PNVM complete notification length %u status 0x%0x\n",
                      sc->sc_pnvm_payload_len, sc->sc_pnvm_status);
                break;
            }
                
            case IWX_INIT_COMPLETE_NOTIF:
                sc->sc_init_complete |= IWX_INIT_COMPLETE;
                getMainCommandGate()->commandWakeup(&sc->sc_init_complete);
                break;
                
            case IWX_SCAN_COMPLETE_UMAC: {
                struct iwx_umac_scan_complete *notif;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_umac_scan_complete *);
                char completeState[128];
                snprintf(completeState, sizeof(completeState),
                    "uid=%u schedule=%u iter=%u status=%u ebs=%u",
                    le32toh(notif->uid), notif->last_schedule, notif->last_iter,
                    notif->status, notif->ebs_status);
                sc->sc_pcitag->setProperty("AirportItlwm-ScanV17Complete",
                    completeState);
                if (le32toh(notif->uid) == IWX_AWDL_LISTEN_UID) {
                    sc->sc_awdl_listen_active = 0;
                    sc->sc_ic.ic_awdl_listen_done++;
                    break;
                }
                if (le32toh(notif->uid) == 0)
                    iwx_endscan(sc, notif->status, true);
                break;
            }
                
            case IWX_SCAN_ITERATION_COMPLETE_UMAC: {
                struct iwx_umac_scan_iter_complete_notif *notif;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_umac_scan_iter_complete_notif *);
                if (le32toh(notif->uid) == IWX_AWDL_LISTEN_UID)
                    break;
                if (!sc->sc_use_mld_api && !sc->sc_scan_active &&
                    !(sc->sc_flags & IWX_FLAG_SCAN_ABORTING))
                    iwx_endscan(sc, IWX_SCAN_OFFLOAD_COMPLETED, true);
                break;
            }
                
            case IWX_MCC_CHUB_UPDATE_CMD: {
                struct iwx_mcc_chub_notif *notif;
                OSNumber *chubNumber;
                OSString *chubMccString;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_mcc_chub_notif *);
                /* A domain the firmware took from the host is not replaced
                 * by what access points announce (Eric semantics). */
                if (sc->sc_mcc_fixed)
                    break;
                uint16_t mcc = le16toh(notif->mcc);
                uint8_t chubSource = notif->source_id;
                char alpha2[3] = {
                    static_cast<char>((mcc >> 8) & 0xff),
                    static_cast<char>(mcc & 0xff),
                    '\0'
                };
                sc->sc_chub_notification_count++;
                chubNumber = OSNumber::withNumber(
                    sc->sc_chub_notification_count, 32);
                if (chubNumber != NULL) {
                    sc->sc_pcitag->setProperty(
                        "AirportItlwm-CHUBNotificationCount", chubNumber);
                    chubNumber->release();
                }
                chubMccString = OSString::withCString(alpha2);
                if (chubMccString != NULL) {
                    sc->sc_pcitag->setProperty(
                        "AirportItlwm-LastCHUBMCC", chubMccString);
                    chubMccString->release();
                }
                chubNumber = OSNumber::withNumber(chubSource, 32);
                if (chubNumber != NULL) {
                    sc->sc_pcitag->setProperty(
                        "AirportItlwm-LastCHUBSource", chubNumber);
                    chubNumber->release();
                }
                if (iwx_valid_mcc(alpha2)) {
                    int s = splnet();
                    memcpy(sc->sc_mcc_request, alpha2, sizeof(alpha2));
                    sc->sc_mcc_source = notif->source_id;
                    sc->sc_mcc_request_pending = 1;
                    splx(s);
                    iwx_add_task(sc, systq, &sc->mcc_task);
                } else {
                    sc->sc_chub_invalid_count++;
                    chubNumber = OSNumber::withNumber(
                        sc->sc_chub_invalid_count, 32);
                    if (chubNumber != NULL) {
                        sc->sc_pcitag->setProperty(
                            "AirportItlwm-CHUBInvalidCount", chubNumber);
                        chubNumber->release();
                    }
                }
                break;
            }
                
            case IWX_REPLY_ERROR: {
                struct iwx_error_resp *resp;
                SYNC_RESP_STRUCT(resp, pkt, struct iwx_error_resp *);
                XYLog("%s: firmware error 0x%x, cmd 0x%x\n",
                      DEVNAME(sc), le32toh(resp->error_type),
                      resp->cmd_id);
                break;
            }
                
            case IWX_HOT_SPOT_CMD: {
                /* Async aux ROC response: carries the time event uid. */
                struct iwx_hs20_roc_res *res;
                sc->sc_aux_roc_pending = 0;
                if ((pkt->hdr.group_id & IWX_CMD_FAILED_MSK) ||
                    iwx_rx_packet_payload_len(pkt) < sizeof(*res)) {
                    sc->sc_aux_roc_resp_err++;
                    iwx_aux_roc_sync_counters(sc);
                    break;
                }
                SYNC_RESP_STRUCT(res, pkt, struct iwx_hs20_roc_res *);
                if (le32toh(res->status) != 0) {
                    sc->sc_aux_roc_resp_err++;
                } else {
                    sc->sc_aux_roc_uid = le32toh(res->event_unique_id);
                    sc->sc_aux_roc_running = 1;     /* until its TE END */
                }
                iwx_aux_roc_sync_counters(sc);
                break;
            }
                
            case IWX_TIME_EVENT_NOTIFICATION: {
                struct iwx_time_event_notif *notif;
                uint32_t action;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_time_event_notif *);
                
                if (sc->sc_aux_roc_running &&
                    sc->sc_aux_roc_uid == le32toh(notif->unique_id)) {
                    action = le32toh(notif->action);
                    if (!le32toh(notif->status)) {
                        sc->sc_aux_roc_not_sched++;
                        sc->sc_aux_roc_running = 0;
                        sc->sc_awdl_listen_active = 0;
                    } else if (action & IWX_TE_V2_NOTIF_HOST_EVENT_END) {
                        uint32_t us = le32toh(notif->timestamp) - sc->sc_aux_roc_start_gp2;
                        struct ieee80211com *ric = &sc->sc_ic;
                        ric->ic_awdl_roc_last_us = us;
                        if (!ric->ic_awdl_roc_min_us || us < ric->ic_awdl_roc_min_us)
                            ric->ic_awdl_roc_min_us = us;
                        if (us > ric->ic_awdl_roc_max_us)
                            ric->ic_awdl_roc_max_us = us;
                        sc->sc_aux_roc_ended++;
                        sc->sc_aux_roc_running = 0;
                        sc->sc_awdl_listen_active = 0;
                        sc->sc_ic.ic_awdl_listen_done++;
                    } else if (action & IWX_TE_V2_NOTIF_HOST_EVENT_START) {
                        sc->sc_aux_roc_started++;
                        sc->sc_aux_roc_start_gp2 = le32toh(notif->timestamp);
                        sc->sc_ic.ic_awdl_roc_delay_us =
                            sc->sc_aux_roc_start_gp2 - sc->sc_aux_roc_apply_gp2;
                        /* Count rx on the ROC channel from here (see rx path). */
                        sc->sc_awdl_listen_active = 1;
                    }
                    iwx_aux_roc_sync_counters(sc);
                    break;
                }
                if (sc->sc_time_event_uid != le32toh(notif->unique_id))
                    break;
                action = le32toh(notif->action);
                if (action & IWX_TE_V2_NOTIF_HOST_EVENT_END)
                    sc->sc_flags &= ~IWX_FLAG_TE_ACTIVE;
                break;
            }
                
            case IWX_WIDE_ID(IWX_SYSTEM_GROUP,
                             IWX_FSEQ_VER_MISMATCH_NOTIFICATION):
                break;
                
                /*
                 * Firmware versions 21 and 22 generate some DEBUG_LOG_MSG
                 * messages. Just ignore them for now.
                 */
            case IWX_DEBUG_LOG_MSG:
                break;
                
            case IWX_MCAST_FILTER_CMD:
                break;
                
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_DQA_ENABLE_CMD):
                break;
                
            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SOC_CONFIGURATION_CMD):
                break;
                
            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_INIT_EXTENDED_CFG_CMD):
                break;
                
            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SHARED_MEM_CFG_CMD):
                break;
                
            case IWX_WIDE_ID(IWX_REGULATORY_AND_NVM_GROUP,
                             IWX_NVM_ACCESS_COMPLETE):
                break;
                
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_RX_NO_DATA_NOTIF):
                break; /* happens in monitor mode; ignore for now */
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_TLC_MNG_CONFIG_CMD):
                break;
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_STA_HE_CTXT_CMD):
                /* Empty command ACK; complete the synchronous HE setup below. */
                break;

            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_BEACON_FILTER_IN_NOTIF):
                iwx_mld_handle_beacon_filter_notif(sc, pkt);
                break;

            case IWX_WIDE_ID(IWX_STATISTICS_GROUP, IWX_STATISTICS_OPER_NOTIF):
                iwx_mld_handle_stats_oper_notif(sc, pkt);
                break;

            case IWX_WIDE_ID(IWX_STATISTICS_GROUP, IWX_STATISTICS_OPER_PART1_NOTIF):
            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SYSTEM_STATISTICS_END_NOTIF):
                break;

            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_EMLSR_MODE_NOTIF): {
                uint8_t version = iwx_lookup_notif_ver(sc,
                    IWX_DATA_PATH_GROUP, IWX_EMLSR_MODE_NOTIF);
                size_t payload_len = iwx_rx_packet_payload_len(pkt);
                uint32_t action;
                uint8_t active_link;

                if (!sc->sc_ic.ic_mld_emlsr_supported ||
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
                    !sc->sc_ic.ic_mld_emlsr_peer_supported ||
#endif
                    !sc->sc_mld_active_links)
                    break;
                if (version == 1 &&
                    payload_len == sizeof(struct iwx_esr_mode_notif_v1)) {
                    struct iwx_esr_mode_notif_v1 *notif =
                        (struct iwx_esr_mode_notif_v1 *)pkt->data;
                    action = le32toh(notif->action);
                } else if (version == 2 &&
                    payload_len == sizeof(struct iwx_esr_mode_notif)) {
                    struct iwx_esr_mode_notif *notif =
                        (struct iwx_esr_mode_notif *)pkt->data;
                    action = le32toh(notif->action);
                } else {
                    XYLog("Invalid EMLSR_MODE_NOTIF version=%u length=%zu\n",
                        version, payload_len);
                    break;
                }
                active_link = sc->sc_mld_primary_link;
                if (active_link >= IWX_MLD_MAX_LINKS ||
                    !(sc->sc_mld_active_links & (1U << active_link)))
                    active_link = __builtin_ctz((unsigned)sc->sc_mld_active_links);
                switch (action) {
                case IWX_ESR_RECOMMEND_LEAVE:
                    iwx_mld_exit_emlsr(sc, IWX_MLD_EMLSR_EXIT_FW_REQUEST);
                    break;
                case IWX_ESR_FORCE_LEAVE:
                    XYLog("Unexpected EMLSR force-leave notification\n");
                    break;
                case IWX_ESR_RECOMMEND_ENTER:
                    /* iwlmld enters EMLSR by its own decision, never on this. */
                    XYLog("Unexpected EMLSR enter recommendation\n");
                    break;
                default:

                    XYLog("Unknown EMLSR mode action %u\n", action);
                    break;
                }
                break;
            }

            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_EMLSR_TRANS_FAIL_NOTIF): {
                struct iwx_esr_trans_fail_notif *notif;
                uint32_t link_id, activation;

                if (!sc->sc_ic.ic_mld_emlsr_supported ||
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
                    !sc->sc_ic.ic_mld_emlsr_peer_supported ||
#endif
                    iwx_lookup_notif_ver(sc, IWX_MAC_CONF_GROUP,
                        IWX_EMLSR_TRANS_FAIL_NOTIF) != 1 ||
                    iwx_rx_packet_payload_len(pkt) != sizeof(*notif))
                    break;
                notif = (struct iwx_esr_trans_fail_notif *)pkt->data;
                link_id = le32toh(notif->link_id);
                activation = le32toh(notif->activation);
                if (link_id >= IWX_MLD_MAX_LINKS ||
                    sc->sc_mld_sta_ids[link_id] == 0xff ||
                    !(sc->sc_mld_sta_mask &
                        (1U << sc->sc_mld_sta_ids[link_id]))) {
                    XYLog("EMLSR transition failure references unknown link %u\n",
                        link_id);
                    break;
                }
                iwx_mld_schedule_active_links(sc, 1U << link_id, link_id,
                    false, activation == 0);
                if (activation != 0)
                    iwx_mld_note_emlsr_exit(sc, IWX_MLD_EMLSR_EXIT_FAIL_ENTRY);
                break;
            }
                
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP,
                             IWX_TLC_MNG_UPDATE_NOTIF): {
                struct iwx_tlc_update_notif *notif;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_tlc_update_notif *);
                if (iwx_rx_packet_payload_len(pkt) == sizeof(*notif))
                    iwx_rs_update(sc, notif);
                break;
            }
                
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MLD_ROC_NOTIF):
                iwx_mld_roc_notif(sc, pkt);
                break;

            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_SESSION_PROTECTION_NOTIF): {
                struct iwx_session_prot_notif *notif;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_session_prot_notif *);
                if (le32toh(notif->mac_id) == IWX_P2P_MAC_ID) {
                    iwx_p2p_roc_event(sc, le32toh(notif->status), le32toh(notif->start));
                    break;
                }
                if (!notif->status) {
                    XYLog("Session protection failure\n");
                    sc->sc_flags &= ~IWX_FLAG_TE_ACTIVE;
                    break;
                }
                if (!notif->start) {
                    /*
                     * By now, we should have finished association
                     * and know the dtim period.
                     */
                    sc->sc_flags &= ~IWX_FLAG_TE_ACTIVE;
                    XYLog("%s finish association\n", __FUNCTION__);
                }
                break;
            }
            
            case IWX_WIDE_ID(IWX_LEGACY_GROUP, IWX_FRAME_RELEASE): {
                struct iwx_frame_release *release;
                if (iwx_rx_packet_payload_len(pkt) < sizeof(*release))
                    break;
                SYNC_RESP_STRUCT(release, pkt, struct iwx_frame_release *);
                unsigned int baid = release->baid;
                unsigned int nssn = le16toh(release->nssn) & 0xfff;
                if (baid >= nitems(sc->sc_rxba_data))
                    break;
                struct iwx_rxba_data *rxba = &sc->sc_rxba_data[baid];
                if (rxba->baid != baid || rxba->reorder_buf.removed ||
                    rxba->reorder_buf.buf_size == 0)
                    break;
                iwx_release_frames(sc, sc->sc_ic.ic_bss, rxba,
                    &rxba->reorder_buf, nssn, ml);
                break;
            }
            case IWX_WIDE_ID(IWX_LEGACY_GROUP, IWX_BAR_FRAME_RELEASE): {
                struct iwx_bar_frame_release *release;
                if (iwx_rx_packet_payload_len(pkt) < sizeof(*release))
                    break;
                SYNC_RESP_STRUCT(release, pkt, struct iwx_bar_frame_release *);
                unsigned int baid = le32_get_bits(release->ba_info,
                                  IWX_BAR_FRAME_RELEASE_BAID_MASK);
                unsigned int nssn = le32_get_bits(release->ba_info,
                                  IWX_BAR_FRAME_RELEASE_NSSN_MASK);
                unsigned int sta_id = le32_get_bits(release->sta_tid,
                                    IWX_BAR_FRAME_RELEASE_STA_MASK);
                unsigned int tid = le32_get_bits(release->sta_tid,
                                 IWX_BAR_FRAME_RELEASE_TID_MASK);
                struct iwx_rxba_data *baid_data;
                
                if (baid == IWX_RX_REORDER_DATA_INVALID_BAID || baid >= IWX_MAX_BAID)
                    break;
                
                baid_data = &sc->sc_rxba_data[baid];
                
                if (baid_data->baid != baid) {
                    DPRINTFN(1, ("Got valid BAID %d but not allocated, invalid BAR release!\n",
                     baid));
                    break;
                }
                
                if (tid != baid_data->tid || sta_id >= 32 ||
                    !(baid_data->sta_mask & (1U << sta_id))) {
                    DPRINTFN(1, ("baid 0x%x is mapped to sta mask:0x%x tid:%d, but BAR release received for sta:%d tid:%d\n",
                                 baid, baid_data->sta_mask, baid_data->tid, sta_id,
                                 tid));
                    break;
                }
                
                iwx_release_frames(sc, sc->sc_ic.ic_bss, baid_data, &baid_data->reorder_buf, nssn, ml);
                
                break;
            }
                
            default:
                /*
                 * Generic command acknowledgements do not need a dedicated
                 * parser; they still must release the synchronous caller.
                 * Unsolicited notifications remain unhandled.
                 */
                handled = !(qid & (1 << 7));
                if (!handled)
                    XYLog("%s: unhandled firmware notification 0x%x/0x%x "
                          "rx ring %d[%d]\n",
                          DEVNAME(sc), code, pkt->len_n_flags,
                          (qid & ~0x80), idx);
                break;
        }
        
        if (generation != sc->sc_generation || cookie != sc->sc_rx_service_cookie) {
            /* An attached notification buffer belongs to the new ring now. */
            if (m0 && nmpdu != 0)
                mbuf_freem(m0);
            return;
        }
        /*
         * uCode sets bit 0x80 when it originates the notification,
         * i.e. when the notification is not a direct response to a
         * command sent by the driver.
         * For example, uCode issues IWX_REPLY_RX when it sends a
         * received frame to the driver.
         */
        if (handled && !(qid & (1 << 7))) {
            iwx_cmd_done(sc, qid, idx, code);
        }
        
        offset += roundup(len, IWX_FH_RSCSR_FRAME_ALIGN);
        
        if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
            break;
    }
    
    if (m0 && m0 != data->m && mbuf_type(m0) != MBUF_TYPE_FREE)
        mbuf_freem(m0);
}

void ItlIwx::
iwx_notif_intr(struct iwx_softc *sc)
{
    if (sc->sc_flags & (IWX_FLAG_SHUTDOWN | IWX_FLAG_HW_ERR))
        return;
    struct mbuf_list ml = MBUF_LIST_INITIALIZER();
    const int generation = sc->sc_generation;
    const uint64_t cookie = ++sc->sc_rx_service_cookie;
    unsigned processed = 0;
    uint16_t hw;

    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        hw = le16toh(*(uint16_t *)(sc->rxq.stat)) & 0xfff;
    else
        hw = le16toh(((struct iwx_rb_status *)sc->rxq.stat)->closed_rb_num) & 0xfff;
    hw &= (IWX_RX_MQ_RING_COUNT - 1);
    DPRINTFN(3, ("%s hw=%d\n", __FUNCTION__, hw));
    const auto publishCredits = [&]() {
        unsigned last = sc->rxq.cur ? sc->rxq.cur - 1 : IWX_RX_MQ_RING_COUNT - 1;
        __sync_synchronize();
        if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ)
            IWX_WRITE(sc, IWX_HBUS_TARG_WRPTR,
                (last & ~7U) | IWX_HBUS_TARG_WRPTR_RX_Q(0));
        else
            IWX_WRITE(sc, IWX_RFH_Q0_FRBDCB_WIDX_TRG, last & ~7U);
    };
    while (sc->rxq.cur != hw) {
        int rbid = sc->rxq.cur;
        if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ) {
            struct iwx_rx_completion_desc_bz *desc =
                (struct iwx_rx_completion_desc_bz *)sc->rxq.used_desc_dma.vaddr;
            rbid = le16toh(desc[sc->rxq.cur].rbid);
            if (rbid >= IWX_RX_MQ_RING_COUNT || (desc[sc->rxq.cur].flags & 1)) {
                XYLog("Unsupported BZ RX completion: rbid=%d flags=0x%x\n",
                      rbid, desc[sc->rxq.cur].flags);
                sc->sc_flags |= IWX_FLAG_HW_ERR;
                iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
                ml_purge(&ml);
                return;
            }
        }
        struct iwx_rx_data *data = &sc->rxq.data[rbid];
        sc->rxq.cur = (sc->rxq.cur + 1) % IWX_RX_MQ_RING_COUNT;
        iwx_rx_pkt(sc, data, &ml);
        if (generation != sc->sc_generation ||
            (sc->sc_flags & (IWX_FLAG_SHUTDOWN | IWX_FLAG_HW_ERR))) {
            ml_purge(&ml);
            return;
        }
        if (cookie != sc->sc_rx_service_cookie) {
            if_input(&sc->sc_ic.ic_if, &ml);
            return;
        }
        // Return BZ credits before bounded upper-stack handoffs under load.
        if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ && ++processed == 32) {
            publishCredits();
            if_input(&sc->sc_ic.ic_if, &ml);
            if (generation != sc->sc_generation || cookie != sc->sc_rx_service_cookie ||
                (sc->sc_flags & (IWX_FLAG_SHUTDOWN | IWX_FLAG_HW_ERR)))
                return;
            processed = 0;
        }
    }
    if (sc->sc_device_family < IWX_DEVICE_FAMILY_BZ || processed) {
        publishCredits();
        if_input(&sc->sc_ic.ic_if, &ml);
    }
}

int ItlIwx::
iwx_intr(OSObject *object, IOInterruptEventSource* sender, int count)
{
//    XYLog("Interrupt!!!\n");
    ItlIwx *that = (ItlIwx*)object;
    struct iwx_softc *sc = &that->com;
    const int generation = sc->sc_generation;
    int r1, r2, rv = 0;
    
//    IWX_WRITE(&that->com, IWX_CSR_INT_MASK, 0);
    
    if (sc->sc_flags & IWX_FLAG_USE_ICT) {
        uint32_t *ict = (uint32_t *)sc->ict_dma.vaddr;
        int tmp;
        
        tmp = htole32(ict[sc->ict_cur]);
        if (!tmp)
            goto out_ena;
        
        /*
         * ok, there was something.  keep plowing until we have all.
         */
        r1 = r2 = 0;
        while (tmp) {
            r1 |= tmp;
            ict[sc->ict_cur] = 0;
            sc->ict_cur = (sc->ict_cur+1) % IWX_ICT_COUNT;
            tmp = htole32(ict[sc->ict_cur]);
        }
        
        /* this is where the fun begins.  don't ask */
        if (r1 == 0xffffffff)
            r1 = 0;
        
        /* i am not expected to understand this */
        if (r1 & 0xc0000)
            r1 |= 0x8000;
        r1 = (0xff & r1) | ((0xff00 & r1) << 16);
    } else {
        r1 = IWX_READ(sc, IWX_CSR_INT);
        if (r1 == 0xffffffff || (r1 & 0xfffffff0) == 0xa5a5a5a0)
            goto out;
        r2 = IWX_READ(sc, IWX_CSR_FH_INT_STATUS);
    }
    if (r1 == 0 && r2 == 0) {
        goto out_ena;
    }
    
    IWX_WRITE(sc, IWX_CSR_INT, r1 | ~sc->sc_intmask);
    
    if (r1 & IWX_CSR_INT_BIT_ALIVE) {
        int i;
        
        /* Firmware has now configured the RFH. */
        for (i = 0; i < IWX_RX_MQ_RING_COUNT; i++)
            that->iwx_update_rx_desc(sc, &sc->rxq, i);
        if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ)
            IWX_WRITE(sc, IWX_HBUS_TARG_WRPTR, 8 | IWX_HBUS_TARG_WRPTR_RX_Q(0));
        else
            IWX_WRITE(sc, IWX_RFH_Q0_FRBDCB_WIDX_TRG, 8);
    }
    
    if (r1 & IWX_CSR_INT_BIT_RF_KILL) {
        XYLog("%s RF_KILL has been toggled\n", __FUNCTION__);
        that->iwx_check_rfkill(sc);
        iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
        rv = 1;
        goto out_ena;
    }
    
    if (r1 & IWX_CSR_INT_BIT_SW_ERR) {
#if 1 /* usually #ifdef IWX_DEBUG but always enabled for now */
        int i;
        
        that->iwx_nic_error(sc);
        
        /* Dump driver status (TX and RX rings) while we're here. */
        XYLog("driver status:\n");
        for (i = 0; i < IWX_MAX_QUEUES; i++) {
            struct iwx_tx_ring *ring = &sc->txq[i];
            XYLog("  tx ring %2d: qid=%-2d cur=%-3d "
                  "queued=%-3d\n",
                  i, ring->qid, ring->cur, ring->queued);
        }
        XYLog("  rx ring: cur=%d\n", sc->rxq.cur);
        XYLog("  802.11 state %s\n",
              ieee80211_state_name[sc->sc_ic.ic_state]);
#endif
        
        XYLog("%s: fatal firmware error\n", DEVNAME(sc));
        if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0)
            iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
        rv = 1;
        goto out;
        
    }
    
    if (r1 & IWX_CSR_INT_BIT_HW_ERR) {
        XYLog("%s: hardware error, stopping device \n", DEVNAME(sc));
        if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0) {
            sc->sc_flags |= IWX_FLAG_HW_ERR;
            iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
        }
        rv = 1;
        goto out;
    }
    
    /* firmware chunk loaded */
    if (r1 & IWX_CSR_INT_BIT_FH_TX) {
        IWX_WRITE(sc, IWX_CSR_FH_INT_STATUS, IWX_CSR_FH_INT_TX_MASK);
        
        sc->sc_fw_chunk_done = 1;
        that->wakeupOn(&sc->sc_fw);
    }
    
    if (r1 & (IWX_CSR_INT_BIT_FH_RX | IWX_CSR_INT_BIT_SW_RX |
              IWX_CSR_INT_BIT_RX_PERIODIC)) {
        if (r1 & (IWX_CSR_INT_BIT_FH_RX | IWX_CSR_INT_BIT_SW_RX)) {
            IWX_WRITE(sc, IWX_CSR_FH_INT_STATUS, IWX_CSR_FH_INT_RX_MASK);
        }
        if (r1 & IWX_CSR_INT_BIT_RX_PERIODIC) {
            IWX_WRITE(sc, IWX_CSR_INT, IWX_CSR_INT_BIT_RX_PERIODIC);
        }
        
        /* Disable periodic interrupt; we use it as just a one-shot. */
        IWX_WRITE_1(sc, IWX_CSR_INT_PERIODIC_REG, IWX_CSR_INT_PERIODIC_DIS);
        
        /*
         * Enable periodic interrupt in 8 msec only if we received
         * real RX interrupt (instead of just periodic int), to catch
         * any dangling Rx interrupt.  If it was just the periodic
         * interrupt, there was no dangling Rx activity, and no need
         * to extend the periodic interrupt; one-shot is enough.
         */
        if (r1 & (IWX_CSR_INT_BIT_FH_RX | IWX_CSR_INT_BIT_SW_RX))
            IWX_WRITE_1(sc, IWX_CSR_INT_PERIODIC_REG,
                        IWX_CSR_INT_PERIODIC_ENA);
        
        that->iwx_notif_intr(sc);
    }
    
    rv = 1;
    
out_ena:
    if (generation == sc->sc_generation)
        that->iwx_restore_interrupts(sc);
out:
    return rv;
}

int ItlIwx::
iwx_intr_msix(OSObject *object, IOInterruptEventSource* sender, int count)
{
//    XYLog("Interrupt!!!\n");
    ItlIwx *that = (ItlIwx*)object;
    struct iwx_softc *sc = &that->com;
    uint32_t inta_fh, inta_hw;
    int vector = 0;
    const int generation = sc->sc_generation;
    
    inta_fh = IWX_READ(sc, IWX_CSR_MSIX_FH_INT_CAUSES_AD);
    inta_hw = IWX_READ(sc, IWX_CSR_MSIX_HW_INT_CAUSES_AD);
    IWX_WRITE(sc, IWX_CSR_MSIX_FH_INT_CAUSES_AD, inta_fh);
    IWX_WRITE(sc, IWX_CSR_MSIX_HW_INT_CAUSES_AD, inta_hw);
    inta_fh &= sc->sc_fh_mask;
    inta_hw &= sc->sc_hw_mask;
    
    if (inta_fh & IWX_MSIX_FH_INT_CAUSES_Q0 ||
        inta_fh & IWX_MSIX_FH_INT_CAUSES_Q1) {
        that->iwx_notif_intr(sc);
        if (generation != sc->sc_generation)
            return 1;
    }
    
    /* firmware chunk loaded */
    if (inta_fh & IWX_MSIX_FH_INT_CAUSES_D2S_CH0_NUM) {
        sc->sc_fw_chunk_done = 1;
        that->wakeupOn(&sc->sc_fw);
    }
    
    if ((inta_fh & IWX_MSIX_FH_INT_CAUSES_FH_ERR) ||
        (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ &&
         (inta_hw & IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR_V2)) ||
        (sc->sc_device_family < IWX_DEVICE_FAMILY_BZ &&
         (inta_hw & IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR))) {
#if 1 /* usually #ifdef IWX_DEBUG but always enabled for now */
        int i;
        
        that->iwx_nic_error(sc);
        
        /* Dump driver status (TX and RX rings) while we're here. */
        XYLog("driver status:\n");
        for (i = 0; i < IWX_MAX_QUEUES; i++) {
            struct iwx_tx_ring *ring = &sc->txq[i];
            XYLog("  tx ring %2d: qid=%-2d cur=%-3d "
                  "queued=%-3d\n",
                  i, ring->qid, ring->cur, ring->queued);
        }
        XYLog("  rx ring: cur=%d\n", sc->rxq.cur);
        XYLog("  802.11 state %s\n",
              ieee80211_state_name[sc->sc_ic.ic_state]);
#endif
        
        XYLog("%s: fatal firmware error\n", DEVNAME(sc));
        if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0)
            iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
        return 1;
    }
    
    if (inta_hw & IWX_MSIX_HW_INT_CAUSES_REG_RF_KILL) {
        that->iwx_check_rfkill(sc);
        iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
    }
    
    if (inta_hw & IWX_MSIX_HW_INT_CAUSES_REG_HW_ERR) {
        XYLog("%s: hardware error, stopping device \n", DEVNAME(sc));
        if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0) {
            sc->sc_flags |= IWX_FLAG_HW_ERR;
            iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
        }
        return 1;
    }
    
    if (inta_hw & IWX_MSIX_HW_INT_CAUSES_REG_ALIVE) {
        int i;
        
        /* Firmware has now configured the RFH. */
        for (i = 0; i < IWX_RX_MQ_RING_COUNT; i++)
            that->iwx_update_rx_desc(sc, &sc->rxq, i);
        if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ)
            IWX_WRITE(sc, IWX_HBUS_TARG_WRPTR, 8 | IWX_HBUS_TARG_WRPTR_RX_Q(0));
        else
            IWX_WRITE(sc, IWX_RFH_Q0_FRBDCB_WIDX_TRG, 8);
    }
    
    /*
     * Before sending the interrupt the HW disables it to prevent
     * a nested interrupt. This is done by writing 1 to the corresponding
     * bit in the mask register. After handling the interrupt, it should be
     * re-enabled by clearing this bit. This register is defined as
     * write 1 clear (W1C) register, meaning that it's being clear
     * by writing 1 to the bit.
     */
    IWX_WRITE(sc, IWX_CSR_MSIX_AUTOMASK_ST_AD, 1 << vector);
    return 1;
}

#define PCI_VENDOR_INTEL 0x8086

#define IWL_PCI_DEVICE(dev, subdev, cfg) \
.pm_vid = PCI_VENDOR_INTEL,  .pm_pid = (dev), \
.pm_sub_vid = PCI_ANY_ID, .pm_sub_dev = (subdev), \
.drv_data = (void *)&(cfg)

/*
 * If the device doesn't support HE, no need to have that many buffers.
 * 22000 devices can split multiple frames into a single RB, so fewer are
 * needed; AX210 cannot (but use smaller RBs by default) - these sizes
 * were picked according to 8 MSDUs inside 256 A-MSDUs in an A-MPDU, with
 * additional overhead to account for processing time.
 */
#define IWL_NUM_RBDS_NON_HE        512
#define IWL_NUM_RBDS_22000_HE        2048
#define IWL_NUM_RBDS_AX210_HE        4096

/*
 * A-MPDU buffer sizes
 * According to HT size varies from 8 to 64 frames
 * HE adds the ability to have up to 256 frames.
 */
#define IEEE80211_MIN_AMPDU_BUF        0x8
#define IEEE80211_MAX_AMPDU_BUF_HT    0x40
#define IEEE80211_MAX_AMPDU_BUF        0x100

const struct iwl_cfg_trans_params iwl_qu_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_22000,
    .integrated = 1,
    .xtal_latency = 5000,
    .ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_200,
};

const struct iwl_cfg_trans_params iwl_qu_medium_latency_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_22000,
    .integrated = 1,
    .xtal_latency = 1820,
    .ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_1820,
};

const struct iwl_cfg_trans_params iwl_qu_long_latency_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_22000,
    .integrated = 1,
    .xtal_latency = 12000,
    .low_latency_xtal = true,
    .ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_2500,
};

const struct iwl_cfg_trans_params iwl_qnj_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_22000,
};

const struct iwl_cfg_trans_params iwl_snj_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_AX210,
};

const struct iwl_cfg_trans_params iwl_so_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .integrated = 1,
    .xtal_latency = 500,
    .ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_200,
};

const struct iwl_cfg_trans_params iwl_so_long_latency_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .integrated = 1,
    .xtal_latency = 12000,
    .ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_2500,
};

const struct iwl_cfg_trans_params iwl_ma_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .integrated = 1,
};

#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
const struct iwl_cfg_trans_params iwl_gl_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_BZ,
    .xtal_latency = 12000,
    .low_latency_xtal = true,
};

const struct iwl_cfg iwl_be_gl_cfg = {
    .name = "Intel(R) Wi-Fi 7 BE200/BE202/Killer GL (experimental)",
    .fwname = "auto",
    .device_family = IWX_DEVICE_FAMILY_BZ,
    .uhb_supported = true,
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWX_RX_MQ_RING_COUNT,
};

const struct iwl_cfg_trans_params iwl_bz_trans_cfg = {
    .integrated = 1,
    .device_family = IWX_DEVICE_FAMILY_BZ,
    .low_latency_xtal = true,
    .ltr_delay = 2,
    .xtal_latency = 12000,
};

const struct iwl_cfg iwl_be_bz_cfg = {
    .name = "Intel(R) Wi-Fi 7 BE201/Killer BZ (experimental)",
    .fwname = "auto",
    .device_family = IWX_DEVICE_FAMILY_BZ,
    .uhb_supported = true,
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWX_RX_MQ_RING_COUNT,
};
#endif

const struct iwl_cfg_trans_params iwl_ax200_trans_cfg = {
    .device_family = IWX_DEVICE_FAMILY_22000,
    .bisr_workaround = 1,
};

const struct iwl_cfg iwlax211_2ax_cfg_so_gf_a0 = {
    .name = "Intel(R) Wi-Fi 6 AX211 160MHz",
    .fwname = "iwlwifi-so-a0-gf-a0-68.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwlax211_2ax_cfg_so_gf_a0_long = {
    .name = "Intel(R) Wi-Fi 6 AX211 160MHz",
    .fwname = "iwlwifi-so-a0-gf-a0-68.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .trans.xtal_latency = 12000,
    .trans.low_latency_xtal = 1,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwlax210_2ax_cfg_ty_gf_a0 = {
    .name = "Intel(R) Wi-Fi 6 AX210 160MHz",
    .fwname = "iwlwifi-ty-a0-gf-a0-89.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwlax411_2ax_cfg_so_gf4_a0 = {
    .name = "Intel(R) Wi-Fi 6 AX411 160MHz",
    .fwname = "iwlwifi-so-a0-gf4-a0-68.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwlax411_2ax_cfg_so_gf4_a0_long = {
    .name = "Intel(R) Wi-Fi 6 AX411 160MHz",
    .fwname = "iwlwifi-so-a0-gf4-a0-68.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .trans.xtal_latency = 12000,
    .trans.low_latency_xtal = 1,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwlax411_2ax_cfg_sosnj_gf4_a0 = {
    .name = "Intel(R) Wi-Fi 6 AX411 160MHz",
    /* SnJ-63 blob unavailable upstream; reuse embedded SO gf4-a0-68 (same GF4 RF, AX210 family) */
    .fwname = "iwlwifi-so-a0-gf4-a0-68.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwlax211_cfg_snj_gf_a0 = {
    .name = "Intel(R) Wi-Fi 6 AX211 160MHz",
    /* SnJ-63 blob unavailable upstream; reuse embedded SO gf-a0-68 (same GF RF, AX210 family) */
    .fwname = "iwlwifi-so-a0-gf-a0-68.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_snj_hr_b0 = {
    .fwname = "iwlwifi-SoSnj-a0-hr-b0-63.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_snj_a0_jf_b0 = {
    .fwname = "iwlwifi-SoSnj-a0-jf-b0-63.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_ma_a0_hr_b0 = {
    .fwname = "iwlwifi-ma-a0-hr-b0-63.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_ma_a0_gf_a0 = {
    .fwname = "iwlwifi-ma-a0-gf-a0-63.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_ma_a0_gf4_a0 = {
    .fwname = "iwlwifi-ma-a0-gf4-a0-63.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_ma_a0_mr_a0 = {
    .fwname = "iwlwifi-ma-a0-mr-a0-63.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_ma_a0_fm_a0 = {
    .fwname = "iwlwifi-ma-a0-fm-a0-63.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_snj_a0_mr_a0 = {
    .fwname = "iwlwifi-SoSnj-a0-mr-a0-63.ucode",
    .uhb_supported = 1,
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_so_a0_hr_a0 = {
    .fwname = "iwlwifi-so-a0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_AX210_HE,
};

const struct iwl_cfg iwl_cfg_quz_a0_hr_b0 = {
    .fwname = "iwlwifi-QuZ-a0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

static const struct pci_matchid iwx_devices[] = {
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    {IWL_PCI_DEVICE(0x272b, PCI_ANY_ID, iwl_gl_trans_cfg)},
    {IWL_PCI_DEVICE(0xa840, PCI_ANY_ID, iwl_bz_trans_cfg)},
    {IWL_PCI_DEVICE(0x7740, PCI_ANY_ID, iwl_bz_trans_cfg)},
    {IWL_PCI_DEVICE(0x4d40, PCI_ANY_ID, iwl_bz_trans_cfg)},
#endif
    /* Qu devices */
    {IWL_PCI_DEVICE(0x02F0, PCI_ANY_ID, iwl_qu_trans_cfg)},
    {IWL_PCI_DEVICE(0x06F0, PCI_ANY_ID, iwl_qu_trans_cfg)},

    {IWL_PCI_DEVICE(0x34F0, PCI_ANY_ID, iwl_qu_medium_latency_trans_cfg)},
    {IWL_PCI_DEVICE(0x3DF0, PCI_ANY_ID, iwl_qu_medium_latency_trans_cfg)},
    {IWL_PCI_DEVICE(0x4DF0, PCI_ANY_ID, iwl_qu_medium_latency_trans_cfg)},

    {IWL_PCI_DEVICE(0x43F0, PCI_ANY_ID, iwl_qu_long_latency_trans_cfg)},
    {IWL_PCI_DEVICE(0xA0F0, PCI_ANY_ID, iwl_qu_long_latency_trans_cfg)},

    {IWL_PCI_DEVICE(0x2720, PCI_ANY_ID, iwl_qnj_trans_cfg)},

    {IWL_PCI_DEVICE(0x2723, PCI_ANY_ID, iwl_ax200_trans_cfg)},
    
    /* So devices */
    {IWL_PCI_DEVICE(0x2725, PCI_ANY_ID, iwl_so_trans_cfg)},
    {IWL_PCI_DEVICE(0x2726, PCI_ANY_ID, iwl_snj_trans_cfg)},
    {IWL_PCI_DEVICE(0x7A70, PCI_ANY_ID, iwl_so_long_latency_trans_cfg)},
    {IWL_PCI_DEVICE(0x7AF0, PCI_ANY_ID, iwl_so_trans_cfg)},
    {IWL_PCI_DEVICE(0x51F0, PCI_ANY_ID, iwl_so_long_latency_trans_cfg)},
    {IWL_PCI_DEVICE(0x51F1, PCI_ANY_ID, iwl_so_long_latency_trans_cfg)},
    {IWL_PCI_DEVICE(0x54F0, PCI_ANY_ID, iwl_so_long_latency_trans_cfg)},
    {IWL_PCI_DEVICE(0x7F70, PCI_ANY_ID, iwl_so_trans_cfg)},
    
    /* Ma devices */
    {IWL_PCI_DEVICE(0x2729, PCI_ANY_ID, iwl_ma_trans_cfg)},
    {IWL_PCI_DEVICE(0x7E40, PCI_ANY_ID, iwl_ma_trans_cfg)},
};

struct iwl_dev_info {
    uint16_t device;
    uint16_t subdevice;
    uint16_t mac_type;
    uint16_t rf_type;
    uint8_t mac_step;
    uint8_t rf_id;
    uint8_t no_160;
    uint8_t cores;
    uint8_t cdb;
    const struct iwl_cfg *cfg;
    const char *name;
};

#define _IWL_DEV_INFO(_device, _subdevice, _mac_type, _mac_step, _rf_type, \
              _rf_id, _no_160, _cores, _cdb, _cfg, _name)           \
    { .device = (uint16_t)(_device), .subdevice = (uint16_t)(_subdevice), .cfg = &(_cfg),  \
      .name = _name, .mac_type = (uint16_t)_mac_type, .rf_type = (uint16_t)_rf_type,       \
      .no_160 = (uint8_t)_no_160, .cores = (uint8_t)_cores, .rf_id = (uint8_t)_rf_id,           \
      .mac_step = (uint8_t)_mac_step, .cdb = (uint8_t)_cdb }

#define IWL_DEV_INFO(_device, _subdevice, _cfg, _name) \
    _IWL_DEV_INFO(_device, _subdevice, IWL_CFG_ANY, IWL_CFG_ANY,       \
              IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_ANY,  \
              IWL_CFG_NO_CDB, _cfg, _name)

const char iwl9461_name[] = "Intel(R) Wireless-AC 9461";
const char iwl9462_name[] = "Intel(R) Wireless-AC 9462";
const char iwl9560_name[] = "Intel(R) Wireless-AC 9560";
const char iwl9461_160_name[] = "Intel(R) Wireless-AC 9461 160MHz";
const char iwl9462_160_name[] = "Intel(R) Wireless-AC 9462 160MHz";
const char iwl9560_160_name[] = "Intel(R) Wireless-AC 9560 160MHz";

const char iwl9560_killer_1550i_name[] =
    "Killer (R) Wireless-AC 1550i Wireless Network Adapter (9560NGW)";
const char iwl9560_killer_1550i_160_name[] =
    "Killer(R) Wireless-AC 1550i Wireless Network Adapter (9560NGW) 160MHz";
const char iwl9560_killer_1550s_name[] =
    "Killer (R) Wireless-AC 1550s Wireless Network Adapter (9560NGW)";
const char iwl9560_killer_1550s_160_name[] =
    "Killer(R) Wireless-AC 1550s Wireless Network Adapter (9560D2W) 160MHz";

const char iwl_ax101_name[] = "Intel(R) Wi-Fi 6 AX101";
const char iwl_ax200_name[] = "Intel(R) Wi-Fi 6 AX200 160MHz";
const char iwl_ax201_name[] = "Intel(R) Wi-Fi 6 AX201 160MHz";
const char iwl_ax203_name[] = "Intel(R) Wi-Fi 6 AX203";
const char iwl_ax211_name[] = "Intel(R) Wi-Fi 6E AX211 160MHz";
const char iwl_ax221_name[] = "Intel(R) Wi-Fi 6E AX221 160MHz";
const char iwl_ax231_name[] = "Intel(R) Wi-Fi 6E AX231 160MHz";
const char iwl_ax411_name[] = "Intel(R) Wi-Fi 6E AX411 160MHz";

const char iwl_ax200_killer_1650w_name[] =
    "Killer(R) Wi-Fi 6 AX1650w 160MHz Wireless Network Adapter (200D2W)";
const char iwl_ax200_killer_1650x_name[] =
    "Killer(R) Wi-Fi 6 AX1650x 160MHz Wireless Network Adapter (200NGW)";
const char iwl_ax201_killer_1650s_name[] =
    "Killer(R) Wi-Fi 6 AX1650s 160MHz Wireless Network Adapter (201D2W)";
const char iwl_ax201_killer_1650i_name[] =
    "Killer(R) Wi-Fi 6 AX1650i 160MHz Wireless Network Adapter (201NGW)";
const char iwl_ax210_killer_1675w_name[] =
    "Killer(R) Wi-Fi 6E AX1675w 160MHz Wireless Network Adapter (210D2W)";
const char iwl_ax210_killer_1675x_name[] =
    "Killer(R) Wi-Fi 6E AX1675x 160MHz Wireless Network Adapter (210NGW)";
const char iwl_ax211_killer_1675s_name[] =
    "Killer(R) Wi-Fi 6E AX1675s 160MHz Wireless Network Adapter (211NGW)";
const char iwl_ax211_killer_1675i_name[] =
    "Killer(R) Wi-Fi 6E AX1675i 160MHz Wireless Network Adapter (211NGW)";
const char iwl_ax411_killer_1690s_name[] =
    "Killer(R) Wi-Fi 6E AX1690s 160MHz Wireless Network Adapter (411D2W)";
const char iwl_ax411_killer_1690i_name[] =
    "Killer(R) Wi-Fi 6E AX1690i 160MHz Wireless Network Adapter (411NGW)";

const struct iwl_cfg iwl_ax200_cfg_cc = {
    .fwname = "iwlwifi-cc-a0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_qnj_b0_hr_b0_cfg = {
    .fwname = "iwlwifi-QuQnj-b0-hr-b0-48.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwlax210_2ax_cfg_so_jf_b0 = {
    .name = "Intel(R) Wireless-AC 9560 160MHz",
    .fwname = "iwlwifi-so-a0-jf-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_AX210,
    .num_rbds = IWL_NUM_RBDS_NON_HE,
};

const struct iwl_cfg iwl_ax201_cfg_qu_hr = {
    .name = "Intel(R) Wi-Fi 6 AX201 160MHz",
    .fwname = "iwlwifi-Qu-b0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg killer1650s_2ax_cfg_qu_b0_hr_b0 = {
    .name = "Killer(R) Wi-Fi 6 AX1650s 160MHz Wireless Network Adapter (201NGW)",
    .fwname = "iwlwifi-Qu-b0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg killer1650i_2ax_cfg_qu_b0_hr_b0 = {
    .name = "Killer(R) Wi-Fi 6 AX1650i 160MHz Wireless Network Adapter (201D2W)",
    .fwname = "iwlwifi-Qu-b0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg killer1650s_2ax_cfg_qu_c0_hr_b0 = {
    .name = "Killer(R) Wi-Fi 6 AX1650s 160MHz Wireless Network Adapter (201NGW)",
    .fwname = "iwlwifi-Qu-c0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg killer1650i_2ax_cfg_qu_c0_hr_b0 = {
    .name = "Killer(R) Wi-Fi 6 AX1650i 160MHz Wireless Network Adapter (201D2W)",
    .fwname = "iwlwifi-Qu-c0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_ax201_cfg_quz_hr = {
    .name = "Intel(R) Wi-Fi 6 AX201 160MHz",
    .fwname = "iwlwifi-QuZ-a0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    /*
         * This device doesn't support receiving BlockAck with a large bitmap
         * so we need to restrict the size of transmitted aggregation to the
         * HT size; mac80211 would otherwise pick the HE max (256) by default.
         */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_ax1650s_cfg_quz_hr = {
    .name = "Killer(R) Wi-Fi 6 AX1650s 160MHz Wireless Network Adapter (201D2W)",
    .fwname = "iwlwifi-QuZ-a0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    /*
         * This device doesn't support receiving BlockAck with a large bitmap
         * so we need to restrict the size of transmitted aggregation to the
         * HT size; mac80211 would otherwise pick the HE max (256) by default.
         */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_ax1650i_cfg_quz_hr = {
    .name = "Killer(R) Wi-Fi 6 AX1650i 160MHz Wireless Network Adapter (201NGW)",
    .fwname = "iwlwifi-QuZ-a0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    /*
         * This device doesn't support receiving BlockAck with a large bitmap
         * so we need to restrict the size of transmitted aggregation to the
         * HT size; mac80211 would otherwise pick the HE max (256) by default.
         */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

/*
* All JF radio modules are part of the 9000 series, but the MAC part
* looks more like 22000.  That's why this device is here, but called
* 9560 nevertheless.
*/
const struct iwl_cfg iwl9560_qu_b0_jf_b0_cfg = {
    .fwname = "iwlwifi-Qu-b0-jf-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    .num_rbds = IWL_NUM_RBDS_NON_HE,
};

const struct iwl_cfg iwl9560_qu_c0_jf_b0_cfg = {
    .fwname = "iwlwifi-Qu-c0-jf-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    .num_rbds = IWL_NUM_RBDS_NON_HE,
};

const struct iwl_cfg iwl9560_quz_a0_jf_b0_cfg = {
    .fwname = "iwlwifi-QuZ-a0-jf-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_NON_HE,
};

const struct iwl_cfg iwl9560_qnj_b0_jf_b0_cfg = {
    .fwname = "iwlwifi-QuQnj-b0-jf-b0-48.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_NON_HE,
};

const struct iwl_cfg iwl_qu_b0_hr1_b0 = {
    .fwname = "iwlwifi-Qu-b0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 1,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_qu_b0_hr_b0 = {
    .fwname = "iwlwifi-Qu-b0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_qu_c0_hr_b0 = {
    .fwname = "iwlwifi-Qu-c0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_qu_c0_hr1_b0 = {
    .fwname = "iwlwifi-Qu-c0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 1,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_quz_a0_hr1_b0 = {
    .fwname = "iwlwifi-QuZ-a0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 1,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

const struct iwl_cfg iwl_ax201_cfg_qu_c0_hr_b0 = {
    .name = "Intel(R) Wi-Fi 6 AX201 160MHz",
    .fwname = "iwlwifi-Qu-c0-hr-b0-68.ucode",
    .device_family = IWX_DEVICE_FAMILY_22000,
    .tx_with_siso_diversity = 0,
    .uhb_supported = 0,
    /*
     * This device doesn't support receiving BlockAck with a large bitmap
     * so we need to restrict the size of transmitted aggregation to the
     * HT size; mac80211 would otherwise pick the HE max (256) by default.
     */
    .max_tx_agg_size = IEEE80211_MAX_AMPDU_BUF_HT,
    .num_rbds = IWL_NUM_RBDS_22000_HE,
};

static const struct iwl_dev_info iwl_dev_info_table[] = {
    /* AX200 */
    IWL_DEV_INFO(0x2723, IWL_CFG_ANY, iwl_ax200_cfg_cc, iwl_ax200_name),
    IWL_DEV_INFO(0x2723, 0x1653, iwl_ax200_cfg_cc, iwl_ax200_killer_1650w_name),
    IWL_DEV_INFO(0x2723, 0x1654, iwl_ax200_cfg_cc, iwl_ax200_killer_1650x_name),
    IWL_DEV_INFO(0x51F0, 0x1691, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690s_name),
    IWL_DEV_INFO(0x51F0, 0x1692, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690i_name),
    IWL_DEV_INFO(0x51F1, 0x1692, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690i_name),
    IWL_DEV_INFO(0x54F0, 0x1691, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690s_name),
    IWL_DEV_INFO(0x54F0, 0x1692, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690i_name),
    IWL_DEV_INFO(0x7A70, 0x1691, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690s_name),
    IWL_DEV_INFO(0x7A70, 0x1692, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690i_name),
    IWL_DEV_INFO(0x7AF0, 0x1691, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690s_name),
    IWL_DEV_INFO(0x7AF0, 0x1692, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690i_name),
    
    /* Qu with Hr */
    IWL_DEV_INFO(0x43F0, 0x0070, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x43F0, 0x0074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x43F0, 0x0078, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x43F0, 0x007C, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x43F0, 0x1651, killer1650s_2ax_cfg_qu_b0_hr_b0, iwl_ax201_killer_1650s_name),
    IWL_DEV_INFO(0x43F0, 0x1652, killer1650i_2ax_cfg_qu_b0_hr_b0, iwl_ax201_killer_1650i_name),
    IWL_DEV_INFO(0x43F0, 0x2074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x43F0, 0x4070, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0xA0F0, 0x0070, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0xA0F0, 0x0074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0xA0F0, 0x0078, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0xA0F0, 0x007C, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0xA0F0, 0x0A10, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0xA0F0, 0x1651, killer1650s_2ax_cfg_qu_b0_hr_b0, NULL),
    IWL_DEV_INFO(0xA0F0, 0x1652, killer1650i_2ax_cfg_qu_b0_hr_b0, NULL),
    IWL_DEV_INFO(0xA0F0, 0x2074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0xA0F0, 0x4070, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0xA0F0, 0x6074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x0070, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x0074, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x6074, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x0078, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x007C, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x0310, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x1651, iwl_ax1650s_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x1652, iwl_ax1650i_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x2074, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x02F0, 0x4070, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x0070, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x0074, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x0078, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x007C, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x0310, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x1651, iwl_ax1650s_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x1652, iwl_ax1650i_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x2074, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x06F0, 0x4070, iwl_ax201_cfg_quz_hr, NULL),
    IWL_DEV_INFO(0x34F0, 0x0070, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x34F0, 0x0074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x34F0, 0x0078, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x34F0, 0x007C, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x34F0, 0x0310, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x34F0, 0x1651, killer1650s_2ax_cfg_qu_b0_hr_b0, NULL),
    IWL_DEV_INFO(0x34F0, 0x1652, killer1650i_2ax_cfg_qu_b0_hr_b0, NULL),
    IWL_DEV_INFO(0x34F0, 0x2074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x34F0, 0x4070, iwl_ax201_cfg_qu_hr, NULL),
    
    IWL_DEV_INFO(0x3DF0, 0x0070, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x3DF0, 0x0074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x3DF0, 0x0078, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x3DF0, 0x007C, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x3DF0, 0x0310, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x3DF0, 0x1651, killer1650s_2ax_cfg_qu_b0_hr_b0, NULL),
    IWL_DEV_INFO(0x3DF0, 0x1652, killer1650i_2ax_cfg_qu_b0_hr_b0, NULL),
    IWL_DEV_INFO(0x3DF0, 0x2074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x3DF0, 0x4070, iwl_ax201_cfg_qu_hr, NULL),
    
    IWL_DEV_INFO(0x4DF0, 0x0070, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x4DF0, 0x0074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x4DF0, 0x0078, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x4DF0, 0x007C, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x4DF0, 0x0310, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x4DF0, 0x1651, killer1650s_2ax_cfg_qu_b0_hr_b0, NULL),
    IWL_DEV_INFO(0x4DF0, 0x1652, killer1650i_2ax_cfg_qu_b0_hr_b0, NULL),
    IWL_DEV_INFO(0x4DF0, 0x2074, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x4DF0, 0x4070, iwl_ax201_cfg_qu_hr, NULL),
    IWL_DEV_INFO(0x4DF0, 0x6074, iwl_ax201_cfg_qu_hr, NULL),
    
    /* Qu with JF */
    IWL_DEV_INFO(0x06f0, 0x1551, iwl9560_quz_a0_jf_b0_cfg, iwl9560_killer_1550s_160_name),
    IWL_DEV_INFO(0x06f0, 0x1552, iwl9560_quz_a0_jf_b0_cfg, iwl9560_killer_1550i_160_name),

    /* So with HR */
    IWL_DEV_INFO(0x2725, 0x0090, iwlax211_2ax_cfg_so_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x0020, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x2020, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x0024, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x0310, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x0510, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x0A10, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0xE020, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0xE024, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x4020, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x6020, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x6024, iwlax210_2ax_cfg_ty_gf_a0, NULL),
    IWL_DEV_INFO(0x2725, 0x1673, iwlax210_2ax_cfg_ty_gf_a0, iwl_ax210_killer_1675w_name),
    IWL_DEV_INFO(0x2725, 0x1674, iwlax210_2ax_cfg_ty_gf_a0, iwl_ax210_killer_1675x_name),
    IWL_DEV_INFO(0x7A70, 0x0090, iwlax211_2ax_cfg_so_gf_a0_long, NULL),
    IWL_DEV_INFO(0x7A70, 0x0098, iwlax211_2ax_cfg_so_gf_a0_long, NULL),
    IWL_DEV_INFO(0x7A70, 0x00B0, iwlax411_2ax_cfg_so_gf4_a0_long, NULL),
    IWL_DEV_INFO(0x7A70, 0x0310, iwlax211_2ax_cfg_so_gf_a0_long, NULL),
    IWL_DEV_INFO(0x7A70, 0x0510, iwlax211_2ax_cfg_so_gf_a0_long, NULL),
    IWL_DEV_INFO(0x7A70, 0x0A10, iwlax211_2ax_cfg_so_gf_a0_long, NULL),
    IWL_DEV_INFO(0x7AF0, 0x0090, iwlax211_2ax_cfg_so_gf_a0, NULL),
    IWL_DEV_INFO(0x7AF0, 0x0098, iwlax211_2ax_cfg_so_gf_a0, NULL),
    IWL_DEV_INFO(0x7AF0, 0x00B0, iwlax411_2ax_cfg_so_gf4_a0, NULL),
    IWL_DEV_INFO(0x7AF0, 0x0310, iwlax211_2ax_cfg_so_gf_a0, NULL),
    IWL_DEV_INFO(0x7AF0, 0x0510, iwlax211_2ax_cfg_so_gf_a0, NULL),
    IWL_DEV_INFO(0x7AF0, 0x0A10, iwlax211_2ax_cfg_so_gf_a0, NULL),
    
    /* SnJ with HR */
    IWL_DEV_INFO(0x2725, 0x00B0, iwlax411_2ax_cfg_sosnj_gf4_a0, NULL),
    IWL_DEV_INFO(0x2726, 0x0090, iwlax211_cfg_snj_gf_a0, NULL),
    IWL_DEV_INFO(0x2726, 0x0098, iwlax211_cfg_snj_gf_a0, NULL),
    IWL_DEV_INFO(0x2726, 0x00B0, iwlax411_2ax_cfg_sosnj_gf4_a0, NULL),
    IWL_DEV_INFO(0x2726, 0x00B4, iwlax411_2ax_cfg_sosnj_gf4_a0, NULL),
    IWL_DEV_INFO(0x2726, 0x0510, iwlax211_cfg_snj_gf_a0, NULL),
    IWL_DEV_INFO(0x2726, 0x1651, iwl_cfg_snj_hr_b0, iwl_ax201_killer_1650s_name),
    IWL_DEV_INFO(0x2726, 0x1652, iwl_cfg_snj_hr_b0, iwl_ax201_killer_1650i_name),
    IWL_DEV_INFO(0x2726, 0x1691, iwlax411_2ax_cfg_sosnj_gf4_a0, iwl_ax411_killer_1690s_name),
    IWL_DEV_INFO(0x2726, 0x1692, iwlax411_2ax_cfg_sosnj_gf4_a0, iwl_ax411_killer_1690i_name),
    IWL_DEV_INFO(0x7F70, 0x1691, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690s_name),
    IWL_DEV_INFO(0x7F70, 0x1692, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690i_name),
    IWL_DEV_INFO(0x7AF0, 0x1691, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690s_name),
    IWL_DEV_INFO(0x7AF0, 0x1692, iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_killer_1690i_name),
    /* SO with GF2 */
    IWL_DEV_INFO(0x2726, 0x1671, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675s_name),
    IWL_DEV_INFO(0x2726, 0x1672, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675i_name),
    IWL_DEV_INFO(0x51F0, 0x1671, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675s_name),
    IWL_DEV_INFO(0x51F0, 0x1672, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675i_name),
    IWL_DEV_INFO(0x54F0, 0x1671, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675s_name),
    IWL_DEV_INFO(0x54F0, 0x1672, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675i_name),
    IWL_DEV_INFO(0x7A70, 0x1671, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675s_name),
    IWL_DEV_INFO(0x7A70, 0x1672, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675i_name),
    IWL_DEV_INFO(0x7AF0, 0x1671, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675s_name),
    IWL_DEV_INFO(0x7AF0, 0x1672, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675i_name),
    IWL_DEV_INFO(0x7F70, 0x1671, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675s_name),
    IWL_DEV_INFO(0x7F70, 0x1672, iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_killer_1675i_name),

    /* MA with GF2 */
    IWL_DEV_INFO(0x7E40, 0x1671, iwl_cfg_ma_a0_gf_a0, iwl_ax211_killer_1675s_name),
    IWL_DEV_INFO(0x7E40, 0x1672, iwl_cfg_ma_a0_gf_a0, iwl_ax211_killer_1675i_name),

    /* Qu with Jf */
    /* Qu B step */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_b0_jf_b0_cfg, iwl9461_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_b0_jf_b0_cfg, iwl9461_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_b0_jf_b0_cfg, iwl9462_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_b0_jf_b0_cfg, iwl9462_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_b0_jf_b0_cfg, iwl9560_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_b0_jf_b0_cfg, iwl9560_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, 0x1551,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_b0_jf_b0_cfg, iwl9560_killer_1550s_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, 0x1552,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_b0_jf_b0_cfg, iwl9560_killer_1550i_name),
    
    /* Qu C step */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_c0_jf_b0_cfg, iwl9461_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_c0_jf_b0_cfg, iwl9461_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_c0_jf_b0_cfg, iwl9462_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_c0_jf_b0_cfg, iwl9462_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_c0_jf_b0_cfg, iwl9560_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_c0_jf_b0_cfg, iwl9560_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, 0x1551,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_c0_jf_b0_cfg, iwl9560_killer_1550s_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, 0x1552,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qu_c0_jf_b0_cfg, iwl9560_killer_1550i_name),
    
    /* QuZ */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_quz_a0_jf_b0_cfg, iwl9461_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_quz_a0_jf_b0_cfg, iwl9461_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_quz_a0_jf_b0_cfg, iwl9462_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_quz_a0_jf_b0_cfg, iwl9462_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_quz_a0_jf_b0_cfg, iwl9560_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_quz_a0_jf_b0_cfg, iwl9560_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, 0x1551,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_quz_a0_jf_b0_cfg, iwl9560_killer_1550s_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, 0x1552,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_quz_a0_jf_b0_cfg, iwl9560_killer_1550i_name),
    
    /* QnJ */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qnj_b0_jf_b0_cfg, iwl9461_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qnj_b0_jf_b0_cfg, iwl9461_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qnj_b0_jf_b0_cfg, iwl9462_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qnj_b0_jf_b0_cfg, iwl9462_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qnj_b0_jf_b0_cfg, iwl9560_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qnj_b0_jf_b0_cfg, iwl9560_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, 0x1551,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qnj_b0_jf_b0_cfg, iwl9560_killer_1550s_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, 0x1552,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl9560_qnj_b0_jf_b0_cfg, iwl9560_killer_1550i_name),
    
    /* Qu with Hr */
    /* Qu B step */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_HR1, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_qu_b0_hr1_b0, iwl_ax101_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_NO_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_qu_b0_hr_b0, iwl_ax203_name),
    
    /* Qu C step */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_HR1, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_qu_c0_hr1_b0, iwl_ax101_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QU, IWX_SILICON_C_STEP,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_NO_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_qu_c0_hr_b0, iwl_ax203_name),
    
    /* QuZ */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QUZ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR1, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_quz_a0_hr1_b0, iwl_ax101_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QUZ, IWX_SILICON_B_STEP,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_NO_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_quz_a0_hr_b0, iwl_ax203_name),
    
    /* QnJ with Hr */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_QNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_qnj_b0_hr_b0_cfg, iwl_ax201_name),
    
    /* SnJ with Jf */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_a0_jf_b0, iwl9461_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_a0_jf_b0, iwl9461_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_a0_jf_b0, iwl9462_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_a0_jf_b0, iwl9462_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_a0_jf_b0, iwl9560_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_a0_jf_b0, iwl9560_name),
    
    /* SnJ with Hr */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR1, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_hr_b0, iwl_ax101_name),
    
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_hr_b0, iwl_ax201_name),
    
    /* Ma */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_MA, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_ma_a0_hr_b0, iwl_ax201_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_MA, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_GF, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_ma_a0_gf_a0, iwl_ax211_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_MA, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_GF, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_CDB,
                  iwl_cfg_ma_a0_gf4_a0, iwl_ax211_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_MA, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_MR, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_ma_a0_mr_a0, iwl_ax221_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_MA, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_FM, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_ma_a0_fm_a0, iwl_ax231_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SNJ, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_MR, IWL_CFG_ANY,
                  IWL_CFG_ANY, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_snj_a0_mr_a0, iwl_ax221_name),
    
    /* So with Hr */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_NO_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_so_a0_hr_a0, iwl_ax203_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR1, IWL_CFG_ANY,
                  IWL_CFG_NO_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_so_a0_hr_a0, iwl_ax101_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_so_a0_hr_a0, iwl_ax201_name),
    
    /* So-F with Hr */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_NO_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_so_a0_hr_a0, iwl_ax203_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR1, IWL_CFG_ANY,
                  IWL_CFG_NO_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_so_a0_hr_a0, iwl_ax101_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_HR2, IWL_CFG_ANY,
                  IWL_CFG_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwl_cfg_so_a0_hr_a0, iwl_ax201_name),
    
    /* So-F with Gf */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_GF, IWL_CFG_ANY,
                  IWL_CFG_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_GF, IWL_CFG_ANY,
                  IWL_CFG_160, IWL_CFG_ANY, IWL_CFG_CDB,
                  iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_name),
    
    /* SoF with JF2 */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9560_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9560_name),
    
    /* SoF with JF */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9461_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9462_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9461_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SOF, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9462_name),
    
    /* So with GF */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_GF, IWL_CFG_ANY,
                  IWL_CFG_160, IWL_CFG_ANY, IWL_CFG_NO_CDB,
                  iwlax211_2ax_cfg_so_gf_a0, iwl_ax211_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_GF, IWL_CFG_ANY,
                  IWL_CFG_160, IWL_CFG_ANY, IWL_CFG_CDB,
                  iwlax411_2ax_cfg_so_gf4_a0, iwl_ax411_name),
    
    /* So with JF2 */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9560_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF2, IWL_CFG_RF_ID_JF,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9560_name),
    
    /* So with JF */
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9461_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9462_160_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9461_name),
    _IWL_DEV_INFO(IWL_CFG_ANY, IWL_CFG_ANY,
                  IWL_CFG_MAC_TYPE_SO, IWL_CFG_ANY,
                  IWL_CFG_RF_TYPE_JF1, IWL_CFG_RF_ID_JF1_DIV,
                  IWL_CFG_NO_160, IWL_CFG_CORES_BT, IWL_CFG_NO_CDB,
                  iwlax210_2ax_cfg_so_jf_b0, iwl9462_name)
};

int ItlIwx::
iwx_match(IOPCIDevice *device)
{
    int devId = device->configRead16(kIOPCIConfigDeviceID);
    return pci_matchbyid(PCI_VENDOR_INTEL, devId, iwx_devices,
                         nitems(iwx_devices));
}

int ItlIwx::
iwx_preinit(struct iwx_softc *sc)
{
    if (!getMainWorkLoop()->inGate()) {
        return getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
                ItlIwx *that = (ItlIwx *)arg0;
                return that->iwx_preinit((struct iwx_softc *)arg1);
            }, this, sc);
    }

    struct ieee80211com *ic = &sc->sc_ic;
    struct _ifnet *ifp = IC2IFP(ic);
    int err, generation = sc->sc_generation;
    static int attached;

    sc->sc_pcitag->setProperty("AirportItlwm-Fw89PreinitStage", "prepare-card-hw");
    err = iwx_prepare_card_hw(sc);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89PreinitError", err, 32);
    if (err) {
        XYLog("%s: could not initialize hardware\n", DEVNAME(sc));
        return err;
    }
    
    if (attached) {
        /* Update MAC in case the upper layers changed it. */
        IEEE80211_ADDR_COPY(sc->sc_ic.ic_myaddr,
                            ((struct arpcom *)ifp)->ac_enaddr);
        return 0;
    }
    
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89PreinitStage", "start-hw");
    err = iwx_start_hw(sc);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89StartHwError", err, 32);
    if (err) {
        XYLog("%s: could not initialize hardware\n", DEVNAME(sc));
        return err;
    }

    sc->sc_pcitag->setProperty("AirportItlwm-Fw89PreinitStage", "run-init-ucode");
    err = iwx_run_init_mvm_ucode(sc, 1);
    sc->sc_pcitag->setProperty("AirportItlwm-Fw89RunUcodeError", err, 32);
    if (generation != sc->sc_generation)
        return ENXIO;
    iwx_stop_device(sc);
    if (err)
        return err;
    
    /* Print version info and MAC address on first successful fw load. */
    attached = 1;
    XYLog("%s: hw rev 0x%x, fw ver %s, address %s\n",
          DEVNAME(sc), sc->sc_hw_rev & IWX_CSR_HW_REV_TYPE_MSK,
          sc->sc_fwver, ether_sprintf(sc->sc_nvm.hw_addr));
    
    if (sc->sc_nvm.sku_cap_11n_enable)
        iwx_setup_ht_rates(sc);
    
    if (sc->sc_nvm.sku_cap_11ac_enable)
        iwx_setup_vht_rates(sc);
    
    if (sc->sc_nvm.sku_cap_11ax_enable &&
        (sc->sc_device_family != IWX_DEVICE_FAMILY_AX210 || sc->sc_wifi6_plus_enabled))
        iwx_setup_he_rates(sc);
    
    /* not all hardware can do 5GHz band */
    if (!sc->sc_nvm.sku_cap_band_52GHz_enable)
        memset(&ic->ic_sup_rates[IEEE80211_MODE_11A], 0,
               sizeof(ic->ic_sup_rates[IEEE80211_MODE_11A]));
    
    /* Configure channel information obtained from firmware. */
    ieee80211_channel_init(ifp);
    
    /* Configure MAC address. */
    err = if_setlladdr(ifp, ic->ic_myaddr);
    if (err)
        XYLog("%s: could not set MAC address (error %d)\n",
                DEVNAME(sc), err);
    
    ieee80211_media_init(ifp);
    
    return 0;
}

void ItlIwx::
iwx_attach_hook(struct device *self)
{
    struct iwx_softc *sc = (struct iwx_softc *)self;
    
    iwx_preinit(sc);
}

bool ItlIwx::
intrFilter(OSObject *object, IOFilterInterruptEventSource *src)
{
    ItlIwx *that = (ItlIwx*)object;
    if (!that->com.sc_msix)
        IWX_WRITE(&that->com, IWX_CSR_INT_MASK, 0);
    return true;
}

/*
 * Retune the radio to the current AP's channel before an FT over-the-DS
 * Action Request.  iwx has no channel-restore call in its scan completion
 * path, so the net80211 FT code asks the driver through this hook.
 */
static int
iwx_ft_set_channel(struct ieee80211com *ic, struct ieee80211_channel *chan)
{
    struct iwx_softc *sc = container_of(ic, struct iwx_softc, sc_ic);
    ItlIwx *that = container_of(sc, ItlIwx, com);

    return that->iwx_phy_ctxt_update(sc, &sc->sc_phyctxt[0], chan, 1, 1, 0);
}

bool ItlIwx::
iwx_attach(struct iwx_softc *sc, struct pci_attach_args *pa)
{
    pcireg_t reg, memtype;
    struct ieee80211com *ic = &sc->sc_ic;
    struct _ifnet *ifp = &ic->ic_if;
    int err;
    int txq_i, i, j;
    
    sc->sc_pct = pa->pa_pc;
    sc->sc_pcitag = pa->pa_tag;
    sc->sc_dmat = pa->pa_dmat;
    sc->sc_ic.ic_defer_eapol_key_input = NULL;
    
    //    rw_init(&sc->ioctl_rwl, "iwxioctl");
    
    err = pci_get_capability(sc->sc_pct, sc->sc_pcitag,
                             PCI_CAP_PCIEXPRESS, &sc->sc_cap_off, NULL);
    if (err == 0) {
        XYLog("%s: PCIe capability structure not found!\n",
              DEVNAME(sc));
        return false;
    }
    
    /* Clear device-specific "PCI retry timeout" register (41h). */
    reg = pci_conf_read(sc->sc_pct, sc->sc_pcitag, 0x40);
    pci_conf_write(sc->sc_pct, sc->sc_pcitag, 0x40, reg & ~0xff00);

    /* Enable bus-mastering and hardware bug workaround. */
    reg = pci_conf_read(sc->sc_pct, sc->sc_pcitag, PCI_COMMAND_STATUS_REG);
    reg |= PCI_COMMAND_MASTER_ENABLE;
    /* if !MSI */
    if (reg & PCI_COMMAND_INTERRUPT_DISABLE) {
        reg &= ~PCI_COMMAND_INTERRUPT_DISABLE;
    }
    pci_conf_write(sc->sc_pct, sc->sc_pcitag, PCI_COMMAND_STATUS_REG, reg);
    
    memtype = pci_mapreg_type(pa->pa_pc, pa->pa_tag, PCI_MAPREG_START);
    err = pci_mapreg_map(pa, PCI_MAPREG_START, memtype, 0,
                         &sc->sc_st, &sc->sc_sh, NULL, &sc->sc_sz, 0);
    if (err) {
        XYLog("%s: can't map mem space\n", DEVNAME(sc));
        return false;
    }
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (IwxBE::pciFamily(pa->pa_tag->configRead16(kIOPCIConfigDeviceID)) != IwxBE::None) {
        sc->sc_msix = 1;
        XYLog("msix intr mode\n");
    } else
#endif
    if (pci_intr_map_msi(pa, &sc->ih)) {
        XYLog("%s: can't map interrupt\n", DEVNAME(sc));
        return false;
    }
    
    if (!sc->sc_msix) {
        /* Hardware bug workaround. */
        reg = pci_conf_read(sc->sc_pct, sc->sc_pcitag,
            PCI_COMMAND_STATUS_REG);
        if (reg & PCI_COMMAND_INTERRUPT_DISABLE)
            reg &= ~PCI_COMMAND_INTERRUPT_DISABLE;
        pci_conf_write(sc->sc_pct, sc->sc_pcitag,
            PCI_COMMAND_STATUS_REG, reg);
    }
    
    int msiIntrIndex = -1;
    for (int index = 0; ; index++)
    {
        int interruptType;
        int ret = pa->pa_tag->getInterruptType(index, &interruptType);
        if (ret != kIOReturnSuccess)
            break;
        if (interruptType &
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
            (sc->sc_msix ? kIOInterruptTypePCIMessagedX : kIOInterruptTypePCIMessaged)
#else
            kIOInterruptTypePCIMessaged
#endif
            )
        {
            msiIntrIndex = index;
            break;
        }
    }
    if (msiIntrIndex == -1) {
        XYLog("%s: can't find MSI interrupt controller\n", DEVNAME(sc));
        return false;
    }

    if (sc->sc_msix)
        sc->sc_ih =
        IOFilterInterruptEventSource::filterInterruptEventSource(this,
                                                                 (IOInterruptEventSource::Action)&ItlIwx::iwx_intr_msix,
                                                                 &ItlIwx::intrFilter
                                                                 ,pa->pa_tag, msiIntrIndex);
    else
        sc->sc_ih = IOFilterInterruptEventSource::filterInterruptEventSource(this,
                                                                             (IOInterruptEventSource::Action)&ItlIwx::iwx_intr, &ItlIwx::intrFilter
                                                                             ,pa->pa_tag, msiIntrIndex);
    if (sc->sc_ih == NULL || pa->workloop->addEventSource(sc->sc_ih) != kIOReturnSuccess) {
        XYLog("%s: can't establish interrupt\n", DEVNAME(sc));
        return false;
    }
    sc->sc_ih->enable();
    
    /* Clear pending interrupts. */
    IWX_WRITE(sc, IWX_CSR_INT_MASK, 0);
    IWX_WRITE(sc, IWX_CSR_INT, ~0);
    IWX_WRITE(sc, IWX_CSR_FH_INT_STATUS, ~0);
    
    sc->sc_hw_rev = IWX_READ(sc, IWX_CSR_HW_REV);
#ifdef AIRPORT_WCL
    if (sc->sc_msix)
        XYLog("BE200 raw HW_REV=0x%x HW_RF_ID=0x%x\n",
              sc->sc_hw_rev, IWX_READ(sc, IWX_CSR_HW_RF_ID));
#endif
    /*
     * In the 8000 HW family the format of the 4 bytes of CSR_HW_REV have
     * changed, and now the revision step also includes bit 0-1 (no more
     * "dash" value). To keep hw_rev backwards compatible - we'll store it
     * in the old format.
     */
    sc->sc_hw_rev = (sc->sc_hw_rev & 0xfff0) |
    (IWX_CSR_HW_REV_STEP(sc->sc_hw_rev << 2) << 2);
    sc->sc_hw_rf_id = IWX_READ(sc, IWX_CSR_HW_RF_ID);
    uint16_t device = sc->sc_pcitag->configRead16(kIOPCIConfigDeviceID);
    uint16_t subsystem_device = sc->sc_pcitag->configRead16(kIOPCIConfigSubSystemID);
    uint16_t subsystem_vendor = sc->sc_pcitag->configRead16(kIOPCIConfigSubSystemVendorID);
    sc->sc_hw_id = (device << 16) + subsystem_device;
    pci_match(PCI_VENDOR_INTEL, device, subsystem_vendor, subsystem_device, iwx_devices,
              nitems(iwx_devices), (void **)&com.sc_cfg_params);
    if (!com.sc_cfg_params) {
        XYLog("%s: Why??? unknown adapter type\n", DEVNAME(sc));
        return false;
    }
    sc->sc_device_family = sc->sc_cfg_params->device_family;
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    sc->sc_be.family = IwxBE::pciFamily(device);
    if (sc->sc_be.family != IwxBE::None) {
        if (!IwxBE::macMatches(sc->sc_be.family, CSR_HW_REV_TYPE(sc->sc_hw_rev))) {
            XYLog("BE PCI/MAC mismatch: device=%04x HW_REV=0x%x\n", device, sc->sc_hw_rev);
            return false;
        }
        sc->sc_cfg = sc->sc_be.family == IwxBE::GL ? &iwl_be_gl_cfg : &iwl_be_bz_cfg;
    }
#endif
    for (i = 0; i < ARRAY_SIZE(iwl_dev_info_table); i++) {
        const struct iwl_dev_info *dev_info = &iwl_dev_info_table[i];
        if ((dev_info->device == (u16)IWL_CFG_ANY ||
             dev_info->device == device) &&
            (dev_info->subdevice == (u16)IWL_CFG_ANY ||
             dev_info->subdevice == subsystem_device) &&
            (dev_info->mac_type == (u16)IWL_CFG_ANY ||
             dev_info->mac_type ==
             CSR_HW_REV_TYPE(sc->sc_hw_rev)) &&
            (dev_info->mac_step == (u8)IWL_CFG_ANY ||
             dev_info->mac_step ==
             IWX_CSR_HW_REV_STEP(sc->sc_hw_rev)) &&
            (dev_info->rf_type == (u16)IWL_CFG_ANY ||
             dev_info->rf_type ==
             CSR_HW_RFID_TYPE(sc->sc_hw_rf_id)) &&
            (dev_info->cdb == IWL_CFG_NO_CDB ||
             CSR_HW_RFID_IS_CDB(sc->sc_hw_rf_id)) &&
            (dev_info->rf_id == (u8)IWL_CFG_ANY ||
             dev_info->rf_id ==
             IWL_SUBDEVICE_RF_ID(subsystem_device)) &&
            (dev_info->no_160 == (u8)IWL_CFG_ANY ||
             dev_info->no_160 ==
             IWL_SUBDEVICE_NO_160(subsystem_device)) &&
            (dev_info->cores == (u8)IWL_CFG_ANY ||
             dev_info->cores ==
             IWL_SUBDEVICE_CORES(subsystem_device))) {
            sc->sc_cfg = dev_info->cfg;
            if (dev_info->name)
                XYLog("Found device: %s fw: %s index: %d:%zu\n", dev_info->name, dev_info->cfg->fwname, i, ARRAY_SIZE(iwl_dev_info_table));
            else if (dev_info->cfg->name)
                XYLog("Found device cfg: %s fw: %s index: %d:%zu\n", dev_info->cfg->name, dev_info->cfg->fwname, i, ARRAY_SIZE(iwl_dev_info_table));
            else
                XYLog("Found device: No Name fw: %s index: %d:%zu\n", dev_info->cfg->fwname, i, ARRAY_SIZE(iwl_dev_info_table));
        }
    }
    /*
     * Workaround for problematic SnJ device: sometimes when
     * certain RF modules are connected to SnJ, the device ID
     * changes to QnJ's ID.  So we are using QnJ's trans_cfg until
     * here.  But if we detect that the MAC type is actually SnJ,
     * we should switch to it here to avoid problems later.
     */
    if (CSR_HW_REV_TYPE(sc->sc_hw_rev) == IWL_CFG_MAC_TYPE_SNJ)
        sc->sc_cfg_params = &iwl_so_trans_cfg;
    
    /*
     * This is a hack to switch from Qu B0 to Qu C0.  We need to
     * do this for all cfgs that use Qu B0, except for those using
     * Jf, which have already been moved to the new table.  The
     * rest must be removed once we convert Qu with Hr as well.
     */
    if (sc->sc_hw_rev == CSR_HW_REV_TYPE_QU_C0) {
        if (sc->sc_cfg == &iwl_ax201_cfg_qu_hr)
            sc->sc_cfg = &iwl_ax201_cfg_qu_c0_hr_b0;
        else if (sc->sc_cfg == &killer1650s_2ax_cfg_qu_b0_hr_b0)
            sc->sc_cfg = &killer1650s_2ax_cfg_qu_c0_hr_b0;
        else if (sc->sc_cfg == &killer1650i_2ax_cfg_qu_b0_hr_b0)
            sc->sc_cfg = &killer1650i_2ax_cfg_qu_c0_hr_b0;
    }

    /* same thing for QuZ... */
    if (sc->sc_hw_rev == CSR_HW_REV_TYPE_QUZ) {
        if (sc->sc_cfg == &iwl_ax201_cfg_qu_hr)
            sc->sc_cfg = &iwl_ax201_cfg_quz_hr;
        else if (sc->sc_cfg == &killer1650s_2ax_cfg_qu_b0_hr_b0)
            sc->sc_cfg = &iwl_ax1650s_cfg_quz_hr;
        else if (sc->sc_cfg == &killer1650i_2ax_cfg_qu_b0_hr_b0)
            sc->sc_cfg = &iwl_ax1650i_cfg_quz_hr;
    }
    if (sc->sc_cfg == NULL) {
        XYLog("No config found for PCI dev %04x/%04x, rev=0x%x, rfid=0x%x\n",
              device, subsystem_device,
              sc->sc_hw_rev, sc->sc_hw_rf_id);
        return false;
    }
    sc->sc_fwname = sc->sc_cfg->fwname;
    /*
     * AX210 (ty-a0-gf-a0): the adapted image is API 68. API 89 is the newest
     * Intel publishes; it is selected with itlwm_ty_api=89 and runs the MLD
     * path this driver uses for BE200. Without the argument nothing changes.
     */
    if (strcmp(sc->sc_fwname, "iwlwifi-ty-a0-gf-a0-68.ucode") == 0) {
        int ty_api = 0;
        PE_parse_boot_argn("itlwm_ty_api", &ty_api, sizeof(ty_api));
        if (ty_api == 89)
            sc->sc_fwname = "iwlwifi-ty-a0-gf-a0-89.ucode";
        else if (ty_api != 0)
            XYLogE("Invalid itlwm_ty_api=%d; AX210 takes 68 (default) or 89 (MLD)\n",
                ty_api);
    }
    if (sc->sc_be.family == IwxBE::GL) {
        int gl_api = 0;
        PE_parse_boot_argn("itlwm_gl_api", &gl_api, sizeof(gl_api));
        if (gl_api != 0 && gl_api != 86 && gl_api != 92 && gl_api != 107 && gl_api != 109) {
            XYLogE("Invalid itlwm_gl_api=%d; adapted BE APIs: 86, 92, 107, 109 (core 109)\n", gl_api);
            return false;
        }
        sc->sc_be.max_api = gl_api;
    }
    XYLog("Found PCI dev %04x/%04x, rev=0x%x, rfid=0x%x fw: %s\n",
          device, subsystem_device,
          sc->sc_hw_rev, sc->sc_hw_rf_id, sc->sc_fwname);
    sc->sc_device_family = sc->sc_cfg->device_family;
    sc->sc_integrated = sc->sc_cfg_params->integrated;
    sc->sc_ltr_delay = sc->sc_cfg_params->ltr_delay;
    sc->sc_low_latency_xtal = sc->sc_cfg_params->low_latency_xtal;
    sc->sc_xtal_latency = sc->sc_cfg_params->xtal_latency;
    sc->sc_tx_with_siso_diversity = sc->sc_cfg->tx_with_siso_diversity;
    sc->sc_wifi6_plus_enabled = iwx_controller_feature_enabled(
        getController(), "EnableWiFi6Plus");
    sc->sc_uhb_supported = sc->sc_cfg->uhb_supported &&
        (sc->sc_device_family != IWX_DEVICE_FAMILY_AX210 || sc->sc_wifi6_plus_enabled);
    /* Register 802.11ax/HE station mode by default. The Info.plist "Enable11ax"
     * policy (default-on) and the legacy "itlwm_he" boot argument are both
     * honoured; an explicit itlwm_he=0 overrides the cached plist value. This
     * replaces the old behaviour that required itlwm_he=1. */
    bool he_enabled = iwx_controller_feature_enabled(getController(), "Enable11ax");
    int he_boot = 0;
    if (PE_parse_boot_argn("itlwm_he", &he_boot, sizeof(he_boot)))
        he_enabled = he_boot == 1;
    if (he_enabled)
        ic->ic_userflags |= IEEE80211_F_HEON;
    iwx_awdl_configure_features(sc, getController());
    
    /* Allocate DMA memory for loading firmware. */
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)
        err = iwx_dma_contig_alloc(sc->sc_dmat, &sc->ctxt_info_dma,
                                   sizeof(struct iwx_context_info_gen3), 0);
    else
        err = iwx_dma_contig_alloc(sc->sc_dmat, &sc->ctxt_info_dma,
                                   sizeof(struct iwx_context_info), 0);
    if (err) {
        XYLog("%s: could not allocate memory for loading firmware\n",
              DEVNAME(sc));
        return false;
    }
    
    /* Allocate interrupt cause table (ICT).*/
    err = iwx_dma_contig_alloc(sc->sc_dmat, &sc->ict_dma,
                               IWX_ICT_SIZE, 1<<IWX_ICT_PADDR_SHIFT);
    if (err) {
        XYLog("%s: could not allocate ICT table\n", DEVNAME(sc));
        goto fail0;
    }
    
    for (txq_i = 0; txq_i < nitems(sc->txq); txq_i++) {
        err = iwx_alloc_tx_ring(sc, &sc->txq[txq_i], txq_i);
        if (err) {
            XYLog("%s: could not allocate TX ring %d\n",
                  DEVNAME(sc), txq_i);
            goto fail4;
        }
    }
    
    err = iwx_alloc_rx_ring(sc, &sc->rxq);
    if (err) {
        XYLog("%s: could not allocate RX ring\n", DEVNAME(sc));
        goto fail4;
    }
    
    taskq_init();
    sc->sc_nswq = taskq_create("iwxns", 1, IPL_NET, 0);
    if (sc->sc_nswq == NULL)
        goto fail4;
    
    ic->ic_phytype = IEEE80211_T_OFDM;    /* not only, but not used */
    ic->ic_opmode = IEEE80211_M_STA;    /* default to BSS mode */
    ic->ic_state = IEEE80211_S_INIT;
    
    /* Set device capabilities. */
    ic->ic_caps =
    IEEE80211_C_WEP |        /* WEP */
    IEEE80211_C_RSN |        /* WPA/RSN */
    IEEE80211_C_SCANALL |    /* device scans all channels at once */
    IEEE80211_C_SCANALLBAND |    /* device scans all bands at once */
    IEEE80211_C_MONITOR |    /* monitor mode supported */
    IEEE80211_C_SHSLOT |    /* short slot time supported */
    IEEE80211_C_SHPREAMBLE;    /* short preamble supported */
    ic->ic_beacon_prot = 0;
    ic->ic_mld_gmac = 0;
    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_BZ) {
        ic->ic_caps &= ~(IEEE80211_C_WEP | IEEE80211_C_MONITOR);
    } else {
        /*
         * AX210/legacy iwx stations rely on net80211's BIP software crypto.
         * Advertising MFP is required for WPA3-SAE/PMF-required APs; the
         * BZ/MLD path below still keeps MFP gated on firmware BIGTK support.
         */
        ic->ic_caps |= IEEE80211_C_MFP;
    }
    
    ic->ic_htcaps = IEEE80211_HTCAP_SGI20;
    ic->ic_htcaps |=
    (IEEE80211_HTCAP_SMPS_DIS << IEEE80211_HTCAP_SMPS_SHIFT);
    ic->ic_htcaps |= (IEEE80211_HTCAP_CBW20_40 | IEEE80211_HTCAP_SGI40);
    ic->ic_htcaps |= IEEE80211_HTCAP_LDPC;  /* all of the gen2/gen3 cards support LDPC */
    ic->ic_htxcaps = 0;
    ic->ic_txbfcaps = 0;
    ic->ic_aselcaps = 0;
    ic->ic_ampdu_params = (IEEE80211_AMPDU_PARAM_SS_4 | 0x3 /* 64k */);
    ic->ic_caps |= (IEEE80211_C_QOS | IEEE80211_C_TX_AMPDU_SETUP_IN_HW |
        IEEE80211_C_TX_AMPDU | IEEE80211_C_TX_AMSDU | IEEE80211_C_AMSDU_IN_AMPDU);
    ic->ic_caps |= IEEE80211_C_SUPPORTS_VHT_EXT_NSS_BW;
    
    ic->ic_sup_rates[IEEE80211_MODE_11A] = ieee80211_std_rateset_11a;
    ic->ic_sup_rates[IEEE80211_MODE_11B] = ieee80211_std_rateset_11b;
    ic->ic_sup_rates[IEEE80211_MODE_11G] = ieee80211_std_rateset_11g;
    
    for (i = 0; i < nitems(sc->sc_phyctxt); i++) {
        sc->sc_phyctxt[i].id = i;
    }
    
    /* IBSS channel undefined for now. */
    ic->ic_ibss_chan = &ic->ic_channels[1];
    
    ic->ic_max_rssi = IWX_MAX_DBM - IWX_MIN_DBM;
    
    ifp->if_softc = sc;
    ifp->if_flags = IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST | IFF_DEBUG;
    ifp->if_ioctl = iwx_ioctl;
    ifp->if_start = iwx_start;
    ifp->if_watchdog = iwx_watchdog;
    memcpy(ifp->if_xname, DEVNAME(sc), IFNAMSIZ);
    
    if_attach(ifp);
    ieee80211_ifattach(ifp, getController());
    ieee80211_media_init(ifp);
    
#if NBPFILTER > 0
    iwx_radiotap_attach(sc);
#endif
    for (i = 0; i < nitems(sc->sc_rxba_data); i++) {
        struct iwx_rxba_data *rxba = &sc->sc_rxba_data[i];
        rxba->baid = IWX_RX_REORDER_DATA_INVALID_BAID;
        rxba->sc = sc;
        timeout_set(&rxba->session_timer, iwx_rx_ba_session_expired,
                    rxba);
        timeout_set(&rxba->reorder_buf.reorder_timer,
                    iwx_reorder_timer_expired, &rxba->reorder_buf);
        for (j = 0; j < nitems(rxba->entries); j++)
        ml_init(&rxba->entries[j].frames);
    }
    task_set(&sc->init_task, iwx_init_task, sc, "iwx_init_task");
    task_set(&sc->mcc_task, iwx_mcc_task, sc, "iwx_mcc_task");
    task_set(&sc->newstate_task, iwx_newstate_task, sc, "iwx_newstate_task");
    task_set(&sc->sc_setkey_task, iwx_setkey_task, sc, "iwx_setkey_task");
    task_set(&sc->start_task, iwx_start_deferred, sc, "iwx_start_task");
    task_set(&sc->mld_link_task, iwx_mld_active_link_task, sc,
        "iwx_mld_active_link_task");
    task_set(&sc->mld_tpt_task, iwx_mld_tpt_task, sc, "iwx_mld_tpt_task");
    timeout_set(&sc->sc_mld_tpt_timer, iwx_mld_tpt_timer, sc);
    task_set(&sc->sc_scan_task, iwx_scan_task, sc, "iwx_scan_task");
    task_set(&sc->sc_sae_join_task, iwx_sae_join_task, sc, "iwx_sae_join");
    task_set(&sc->ba_task, iwx_ba_task, sc, "iwx_ba_task");
    task_set(&sc->mac_ctxt_task, iwx_mac_ctxt_task, sc, "iwx_mac_ctxt_task");
    task_set(&sc->chan_ctxt_task, iwx_chan_ctxt_task, sc, "iwx_chan_ctxt_task");
    
    ic->ic_node_alloc = iwx_node_alloc;
    ic->ic_sae_defer_join = iwx_defer_sae_join;
#if defined(AIRPORT_WCL) || defined(ITLWM_BE_SUPPORT)
    if (sc->sc_use_mld_api && ic->ic_feature_ttlm) {
        ic->ic_ttlm_schedule = iwx_ttlm_schedule;
        ic->ic_ttlm_apply = iwx_ttlm_apply;
    }
#endif
    ic->ic_bgscan_start = iwx_bgscan;
#ifdef AIRPORT_WCL
    ic->ic_wcl_scan_restart_supported = true;
#endif
    ic->ic_awdl_listen = iwx_awdl_listen;
    ic->ic_awdl_tx = iwx_awdl_tx;
    ic->ic_set_key = iwx_set_key;
    ic->ic_delete_key = iwx_delete_key;
    
    /* Override 802.11 state transition machine. */
    sc->sc_newstate = ic->ic_newstate;
    ic->ic_newstate = iwx_newstate;
    ic->ic_ft_set_channel = iwx_ft_set_channel;
    ic->ic_updateprot = iwx_updateprot;
    ic->ic_updateslot = iwx_updateslot;
    ic->ic_updateedca = iwx_updateedca;
    ic->ic_updatedtim = iwx_updatedtim;
    ic->ic_ampdu_rx_start = iwx_ampdu_rx_start;
    ic->ic_ampdu_rx_stop = iwx_ampdu_rx_stop;
    ic->ic_ampdu_tx_start = iwx_ampdu_tx_start;
    ic->ic_ampdu_tx_stop = iwx_ampdu_tx_stop;
    ic->ic_update_chw = iwx_update_chw;
    /*
     * We cannot read the MAC address without loading the
     * firmware from disk. Postpone until mountroot is done.
     */
    //    config_mountroot(self, iwx_attach_hook);
    err = iwx_preinit(sc);
    if (err) {
        goto fail5;
    }
    return true;
    
fail5:
    for (i = 0; i < nitems(sc->sc_rxba_data); i++) {
        struct iwx_rxba_data *rxba = &sc->sc_rxba_data[i];
        iwx_clear_reorder_buffer(sc, rxba);
    }
fail4:    while (--txq_i >= 0)
    iwx_free_tx_ring(sc, &sc->txq[txq_i]);
    iwx_free_rx_ring(sc, &sc->rxq);
fail3:    if (sc->ict_dma.vaddr != NULL)
    iwx_dma_contig_free(&sc->ict_dma);

fail0:    iwx_dma_contig_free(&sc->ctxt_info_dma);
    return false;
}

#if NBPFILTER > 0
void ItlIwx::
iwx_radiotap_attach(struct iwx_softc *sc)
{
    bpfattach(&sc->sc_drvbpf, &sc->sc_ic.ic_if, DLT_IEEE802_11_RADIO,
              sizeof (struct ieee80211_frame) + IEEE80211_RADIOTAP_HDRLEN);
    
    sc->sc_rxtap_len = sizeof sc->sc_rxtapu;
    sc->sc_rxtap.wr_ihdr.it_len = htole16(sc->sc_rxtap_len);
    sc->sc_rxtap.wr_ihdr.it_present = htole32(IWX_RX_RADIOTAP_PRESENT);
    
    sc->sc_txtap_len = sizeof sc->sc_txtapu;
    sc->sc_txtap.wt_ihdr.it_len = htole16(sc->sc_txtap_len);
    sc->sc_txtap.wt_ihdr.it_present = htole32(IWX_TX_RADIOTAP_PRESENT);
}
#endif

void ItlIwx::
iwx_mcc_task(void *arg)
{
    auto sc = static_cast<struct iwx_softc *>(arg);
    auto that = container_of(sc, ItlIwx, com);
    struct _ifnet *ifp = &sc->sc_ic.ic_if;
    char mcc[3];
    uint8_t sourceId;
    int s = splnet();
    if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) || !sc->sc_mcc_request_pending ||
        !(ifp->if_flags & IFF_RUNNING)) {
        splx(s);
        return;
    }
    memcpy(mcc, sc->sc_mcc_request, sizeof(mcc));
    sourceId = sc->sc_mcc_source;
    sc->sc_mcc_request_pending = 0;
    splx(s);

    int err = that->iwx_process_mcc_request(sc, mcc, sourceId);
    if (err) {
        s = splnet();
        bool deferred = (sc->sc_flags & IWX_FLAG_SHUTDOWN) ||
            !(ifp->if_flags & IFF_RUNNING);
        if (deferred && !sc->sc_mcc_request_pending) {
            memcpy(sc->sc_mcc_request, mcc, sizeof(mcc));
            sc->sc_mcc_source = sourceId;
            sc->sc_mcc_request_pending = 1;
        }
        splx(s);
        XYLog("%s: could not update LAR MCC (error %d)\n",
              DEVNAME(sc), err);
    }

    s = splnet();
    bool pending = sc->sc_mcc_request_pending &&
        !(sc->sc_flags & IWX_FLAG_SHUTDOWN);
    splx(s);
    if (pending)
        that->iwx_add_task(sc, systq, &sc->mcc_task);
}

void ItlIwx::
iwx_init_task(void *arg1)
{
    XYLog("%s\n", __FUNCTION__);
    struct iwx_softc *sc = (struct iwx_softc *)arg1;
    ItlIwx *that = container_of(sc, ItlIwx, com);
    if (!that->getMainWorkLoop()->inGate()) {
        that->getMainCommandGate()->runAction(
            [](OSObject *, void *arg0, void *, void *, void *) -> IOReturn {
                iwx_init_task(arg0);
                return kIOReturnSuccess;
            }, arg1);
        return;
    }
    struct _ifnet *ifp = &sc->sc_ic.ic_if;

    int s = splnet();
    int generation = sc->sc_generation;
    int fatal = (sc->sc_flags & (IWX_FLAG_HW_ERR | IWX_FLAG_RFKILL));
#ifdef AIRPORT_WCL
    iwx_record_diagnostic(sc, "recovery-execute", __FUNCTION__, __LINE__, 0, 0);
    iwx_publish_diagnostics(sc);
#endif
    
    //    rw_enter_write(&sc->ioctl_rwl);
    if (generation != sc->sc_generation) {
        //        rw_exit(&sc->ioctl_rwl);
        splx(s);
        return;
    }
    
    if (ifp->if_flags & IFF_RUNNING)
        that->iwx_stop(ifp);
    else
        sc->sc_flags &= ~IWX_FLAG_HW_ERR;
    
    if (!fatal && (ifp->if_flags & (IFF_UP | IFF_RUNNING)) == IFF_UP)
#ifdef AIRPORT_WCL
    {
        int error = that->iwx_init(ifp);
        iwx_mark_outer_progress(sc, error ? "recovery-init-returned-error" : "recovery-init-complete",
                                __LINE__, error);
        if (error && error != ENXIO && !(ifp->if_flags & IFF_RUNNING)) {
            sc->sc_ic.ic_wcl_mac_reconfig = false;
            ifp->if_flags &= ~IFF_UP;
            if (sc->sc_ic.ic_event_handler)
                sc->sc_ic.ic_event_handler(&sc->sc_ic, IEEE80211_EVT_DRIVER_STOPPED, NULL);
        }
    }
#else
        that->iwx_init(ifp);
#endif
    
    //    rw_exit(&sc->ioctl_rwl);
    splx(s);
}

int ItlIwx::
iwx_resume(struct iwx_softc *sc)
{
    pcireg_t reg;
    
    /* Clear device-specific "PCI retry timeout" register (41h). */
    reg = pci_conf_read(sc->sc_pct, sc->sc_pcitag, 0x40);
    pci_conf_write(sc->sc_pct, sc->sc_pcitag, 0x40, reg & ~0xff00);
    
    if (!sc->sc_msix) {
        /* Hardware bug workaround. */
        reg = pci_conf_read(sc->sc_pct, sc->sc_pcitag,
                            PCI_COMMAND_STATUS_REG);
        if (reg & PCI_COMMAND_INTERRUPT_DISABLE)
            reg &= ~PCI_COMMAND_INTERRUPT_DISABLE;
        pci_conf_write(sc->sc_pct, sc->sc_pcitag,
                       PCI_COMMAND_STATUS_REG, reg);
    }

    iwx_enable_rfkill_int(sc);
    iwx_check_rfkill(sc);

    return iwx_prepare_card_hw(sc);
}

int ItlIwx::
iwx_activate(struct iwx_softc *sc, int act)
{
    struct _ifnet *ifp = &sc->sc_ic.ic_if;
    int err = 0;
    
    switch (act) {
        case DVACT_QUIESCE:
            /* Also cancel a firmware load that has not reached IFF_RUNNING. */
            iwx_stop(ifp);
            break;
        case DVACT_RESUME:
            err = iwx_resume(sc);
            if (err)
                XYLog("%s: could not initialize hardware\n",
                      DEVNAME(sc));
            break;
        case DVACT_WAKEUP:
            /* Hardware should be up at this point. */
            if (iwx_set_hw_ready(sc))
                iwx_schedule_recovery(sc, __FUNCTION__, __LINE__);
            break;
    }
    
    return 0;
}
