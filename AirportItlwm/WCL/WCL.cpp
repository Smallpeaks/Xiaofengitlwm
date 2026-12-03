//
//  WCL.cpp
//  AirportItlwm
//
//  Created by Xiaofeng on 2026/11/8.
//  Copyright © 2026 Xiaofeng. All rights reserved.
//

#ifdef AIRPORT_WCL
#include "../AirportItlwmV2.hpp"
#include "../AirportItlwmSkywalkInterface.hpp"
#include <kern/thread_call.h>
#include <kern/clock.h>
#include <net80211/ieee80211_node.h>
#include <net80211/ieee80211_ioctl.h>
#include <net80211/ieee80211_priv.h>
#include <os/log.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>

static os_log_t wclLog;
#define WCL_LOG(...) os_log(wclLog, "WCL " __VA_ARGS__)

extern IOCommandGate *_fCommandGate;

static AirportWCL::ChannelBand wclChannelBand(const ieee80211_channel *channel)
{
    return IEEE80211_IS_CHAN_6GHZ(channel) ? AirportWCL::ChannelBand::GHz6 :
        (IEEE80211_IS_CHAN_5GHZ(channel) ? AirportWCL::ChannelBand::GHz5 :
            AirportWCL::ChannelBand::GHz2);
}

// Ported from the Eric tree: the negotiated channel of the link, as a D11AC
// chanspec with the real width and band. 320 MHz has no chanspec form, so it
// reports its primary 20 MHz and leaves the width to the EHT Operation IE.
static uint16_t wclCurrentChannelSpec(ieee80211com *ic)
{
    const auto ni = ic->ic_bss;
    if (ic->ic_state != IEEE80211_S_RUN || !ni || !ni->ni_chan ||
        ni->ni_chan == IEEE80211_CHAN_ANYC)
        return 0;
    unsigned primary = ieee80211_chan2number(ic, ni->ni_chan);
    unsigned width;
    switch (ni->ni_chw) {
        case IEEE80211_CHAN_WIDTH_20_NOHT:
        case IEEE80211_CHAN_WIDTH_20: width = 20; break;
        case IEEE80211_CHAN_WIDTH_40: width = 40; break;
        case IEEE80211_CHAN_WIDTH_80: width = 80; break;
        case IEEE80211_CHAN_WIDTH_160: width = 160; break;
        case IEEE80211_CHAN_WIDTH_320:
            return AirportWCL::channelSpec20(primary, wclChannelBand(ni->ni_chan));
        default: return 0;
    }
    int centerFrequency = ni->ni_eht_center_freq1 ? ni->ni_eht_center_freq1 :
        ni->ni_chan->ic_center_freq1;
    int offset = centerFrequency - ni->ni_chan->ic_freq;
    if (width > 20 && (!centerFrequency || offset % 5))
        return 0;
    unsigned center = width == 20 ? primary : int(primary) + offset / 5;
    return AirportWCL::channelSpec(primary, center, width, wclChannelBand(ni->ni_chan));
}

static struct BeaconPublishCounters {
    uint32_t event_entries;
    uint32_t event_null;
    uint32_t event_gate_pass;
    uint32_t event_gate_skip;
    uint32_t entries;
    uint32_t null_node;
    uint32_t bad_esslen;
    uint32_t invalid_ies;
    uint32_t nameless;
    uint32_t ssid_from_ie;
    uint32_t null_chan;
    uint32_t zero_channel;
    uint32_t alloc_failed;
    uint32_t posted;
    uint32_t last_channel;
    uint32_t last_channel_code;
    uint32_t last_channel_spec;
    uint32_t last_flags;
    uint32_t last_ie_len;
    uint32_t last_ssid_len;
    int32_t last_rssi;
    uint32_t finish_status;
} beaconPublishCounters = {};

constexpr uint32_t WCL_SCAN_RESULT_MSG = 0xc9;
constexpr uint32_t WCL_BEACON_META_LEN = 0x44;
constexpr uint32_t WCL_MAX_IE_LEN = 0x800;
constexpr uint32_t WCL_FLAG_SSID_PRESENT = 0x2;
constexpr uint32_t WCL_FLAG_RSSI_PRESENT = 0x4000;

static uint8_t wclChannelCodeFromSpec(uint16_t spec)
{
    constexpr uint8_t directThreshold[7] = {5, 10, 20, 40, 160, 80, 160};
    const uint8_t code = (spec >> 11) & 7;
    const uint8_t low = spec & 0xff;

    if (code == 7 || low == 0)
        return low;
    if (low <= directThreshold[code])
        return low;

    uint32_t mapped = low - ((low * 0xcd) >> 11) + 2;
    mapped += (spec >> 6) & 0x1c;
    return mapped < 0x100 ? uint8_t(mapped) : 0;
}

#pragma pack(push, 1)
struct WCLBeaconMetaData {
    uint32_t ie_len;
    uint16_t channel_spec;
    uint8_t ssid[32];
    uint8_t ssid_len;
    uint8_t channel;
    uint8_t reserved0;
    uint8_t bssid[6];
    uint8_t reserved_align;
    int32_t rssi;
    int16_t noise;
    uint16_t reserved_channel;
    uint16_t interval;
    uint16_t capability;
    uint8_t phy_type;
    uint8_t reserved2[3];
    uint32_t flags;
};

struct WCLBeaconMessage {
    WCLBeaconMetaData metadata;
    uint8_t ies[WCL_MAX_IE_LEN];
};
#pragma pack(pop)
static_assert(sizeof(WCLBeaconMetaData) == WCL_BEACON_META_LEN, "WCLBeaconMetaData size");
static_assert(offsetof(WCLBeaconMetaData, bssid) == 0x29, "bssid offset");
static_assert(offsetof(WCLBeaconMetaData, rssi) == 0x30, "rssi offset");
static_assert(offsetof(WCLBeaconMetaData, flags) == 0x40, "flags offset");
static_assert(sizeof(WCLBeaconMessage) == 0x844, "WCLBeaconMessage size");


void AirportItlwmSkywalkInterface::publishWCLDiagnostics(
    uint32_t stage, IOReturn status, const AirportWCL::JoinRequest *request)
{
    wclDiag.magic = 0x57434c31;
    wclDiag.stage = stage;
    wclDiag.status = uint32_t(status);

    if (request) {
        wclDiag.auth = uint32_t(AirportWCL::classifyLegacyAuth(*request));
        wclDiag.upperAuth = request->upperAuth;
        wclDiag.lowerAuth = request->lowerAuth;
        wclDiag.cipher = request->keyCipher;
        wclDiag.keyLength = request->keyLength;
        wclDiag.rsnLength = request->rsnLength;
        wclDiag.ssidLength = request->ssidLength;
        memcpy(wclDiag.bssid, request->bssid, sizeof(wclDiag.bssid));
    }

    ieee80211com *ic = fHalService ? fHalService->get80211Controller() : nullptr;
    if (ic) {
        wclDiag.driverState = uint32_t(ic->ic_state);
        wclDiag.interfaceFlags = uint32_t(ic->ic_if.if_flags);
        wclDiag.scanPendingFlag = scanPending ? 1 : 0;
        wclDiag.joinPendingFlag = joinPending ? 1 : 0;
        wclDiag.deferredJoinFlag = joinDeferred ? 1 : 0;
        wclDiag.bgscanFlag = (ic->ic_flags & IEEE80211_F_BGSCAN) ? 1 : 0;
    }

    OSDictionary *dict = OSDictionary::withCapacity(24);
    if (!dict)
        return;

    dict->setObject("magic", OSNumber::withNumber(wclDiag.magic, 32));
    dict->setObject("entryCount", OSNumber::withNumber(wclDiag.entryCount, 32));
    dict->setObject("lastEntry", OSNumber::withNumber(wclDiag.lastEntry, 32));
    dict->setObject("stage", OSNumber::withNumber(wclDiag.stage, 32));
    dict->setObject("status", OSNumber::withNumber(wclDiag.status, 32));
    dict->setObject("auth", OSNumber::withNumber(wclDiag.auth, 32));
    dict->setObject("upperAuth", OSNumber::withNumber(wclDiag.upperAuth, 32));
    dict->setObject("lowerAuth", OSNumber::withNumber(wclDiag.lowerAuth, 32));
    dict->setObject("cipher", OSNumber::withNumber(wclDiag.cipher, 32));
    dict->setObject("keyLength", OSNumber::withNumber(wclDiag.keyLength, 32));
    dict->setObject("rsnLength", OSNumber::withNumber(wclDiag.rsnLength, 32));
    dict->setObject("ssidLength", OSNumber::withNumber(wclDiag.ssidLength, 32));
    dict->setObject("driverState", OSNumber::withNumber(wclDiag.driverState, 32));
    dict->setObject("interfaceFlags", OSNumber::withNumber(wclDiag.interfaceFlags, 32));
    dict->setObject("rawUpperAuth", OSNumber::withNumber(wclDiag.rawUpperAuth, 32));
    dict->setObject("rawLowerAuth", OSNumber::withNumber(wclDiag.rawLowerAuth, 32));
    dict->setObject("rawCipher", OSNumber::withNumber(wclDiag.rawCipher, 32));
    dict->setObject("rawKeyLength", OSNumber::withNumber(wclDiag.rawKeyLength, 32));
    dict->setObject("rawRsnLength", OSNumber::withNumber(wclDiag.rawRsnLength, 32));
    dict->setObject("rawSsidLength", OSNumber::withNumber(wclDiag.rawSsidLength, 32));
    dict->setObject("candidateCount", OSNumber::withNumber(wclDiag.candidateCount, 32));
    dict->setObject("channel", OSNumber::withNumber(wclDiag.channel, 32));
    dict->setObject("scanPending", OSNumber::withNumber(wclDiag.scanPendingFlag, 32));
    dict->setObject("joinPending", OSNumber::withNumber(wclDiag.joinPendingFlag, 32));
    dict->setObject("deferredJoin", OSNumber::withNumber(wclDiag.deferredJoinFlag, 32));
    dict->setObject("bgscan", OSNumber::withNumber(wclDiag.bgscanFlag, 32));
    dict->setObject("rejectReason", OSNumber::withNumber(wclDiag.rejectReason, 32));
    dict->setObject("deferReason", OSNumber::withNumber(wclDiag.deferReason, 32));

    bool emptyBssid = true;
    for (uint8_t value : wclDiag.bssid) {
        if (value != 0) {
            emptyBssid = false;
            break;
        }
    }
    if (!emptyBssid)
        dict->setObject("bssid", OSData::withBytes(wclDiag.bssid, sizeof(wclDiag.bssid)));

    instance->setProperty("WCLDiagnostics", dict);
    dict->release();
}

struct AirportItlwmSkywalkInterface::CountryUpdate {
    AirportItlwmSkywalkInterface *interface;
    AirportItlwm *controller;
    IOCommandGate *gate;
    IO80211WorkQueue *queue;
    thread_call_t call;
};

void AirportItlwmSkywalkInterface::deferWCLCountryUpdate()
{
    auto queue = instance->getWorkQueue();
    if (wclStopping || !_fCommandGate || !queue)
        return;
    auto update = static_cast<CountryUpdate *>(IOMalloc(sizeof(CountryUpdate)));
    if (!update)
        return;
    update->call = thread_call_allocate(wclCountryUpdateThread, update);
    if (!update->call) {
        IOFree(update, sizeof(*update));
        return;
    }
    update->interface = this;
    update->controller = instance;
    update->gate = _fCommandGate;
    update->queue = queue;
    retain();
    instance->retain();
    update->gate->retain();
    queue->retain();
    thread_call_enter(update->call);
}

void AirportItlwmSkywalkInterface::wclCountryUpdateThread(void *arg, void *)
{
    auto update = static_cast<CountryUpdate *>(arg);
    // Native country notifications synchronously query WCL. Holding the gate
    // is necessary, but executing on the driver's workloop thread is forbidden.
    update->gate->runAction(wclCountryUpdateGated, update);
    thread_call_free(update->call);
    update->interface->release();
    update->controller->release();
    update->gate->release();
    update->queue->release();
    IOFree(update, sizeof(*update));
}

IOReturn AirportItlwmSkywalkInterface::wclCountryUpdateGated(
    OSObject *, void *arg, void *, void *, void *)
{
    auto update = static_cast<CountryUpdate *>(arg);
    if (update->interface->wclStopping)
        return kIOReturnNotReady;
    if (!update->queue->inGate() || update->queue->onThread())
        return kIOReturnNotPermitted;
    update->interface->postMessage(APPLE80211_M_COUNTRY_CODE_CHANGED, nullptr, 0, false);
    return kIOReturnSuccess;
}

bool AirportItlwmSkywalkInterface::initWCL()
{
    if (!wclLog) {
        wclLog = os_log_create("com.zxystd.AirportItlwm", "WCL");
        if (!wclLog)
            wclLog = OS_LOG_DEFAULT;
    }
    joinTimer = IOTimerEventSource::timerEventSource(this, wclJoinTimeout);
    if (!joinTimer)
        return false;
    bool ready = instance->getWorkQueue()->addEventSource(joinTimer) == kIOReturnSuccess;
    WCL_LOG("initialization ready=%{public}d", (int)ready);
    publishWCLDiagnostics(1, ready ? kIOReturnSuccess : kIOReturnNoResources);
    return ready;
}

void AirportItlwmSkywalkInterface::stopWCL()
{
    // Pending country tasks must observe shutdown under the same gate.
    if (_fCommandGate)
        _fCommandGate->runAction(stopWCLGated, this);
    wclStopping = true;
    if (joinTimer) {
        joinTimer->cancelTimeout();
        if (joinTimer->getWorkLoop())
            joinTimer->getWorkLoop()->removeEventSource(joinTimer);
        OSSafeReleaseNULL(joinTimer);
    }
    if (scanSource)
        scanSource->cancelTimeout();
    scanPending = joinPending = false;
    joinDeferred = false;
    explicit_bzero(&deferredJoin, sizeof(deferredJoin));
    if (fHalService) {
        ieee80211com *ic = fHalService->get80211Controller();
        ic->ic_wcl_join_requested = false;
        ic->ic_wcl_scan_requested = false;
        explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    }
}

IOReturn AirportItlwmSkywalkInterface::stopWCLGated(
    OSObject *, void *arg, void *, void *, void *)
{
    auto self = static_cast<AirportItlwmSkywalkInterface *>(arg);
    self->portAuthorized = false;
    self->updateWCLLinkQuality(true);
    self->wclStopping = true;
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::updateWCLLinkQuality(bool force)
{
    if (_fCommandGate)
        _fCommandGate->runAction(updateWCLLinkQualityGated, this,
                                reinterpret_cast<void *>(uintptr_t(force)));
}

IOReturn AirportItlwmSkywalkInterface::updateWCLLinkQualityGated(
    OSObject *, void *arg0, void *arg1, void *, void *)
{
    auto self = static_cast<AirportItlwmSkywalkInterface *>(arg0);
    if (self->wclStopping || !self->fHalService)
        return kIOReturnNotReady;
    auto queue = self->instance->getWorkQueue();
    if (!queue || !queue->inGate())
        return kIOReturnNotPermitted;
    auto interface = self->mExpansionData ? self->getBSDInterface() : nullptr;
    if (!interface) {
        self->wclLinkQualityInterface = nullptr;
        self->wclReportedLinkQuality = -2;
        return kIOReturnNotReady;
    }
    auto ic = self->fHalService->get80211Controller();
    int quality = -2;
    if (self->portAuthorized && self->linkState() == kIO80211NetworkLinkUp &&
        (ifnet_flags(interface) & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING) &&
        ic && ic->ic_state == IEEE80211_S_RUN && ic->ic_bss &&
        IEEE80211_ADDR_EQ(ic->ic_bss->ni_bssid, self->joinBSSID)) {
        int rssi = IWM_MIN_DBM + ic->ic_bss->ni_rssi;
        quality = rssi >= -70 ? 100 : (rssi >= -85 ? 50 : 20);
    }
    if (arg1 || quality != self->wclReportedLinkQuality ||
        interface != self->wclLinkQualityInterface) {
        self->setLQM(static_cast<unsigned long long>(static_cast<long long>(quality)));
        self->wclReportedLinkQuality = quality;
        self->wclLinkQualityInterface = interface;
    }
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::free()
{
    if (joinTimer)
        stopWCL();
    IO80211InfraProtocol::free();
}

IOReturn AirportItlwmSkywalkInterface::wclCommand(OSObject *, void *a0, void *a1, void *a2, void *)
{
    auto self = static_cast<AirportItlwmSkywalkInterface *>(a0);
    if (self->wclStopping)
        return kIOReturnNotReady;
    switch (uintptr_t(a1)) {
        case 13: return self->copyWCLChannels(a2);
        case 14: return self->copyWCLTrafficCounters(a2);
        case 15:
            return self->fHalService->setScanHomeAwayTime(
                AirportWCL::read32(static_cast<const uint8_t *>(a2)));
        case 12:
            self->handleWCLEvent(int(uintptr_t(a2)), nullptr);
            return kIOReturnSuccess;
        case 11: self->clearWCLPMKSA(); return kIOReturnSuccess;
        case 8: return self->installWCLKey(static_cast<apple80211_key *>(a2));
        case 9: return self->accessWCLRSN(static_cast<apple80211_rsn_ie_data *>(a2), true);
        case 10: return self->accessWCLRSN(static_cast<apple80211_rsn_ie_data *>(a2), false);
        case 0: return self->beginWCLScan(static_cast<apple80211ScanRequest *>(a2));
        case 1: return self->beginWCLJoin(static_cast<apple80211AssocCandidates *>(a2));
        case 2: return self->abortWCLJoin();
        case 3: return self->leaveWCLNetwork();
        case 6: return self->copyWCLExtendedBss(a2);
        case 7:
            if (!a2 || !self->wclBssValid || !self->wclAssociatedBeacons)
                return kIOReturnNotReady;
            memcpy(a2, self->wclBeaconInfo, sizeof(self->wclBeaconInfo));
            return kIOReturnSuccess;
        case 5: {
            if (!a2 || !self->wclBssValid)
                return kIOReturnNotReady;
            memcpy(a2, self->wclBssInfo, sizeof(self->wclBssInfo));
            /* Ported from the Eric tree: report the link's live channel with its
             * real width and band (the 6 GHz band bit included). */
            auto ic = self->fHalService->get80211Controller();
            if (uint16_t spec = wclCurrentChannelSpec(ic)) {
                auto bss = static_cast<AirportWCL::BeaconMetadata *>(a2);
                bss->channelSpec = spec;
                bss->channel = ieee80211_chan2number(ic, ic->ic_bss->ni_chan);
            }
            return kIOReturnSuccess;
        }
        case 4:
            self->finishWCLScan(kIOReturnAborted);
            return kIOReturnSuccess;
    }
    return kIOReturnUnsupported;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_SCAN_REQ(apple80211ScanRequest *request)
{
    return _fCommandGate->runAction(wclCommand, this, nullptr, request);
}

IOReturn AirportItlwmSkywalkInterface::setWCL_SCAN_ABORT(void *)
{
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(4));
}

IOReturn AirportItlwmSkywalkInterface::setWCL_ASSOCIATE(apple80211AssocCandidates *request)
{
    wclDiag.entryCount++;
    wclDiag.lastEntry = 1;
    publishWCLDiagnostics(2, kIOReturnSuccess);
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(1), request);
}

#if __IO80211_TARGET == __MAC_15_2
IOReturn AirportItlwmSkywalkInterface::setWCL_JOIN_ABORT(void *)
#else
IOReturn AirportItlwmSkywalkInterface::setWCL_JOIN_ABORT(apple80211_wcl_abort_join *)
#endif
{
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(2));
}

IOReturn AirportItlwmSkywalkInterface::setWCL_LEAVE_NETWORK(apple80211_leave_network *)
{
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(3));
}

IOReturn AirportItlwmSkywalkInterface::beginWCLScan(apple80211ScanRequest *request)
{
    AirportWCL::ScanRequest scan;
    if (!AirportWCL::decodeScan(request, sizeof(apple80211_scan_data), scan))
        return kIOReturnBadArgument;
    ieee80211com *ic = fHalService->get80211Controller();
    if (!(ic->ic_if.if_flags & IFF_RUNNING))
        return kIOReturnNotReady;
    if (scanPending || joinPending || (ic->ic_flags & IEEE80211_F_BGSCAN))
        return kIOReturnBusy;
    if (ic->ic_state == IEEE80211_S_AUTH || ic->ic_state == IEEE80211_S_ASSOC)
        return kIOReturnBusy;
    if (scan.channelCount) {
        bool usable = false;
        for (unsigned index = 1; index <= IEEE80211_CHAN_MAX; ++index) {
            const auto &channel = ic->ic_channels[index];
            if (channel.ic_flags) {
                unsigned number = ieee80211_chan2number(ic, &channel);
                bool is6GHz = IEEE80211_IS_CHAN_6GHZ(&channel);
                if (AirportWCL::scanChannelSelected(scan.channels, scan.channels6GHz,
                                                    is6GHz, true, number))
                    usable = true;
            }
        }
        if (!usable)
            return kIOReturnUnsupported;
    }
    uint32_t legacyRequested = 0, sixRequested = 0;
    for (size_t i = 0; i < sizeof(scan.channels); ++i) {
        for (uint8_t bit = 0; bit < 8; ++bit) {
            legacyRequested += (scan.channels[i] >> bit) & 1;
            sixRequested += (scan.channels6GHz[i] >> bit) & 1;
        }
    }
    const bool preExistingInternalScan = ic->ic_state == IEEE80211_S_SCAN &&
        !ic->ic_wcl_scan_requested;
    setProperty("LastScanLegacyRequested", OSNumber::withNumber(legacyRequested, 32));
    setProperty("LastScan6GHzRequested", OSNumber::withNumber(sixRequested, 32));
    setProperty("LastScanChannelCount", OSNumber::withNumber(scan.channelCount, 32));
    setProperty("LastScanType", OSNumber::withNumber(scan.type, 32));
    setProperty("LastScanRestart", OSNumber::withNumber(preExistingInternalScan ? 1 : 0, 32));
    setProperty("LastWCLScanRequest", request, sizeof(apple80211_scan_data));
    scanPending = true;
    scanCompleted = false;
    scanSkipCompletion = ic->ic_state == IEEE80211_S_SCAN &&
        ((scan.type != 2 && scan.ssidLength != 0) ||
         ic->ic_wcl_scan_ssid_length != 0 || ic->ic_des_esslen != 0);
    ic->ic_wcl_scan_requested = true;
    ic->ic_wcl_scan_restart = preExistingInternalScan;
    ic->ic_wcl_scan_active = scan.type != 2 && scan.ssidLength != 0;
    ic->ic_wcl_scan_ssid_length = scan.type == 2 ? 0 : scan.ssidLength;
    memcpy(ic->ic_wcl_scan_ssid, scan.ssid, sizeof(scan.ssid));
    ic->ic_wcl_scan_restricted = scan.channelCount != 0;
    memcpy(ic->ic_wcl_scan_channels, scan.channels, sizeof(scan.channels));
    memcpy(ic->ic_wcl_scan_channels6GHz, scan.channels6GHz,
           sizeof(scan.channels6GHz));
    uint32_t sixInjected = 0;
    setProperty("LastScan6GHzInjected", OSNumber::withNumber(sixInjected, 32));
    scanSource->setTimeoutMS(20000);
    if (preExistingInternalScan) {
        int error = ic->ic_newstate(ic, IEEE80211_S_SCAN, -1);
        if (error) {
            scanPending = false;
            ic->ic_wcl_scan_requested = false;
            ic->ic_wcl_scan_restart = false;
            scanSource->cancelTimeout();
            return kIOReturnError;
        }
        return kIOReturnSuccess;
    }
    if (ic->ic_state == IEEE80211_S_RUN) {
        ieee80211_begin_cache_bgscan(&ic->ic_if);
        if (!(ic->ic_flags & IEEE80211_F_BGSCAN)) {
            scanPending = false;
            ic->ic_wcl_scan_requested = false;
            scanSource->cancelTimeout();
            return kIOReturnBusy;
        }
    } else if (ic->ic_state != IEEE80211_S_SCAN) {
        int error = ic->ic_newstate(ic, IEEE80211_S_SCAN, -1);
        if (error) {
            scanPending = false;
            ic->ic_wcl_scan_requested = false;
            scanSource->cancelTimeout();
            return kIOReturnError;
        }
    }
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::finishWCLScan(IOReturn status)
{
    if (!scanPending)
        return;
    scanPending = false;
    scanCompleted = false;
    scanSource->cancelTimeout();
    fHalService->get80211Controller()->ic_wcl_scan_requested = false;
    publishBeaconDiagnostics(status);
    instance->postMessage(this, AirportWCL::ScanDone, &status, sizeof(status), true);
}

void AirportItlwmSkywalkInterface::completeWCLScan()
{
    if (!wclStopping)
        finishWCLScan(scanCompleted ? kIOReturnSuccess : kIOReturnTimeout);
}

void AirportItlwmSkywalkInterface::publishWCLBeacon(const ieee80211_node *node, const uint8_t *ies, size_t length)
{
    ++beaconPublishCounters.entries;
    if (!node) {
        ++beaconPublishCounters.null_node;
        return;
    }
    if (node->ni_esslen > 32) {
        ++beaconPublishCounters.bad_esslen;
        return;
    }
    // The event ends at the last complete element parsed by net80211.
    size_t iePrefix = AirportWCL::validIEPrefix(ies, length, 0);
    if (!iePrefix) {
        ++beaconPublishCounters.invalid_ies;
        return;
    }
    length = iePrefix;
    ieee80211com *ic = fHalService->get80211Controller();
    if (!node->ni_chan || node->ni_chan == IEEE80211_CHAN_ANYC) {
        ++beaconPublishCounters.null_chan;
        return;
    }
    unsigned channel = ieee80211_chan2number(ic, node->ni_chan);
    if (!channel) {
        ++beaconPublishCounters.zero_channel;
        return;
    }
    /*
     * Ported from the Eric tree. The node carries the name net80211 learned,
     * but a node is dropped and rebuilt between scans and the next frame from
     * the same BSSID may carry none; the frame's own SSID element is the
     * fallback. A result with no name is one WCL keeps in its scan array and
     * never shows in the menu - the shape a 6 GHz BSS took when its profile
     * carried an empty SSID element - so such a network is left out until a
     * frame names it, except for the AP being joined.
     */
    uint8_t ssidBuf[32] = {};
    uint8_t parsedLength = 0;
    const AirportWCL::SsidStatus ssidStatus = AirportWCL::parseSsid(
        ies, length, ssidBuf, sizeof(ssidBuf), parsedLength);
    const uint8_t *ssidPtr = node->ni_essid;
    size_t ssidBytes = node->ni_esslen > 32 ? 0 : node->ni_esslen;
    if (ssidBytes == 0 && ssidStatus == AirportWCL::SsidStatus::Ok) {
        ssidPtr = ssidBuf;
        ssidBytes = parsedLength;
        ++beaconPublishCounters.ssid_from_ie;
    }
    const bool joinedBssid = assocNotified &&
        IEEE80211_ADDR_EQ(node->ni_bssid, joinBSSID);
    if (ssidBytes == 0 && !joinedBssid) {
        ++beaconPublishCounters.nameless;
        return;
    }
    size_t copy_len = MIN(length, WCL_MAX_IE_LEN);
    size_t size = sizeof(WCLBeaconMetaData) + copy_len;
    auto message = static_cast<WCLBeaconMessage *>(IOMalloc(size));
    if (!message) {
        ++beaconPublishCounters.alloc_failed;
        return;
    }
    bzero(message, size);

    uint16_t channelSpec = AirportWCL::channelSpec20(channel,
        wclChannelBand(node->ni_chan));
    if (!channelSpec) {
        ++beaconPublishCounters.zero_channel;
        return;
    }
    uint8_t channelCode = wclChannelCodeFromSpec(channelSpec);
    int16_t rssi = int16_t(IWM_MIN_DBM + node->ni_rssi);
    int16_t noise = int16_t(-fHalService->getDriverInfo()->getBSSNoise());

    message->metadata.ie_len = uint32_t(copy_len);
    message->metadata.channel_spec = channelSpec;
    memcpy(message->metadata.ssid, ssidPtr, ssidBytes);
    message->metadata.ssid_len = uint8_t(ssidBytes);
    message->metadata.channel = channelCode;
    memcpy(message->metadata.bssid, node->ni_bssid, IEEE80211_ADDR_LEN);
    message->metadata.rssi = rssi;
    message->metadata.noise = noise;
    message->metadata.interval = uint16_t(node->ni_intval);
    message->metadata.capability = uint16_t(node->ni_capinfo);
    message->metadata.flags = WCL_FLAG_SSID_PRESENT | WCL_FLAG_RSSI_PRESENT;
    memcpy(message->ies, ies, copy_len);

    beaconPublishCounters.last_channel = channel;
    beaconPublishCounters.last_channel_code = channelCode;
    beaconPublishCounters.last_channel_spec = channelSpec;
    beaconPublishCounters.last_flags = WCL_FLAG_SSID_PRESENT | WCL_FLAG_RSSI_PRESENT;
    beaconPublishCounters.last_ie_len = copy_len;
    beaconPublishCounters.last_ssid_len = uint32_t(ssidBytes);
    beaconPublishCounters.last_rssi = node->ni_rssi;
    instance->postMessage(this, WCL_SCAN_RESULT_MSG, message, size, true);
    ++beaconPublishCounters.posted;
    IOFree(message, size);

    if (assocNotified && IEEE80211_ADDR_EQ(node->ni_bssid, joinBSSID)) {
        size_t metaSize = sizeof(AirportWCL::BeaconMetadata) + length;
        auto metadata = static_cast<AirportWCL::BeaconMetadata *>(IOMalloc(metaSize));
        if (metadata) {
            *metadata = {};
            metadata->ieLength = uint32_t(length);
            metadata->channelSpec = channelSpec;
            metadata->channel = channel;
            metadata->ssidLength = uint8_t(ssidBytes);
            memcpy(metadata->ssid, ssidPtr, ssidBytes);
            memcpy(metadata->bssid, node->ni_bssid, 6);
            metadata->rssi = IWM_MIN_DBM + node->ni_rssi;
            metadata->interval = node->ni_intval;
            metadata->capability = node->ni_capinfo;
            metadata->flags = AirportWCL::SSIDPresent | AirportWCL::RSSIValid;
            memcpy(metadata + 1, ies, length);
            metadata->ieLength = uint32_t(AirportWCL::selectWPA2TransitionMode(
                reinterpret_cast<uint8_t *>(metadata + 1), length));
            size_t messageSize = sizeof(*metadata) + metadata->ieLength;
            wclBssValid = messageSize <= sizeof(wclBssInfo);
            if (wclBssValid) {
                bzero(wclBssInfo, sizeof(wclBssInfo));
                memcpy(wclBssInfo, metadata, messageSize);
            }
            IOFree(metadata, metaSize);
        }
    }
}

void AirportItlwmSkywalkInterface::publishBeaconDiagnostics(IOReturn status)
{
    beaconPublishCounters.finish_status = uint32_t(status);
    OSDictionary *dict = OSDictionary::withCapacity(23);
    if (!dict)
        return;
    dict->setObject("event_entries", OSNumber::withNumber(beaconPublishCounters.event_entries, 32));
    dict->setObject("event_null", OSNumber::withNumber(beaconPublishCounters.event_null, 32));
    dict->setObject("event_gate_pass", OSNumber::withNumber(beaconPublishCounters.event_gate_pass, 32));
    dict->setObject("event_gate_skip", OSNumber::withNumber(beaconPublishCounters.event_gate_skip, 32));
    dict->setObject("entries", OSNumber::withNumber(beaconPublishCounters.entries, 32));
    dict->setObject("null_node", OSNumber::withNumber(beaconPublishCounters.null_node, 32));
    dict->setObject("bad_esslen", OSNumber::withNumber(beaconPublishCounters.bad_esslen, 32));
    dict->setObject("invalid_ies", OSNumber::withNumber(beaconPublishCounters.invalid_ies, 32));
    dict->setObject("nameless", OSNumber::withNumber(beaconPublishCounters.nameless, 32));
    dict->setObject("ssid_from_ie", OSNumber::withNumber(beaconPublishCounters.ssid_from_ie, 32));
    dict->setObject("null_chan", OSNumber::withNumber(beaconPublishCounters.null_chan, 32));
    dict->setObject("zero_channel", OSNumber::withNumber(beaconPublishCounters.zero_channel, 32));
    dict->setObject("alloc_failed", OSNumber::withNumber(beaconPublishCounters.alloc_failed, 32));
    dict->setObject("posted", OSNumber::withNumber(beaconPublishCounters.posted, 32));
    dict->setObject("last_channel", OSNumber::withNumber(beaconPublishCounters.last_channel, 32));
    dict->setObject("last_channel_code", OSNumber::withNumber(beaconPublishCounters.last_channel_code, 32));
    dict->setObject("last_channel_spec", OSNumber::withNumber(beaconPublishCounters.last_channel_spec, 32));
    dict->setObject("last_flags", OSNumber::withNumber(beaconPublishCounters.last_flags, 32));
    dict->setObject("last_ie_len", OSNumber::withNumber(beaconPublishCounters.last_ie_len, 32));
    dict->setObject("last_ssid_len", OSNumber::withNumber(beaconPublishCounters.last_ssid_len, 32));
    dict->setObject("last_rssi", OSNumber::withNumber(beaconPublishCounters.last_rssi, 32));
    dict->setObject("finish_status", OSNumber::withNumber(beaconPublishCounters.finish_status, 32));
    setProperty("BeaconPublishCounters", dict);
    dict->release();
}

// Association-gate probe mirrored from the 802.11 stack (ic_join_probe).
// IOLog is not readable back on this target, so it travels as a registry
// property instead. SSIDs are hex-encoded so the dictionary stays binary-free.
void AirportItlwmSkywalkInterface::publishJoinProbe()
{
    static const char hex[] = "0123456789abcdef";
    ieee80211com *ic = fHalService ? fHalService->get80211Controller() : nullptr;
    if (!ic)
        return;
    const auto &p = ic->ic_join_probe;
    OSDictionary *dict = OSDictionary::withCapacity(40);
    if (!dict)
        return;
    auto hexStr = [&](const uint8_t *src, size_t len) -> OSString * {
        char buf[65];
        size_t i;
        if (len > sizeof(buf) / 2)
            len = sizeof(buf) / 2;
        for (i = 0; i < len; i++) {
            buf[2 * i] = hex[src[i] >> 4];
            buf[2 * i + 1] = hex[src[i] & 0xf];
        }
        buf[2 * len] = '\0';
        return OSString::withCString(buf);
    };
    auto put = [&](const char *key, uint64_t value) {
        dict->setObject(key, OSNumber::withNumber(value, 64));
    };
    put("probeSeen", p.magic == 0x4a505242 ? 1 : 0);
    put("matchCalls", p.match_calls);
    put("gateJoin", p.gate_join);
    put("endScans", p.end_scans);
    put("chooseCalls", p.choose_calls);
    put("chooseNull", p.choose_null);
    put("notfound", p.notfound);
    put("joined", p.joined);
    put("lastFail", p.last_fail);
    put("bestFailBits", p.best_fail);
    put("lastBestFailMask", p.last_best_fail_mask);
    put("lastState", p.last_state);
    put("lastFlags", p.last_flags);
    put("lastDesEsslen", (uint64_t)(int64_t)p.last_des_esslen);
    put("lastJoinRequested", p.last_join_requested);
    put("lastDesBssidFlag", p.last_desbssid_flag);
    put("lastDesBssidSet", p.last_des_bssid_set);
    put("lastNiChan", p.last_ni_chan);
    put("lastNiEsslen", p.last_ni_esslen);
    put("lastRssi", (uint64_t)(int64_t)p.last_rssi);
    put("bestRssi", (uint64_t)(int64_t)p.best_rssi);
    put("icJoinRequestedNow", ic->ic_wcl_join_requested ? 1 : 0);
    put("icStateNow", (uint64_t)ic->ic_state);
    dict->setObject("lastDesEssid", hexStr(p.last_des_essid, p.last_des_esslen > 0 ? p.last_des_esslen : 0));
    dict->setObject("lastDesBssid", hexStr(p.last_des_bssid, IEEE80211_ADDR_LEN));
    dict->setObject("lastNiEssid", hexStr(p.last_ni_essid, p.last_ni_esslen));
    dict->setObject("lastNiBssid", hexStr(p.last_ni_bssid, IEEE80211_ADDR_LEN));
    dict->setObject("bestNiEssid", hexStr(p.best_ni_essid, p.best_ni_esslen));
    dict->setObject("bestNiBssid", hexStr(p.best_ni_bssid, IEEE80211_ADDR_LEN));
    setProperty("JoinProbe", dict);
    dict->release();
}

void AirportItlwmSkywalkInterface::clearWCLPMKSA()
{
    auto ic = fHalService->get80211Controller();
    ieee80211_pmk *pmk;
    while ((pmk = TAILQ_FIRST(&ic->ic_pmksa))) {
        TAILQ_REMOVE(&ic->ic_pmksa, pmk, pmk_next);
        explicit_bzero(pmk, sizeof(*pmk));
        ::free(pmk);
    }
}

IOReturn AirportItlwmSkywalkInterface::setCLEAR_PMKSA_CACHE(void *)
{
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(11));
}

IOReturn AirportItlwmSkywalkInterface::installWCLKey(apple80211_key *key)
{
    static_assert(sizeof(apple80211_key) == 0x94, "WCL cipher key layout");
    if (!key || !AirportWCL::validCipherKey(key->key_cipher_type, key->key_len,
            key->key_flags, key->key_index, key->key_rsc_len))
        return kIOReturnBadArgument;
    auto ic = fHalService->get80211Controller();
    auto ni = ic->ic_bss;
    if (!ic->ic_wcl_enterprise || !ni || ic->ic_state != IEEE80211_S_RUN)
        return kIOReturnNotReady;
    if (key->key_cipher_type == APPLE80211_CIPHER_PMK ||
        key->key_cipher_type == APPLE80211_CIPHER_PMKSA ||
        key->key_cipher_type == APPLE80211_CIPHER_MSK) {
        // WCL's native user-client rejects PTK/GTK, and delivers a PMK/MSK
        // instead. Use the existing net80211 four-way/group-key handshake.
        if (!ieee80211_is_8021x_akm((enum ieee80211_akm)ni->ni_rsnakms))
            return kIOReturnBadArgument;
        uint8_t any = 0;
        for (auto byte : key->key_ea.octet) any |= byte;
        if (any && !IEEE80211_ADDR_EQ(key->key_ea.octet, ni->ni_bssid))
            return kIOReturnBadArgument;
        auto pmk = ieee80211_pmksa_add(ic, (enum ieee80211_akm)ni->ni_rsnakms,
                                     ni->ni_macaddr, key->key, 0);
        IOReturn result = pmk ? kIOReturnSuccess : kIOReturnNoMemory;
        return result;
    }
    return kIOReturnUnsupported;
}

IOReturn AirportItlwmSkywalkInterface::accessWCLRSN(apple80211_rsn_ie_data *data, bool write)
{
    if (!data) return kIOReturnBadArgument;
    auto ic = fHalService->get80211Controller();
    if (write) {
        if (!AirportWCL::validRSNOverride(data->ie, data->len))
            return kIOReturnBadArgument;
        // net80211 constructs negotiated IEs for its own key handshake.
        return kIOReturnUnsupported;

    }
    const uint8_t *ie = ic->ic_bss ? ic->ic_bss->ni_rsnie : nullptr;
    if (!ie) return kIOReturnNotReady;
    size_t length = size_t(ie[1]) + 2;
    if (length > sizeof(data->ie)) return kIOReturnBadArgument;
    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->len = length;
    memcpy(data->ie, ie, length);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_ASSOCIATE(apple80211_assoc_candidates *request)
{
    wclDiag.entryCount++;
    wclDiag.lastEntry = 2;
    publishWCLDiagnostics(3, kIOReturnSuccess);
    WCL_LOG("legacy associate entry %{public}p", request);
    return beginWCLJoin(reinterpret_cast<apple80211AssocCandidates *>(request));
}

IOReturn AirportItlwmSkywalkInterface::beginWCLJoin(apple80211AssocCandidates *request)
{
    AirportWCL::JoinRequest join;
    publishWCLDiagnostics(4, kIOReturnSuccess);
    if (!AirportWCL::decodeJoin(request, 0x2cc, join)) {
        if (request) {
            const uint8_t *p = reinterpret_cast<const uint8_t *>(request);
            wclDiag.rawLowerAuth = AirportWCL::read32(p + 0x10);
            wclDiag.rawUpperAuth = AirportWCL::read32(p + 0x14);
            wclDiag.rawSsidLength = AirportWCL::read32(p + 0x1c);
            wclDiag.rawKeyLength = AirportWCL::read32(p + 0x44);
            wclDiag.rawCipher = AirportWCL::read32(p + 0x48);
            wclDiag.rawRsnLength = AirportWCL::read16(p + 0xd4);
            wclDiag.candidateCount = AirportWCL::read32(p + 0x214);
            wclDiag.channel = AirportWCL::read16(p + 0x228);
            WCL_LOG("decode join failed lower=%{public}u upper=0x%{public}x ssidLen=%{public}u keyLen=%{public}u cipher=%{public}u rsnLen=%{public}u candidates=%{public}u chan=%{public}u",
                AirportWCL::read32(p + 0x10), AirportWCL::read32(p + 0x14),
                AirportWCL::read32(p + 0x1c), AirportWCL::read32(p + 0x44),
                AirportWCL::read32(p + 0x48), AirportWCL::read16(p + 0xd4),
                AirportWCL::read32(p + 0x214), AirportWCL::read16(p + 0x228));
            publishWCLDiagnostics(5, kIOReturnBadArgument);
        } else {
            WCL_LOG("decode join failed: null request");
            publishWCLDiagnostics(5, kIOReturnBadArgument);
        }
        return kIOReturnBadArgument;
    }
    publishWCLDiagnostics(6, kIOReturnSuccess, &join);
    return startWCLJoin(join);
}

IOReturn AirportItlwmSkywalkInterface::startWCLJoin(AirportWCL::JoinRequest &join)
{
    ieee80211com *ic = fHalService->get80211Controller();
    /*
     * Ported from the Eric tree. WCL submits OWE as an open join with no RSN
     * IE; the BSS's own RSN IE from the scan cache is what identifies it.
     */
    if (join.lowerAuth == APPLE80211_AUTHTYPE_OPEN && !join.upperAuth &&
        !join.keyLength && !join.rsnLength) {
        auto node = ieee80211_find_node(ic, join.bssid);
        if (node && node->ni_rsnie && AirportWCL::rsnIsOWE(node->ni_rsnie,
                size_t(node->ni_rsnie[1]) + 2)) {
            join.rsnLength = size_t(node->ni_rsnie[1]) + 2;
            memcpy(join.rsn, node->ni_rsnie, join.rsnLength);
        }
    }
    wclDiag.rejectReason = 0;
    wclDiag.deferReason = 0;
    auto auth = AirportWCL::classifyLegacyAuth(join);
    XYLog("WCL: join auth=%u upperAuth=0x%x lowerAuth=%u cipher=%u keyLen=%u rsnLen=%u\n",
        (unsigned)auth, join.upperAuth, join.lowerAuth, join.keyCipher,
        join.keyLength, join.rsnLength);
    WCL_LOG("join auth=%{public}u upper=0x%{public}x lower=%{public}u cipher=%{public}u keyLen=%{public}u rsnLen=%{public}u state=%{public}d joinPending=%{public}d scanPending=%{public}d running=%{public}d up=%{public}d",
        (unsigned)auth, join.upperAuth, join.lowerAuth, join.keyCipher,
        join.keyLength, join.rsnLength, ic->ic_state, (int)joinPending, (int)scanPending,
        (int)(ic->ic_if.if_flags & IFF_RUNNING), (int)(ic->ic_if.if_flags & IFF_UP));
    bool personal = auth == AirportWCL::LegacyAuth::Personal;
    bool ftsae = auth == AirportWCL::LegacyAuth::FtSae;
    bool sae = auth == AirportWCL::LegacyAuth::Sae || ftsae;
    bool enterprise = auth == AirportWCL::LegacyAuth::Enterprise;
    bool owe = auth == AirportWCL::LegacyAuth::EnhancedOpen;
    bool supported = auth != AirportWCL::LegacyAuth::Invalid;
    // Applying a private MAC restarts firmware asynchronously. WCL can issue
    // the association before that restart has completed; keep one request
    // until the HAL reports READY rather than making the user retry it.
    if (supported && !joinPending && ic->ic_wcl_mac_reconfig &&
        (ic->ic_if.if_flags & IFF_UP)) {
        WCL_LOG("defer join until MAC reconfiguration completes");
        wclDiag.deferReason = 1;
        deferredJoin = join;
        memcpy(joinBSSID, join.bssid, sizeof(joinBSSID));
        explicit_bzero(&join, sizeof(join));
        joinDeferred = joinPending = true;
        joinTimer->setTimeoutMS(30000);
        publishWCLDiagnostics(7, kIOReturnSuccess, &join);
        return kIOReturnSuccess;
    }
    if (supported && !joinPending && !joinDeferred && !scanPending &&
        (ic->ic_if.if_flags & IFF_UP) &&
        !(ic->ic_if.if_flags & IFF_RUNNING)) {
        WCL_LOG("defer join until interface is running");
        wclDiag.deferReason = 2;
        deferredJoin = join;
        memcpy(joinBSSID, join.bssid, sizeof(joinBSSID));
        explicit_bzero(&join, sizeof(join));
        joinDeferred = joinPending = true;
        joinTimer->setTimeoutMS(30000);
        publishWCLDiagnostics(7, kIOReturnSuccess);
        return kIOReturnSuccess;
    }
    const bool supersedeScan = supported && !joinPending && scanPending &&
        (ic->ic_if.if_flags & IFF_RUNNING);
    if (!supported || !(ic->ic_if.if_flags & IFF_RUNNING) || joinPending ||
        (scanPending && !supersedeScan)) {
        IOReturn status = !supported ? kIOReturnUnsupported : kIOReturnBusy;
        wclDiag.rejectReason = !supported ? 1 :
            !(ic->ic_if.if_flags & IFF_RUNNING) ? 2 :
            joinPending ? 3 : 4;
        WCL_LOG("reject join status=%{public}d supported=%{public}d running=%{public}d joinPending=%{public}d scanPending=%{public}d",
            (int)status, (int)supported, (int)(ic->ic_if.if_flags & IFF_RUNNING),
            (int)joinPending, (int)scanPending);
        publishWCLDiagnostics(8, status, &join);
        explicit_bzero(&join, sizeof(join));
        return status;
    }
    if (supersedeScan) {
        scanSource->cancelTimeout();
        scanPending = false;
        ic->ic_wcl_scan_requested = false;
    }
    /*
     * Ported from the Eric tree: the join scan covers only the channel WCL
     * selected the network on. A 6 GHz join has to be directed this way - an
     * undirected sweep of the band walks the PSC grid and may never land on
     * the BSS's channel. If the request's channel is not usable here the
     * scan stays unrestricted instead of failing the join.
     */
    unsigned joinChannel = 0;
    AirportWCL::ChannelBand joinBand = AirportWCL::ChannelBand::GHz2;
    uint8_t joinChannels[sizeof(ic->ic_wcl_scan_channels)] = {};
    uint8_t joinChannels6GHz[sizeof(ic->ic_wcl_scan_channels6GHz)] = {};
    bool directJoinScan = AirportWCL::decodeChannelSpec20(join.channelSpec, joinChannel, joinBand);
    if (directJoinScan) {
        const u_int joinBandFlag = joinBand == AirportWCL::ChannelBand::GHz6 ? IEEE80211_CHAN_6GHZ :
            joinBand == AirportWCL::ChannelBand::GHz5 ? IEEE80211_CHAN_5GHZ : IEEE80211_CHAN_2GHZ;
        const u_int joinIndex = ieee80211_ieee2chanidx(ic, joinChannel, joinBandFlag);
        if (!joinIndex || !ic->ic_channels[joinIndex].ic_freq ||
            !isset(ic->ic_chan_active, joinIndex))
            directJoinScan = false;
    }
    if (directJoinScan)
        setbit(joinBand == AirportWCL::ChannelBand::GHz6 ? joinChannels6GHz : joinChannels,
               joinChannel);
    if (ic->ic_state == IEEE80211_S_RUN || ic->ic_state == IEEE80211_S_AUTH || ic->ic_state == IEEE80211_S_ASSOC)
        leaveWCLNetwork();
    ieee80211_disable_rsn(ic);
    ieee80211_disable_wep(ic);
    explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    clearWCLPMKSA();
    ic->ic_flags &= ~(IEEE80211_F_AUTO_JOIN | IEEE80211_F_PSK);
    ic->ic_wcl_enterprise = enterprise;

    if (personal || sae || enterprise || owe) {
        ieee80211_wpaparams wpa = {};
        wpa.i_enabled = 1;
        if (join.upperAuth & (APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA_PSK))
            wpa.i_protos |= IEEE80211_WPA_PROTO_WPA1;
        if (join.upperAuth & (APPLE80211_AUTHTYPE_WPA2 | APPLE80211_AUTHTYPE_WPA2_PSK |
                              APPLE80211_AUTHTYPE_SHA256_PSK | APPLE80211_AUTHTYPE_SHA256_8021X |
                              APPLE80211_AUTHTYPE_WPA3_SAE |
                              APPLE80211_AUTHTYPE_WPA3_FT_SAE))
            wpa.i_protos |= IEEE80211_WPA_PROTO_WPA2;
        if (join.upperAuth & (APPLE80211_AUTHTYPE_WPA_PSK | APPLE80211_AUTHTYPE_WPA2_PSK))
            wpa.i_akms |= IEEE80211_WPA_AKM_PSK;
        if (join.upperAuth & (APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA2))
            wpa.i_akms |= IEEE80211_WPA_AKM_8021X;
        if (join.upperAuth & APPLE80211_AUTHTYPE_SHA256_PSK) {
            wpa.i_akms |= IEEE80211_WPA_AKM_SHA256_PSK;
            wpa.i_akms |= IEEE80211_WPA_AKM_PSK;
        }
        if (join.upperAuth & APPLE80211_AUTHTYPE_SHA256_8021X)
            wpa.i_akms |= IEEE80211_WPA_AKM_SHA256_8021X;
        if (owe) {
            wpa.i_protos |= IEEE80211_WPA_PROTO_WPA2;
            wpa.i_akms |= IEEE80211_WPA_AKM_OWE;
        }
        if (sae) {
            bool printable = join.keyLength >= 8 && join.keyLength <= 63;
            for (uint32_t i = 0; printable && i < join.keyLength; i++)
                printable = join.key[i] >= 0x20 && join.key[i] <= 0x7e;
            int saeError = ieee80211_sae_set_password(ic, join.ssid, join.ssidLength,
                join.key, join.keyLength, NULL, 0);
            if (!printable || saeError != 0) {
                XYLog("WCL: unusable WPA3-SAE passphrase (len %u)\n",
                    join.keyLength);
                WCL_LOG("SAE password rejected printable=%{public}d keyLen=%{public}u error=%{public}d",
                    (int)printable, join.keyLength, saeError);
                publishWCLDiagnostics(9, kIOReturnUnsupported, &join);
                explicit_bzero(&join, sizeof(join));
                return kIOReturnUnsupported;
            }
            if (ftsae)
                wpa.i_akms |= IEEE80211_WPA_AKM_FT_SAE |
                    IEEE80211_WPA_AKM_FT_SAE_EXT;
            else
                wpa.i_akms |= IEEE80211_WPA_AKM_SAE;
        }
        wpa.i_ciphers = IEEE80211_WPA_CIPHER_CCMP | IEEE80211_WPA_CIPHER_TKIP;
        if (sae || owe)
            wpa.i_ciphers = IEEE80211_WPA_CIPHER_CCMP;
        if (join.rsnLength >= 8 && join.rsn[0] == IEEE80211_ELEMID_RSN &&
            join.rsn[4] == 0 && join.rsn[5] == 0x0f && join.rsn[6] == 0xac) {
            if (join.rsn[7] == 2) wpa.i_groupcipher = IEEE80211_WPA_CIPHER_TKIP;
            if (join.rsn[7] == 4) wpa.i_groupcipher = IEEE80211_WPA_CIPHER_CCMP;
        }
        int error = ieee80211_ioctl_setwpaparms(ic, &wpa);
        if (error && error != ENETRESET) {
            WCL_LOG("set WPA parameters failed error=%{public}d akms=0x%{public}x ciphers=0x%{public}x",
                error, wpa.i_akms, wpa.i_ciphers);
            publishWCLDiagnostics(10, kIOReturnBadArgument, &join);
            explicit_bzero(&join, sizeof(join));
            return kIOReturnBadArgument;
        }
        if (personal) {
            memcpy(ic->ic_psk, join.key, sizeof(ic->ic_psk));
            ic->ic_flags |= IEEE80211_F_PSK;
        } else if (enterprise && join.keyLength == IEEE80211_PMK_LEN) {
            bool cached = true;
            if (join.upperAuth & (APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA2))
                cached = ieee80211_pmksa_add(ic, IEEE80211_AKM_8021X, join.bssid, join.key, 0) != nullptr;
            if (cached && (join.upperAuth & APPLE80211_AUTHTYPE_SHA256_8021X))
                cached = ieee80211_pmksa_add(ic, IEEE80211_AKM_SHA256_8021X, join.bssid, join.key, 0) != nullptr;
            if (!cached) {
                clearWCLPMKSA();
                explicit_bzero(&join, sizeof(join));
                return kIOReturnNoMemory;
            }
        }
    } else if (auth == AirportWCL::LegacyAuth::Wep) {
        ieee80211_nwkey keys = {};
        keys.i_wepon = IEEE80211_NWKEY_WEP;
        keys.i_defkid = join.keyIndex + 1;
        keys.i_key[join.keyIndex].i_keylen = join.keyLength;
        keys.i_key[join.keyIndex].i_keydat = join.key;
        int error = ieee80211_ioctl_setnwkeys(ic, &keys);
        if (error && error != ENETRESET) {
            publishWCLDiagnostics(14, kIOReturnBadArgument, &join);
            explicit_bzero(&join, sizeof(join));
            return kIOReturnBadArgument;
        }
    }
    ic->ic_des_esslen = join.ssidLength;
    memcpy(ic->ic_des_essid, join.ssid, sizeof(ic->ic_des_essid));
    memcpy(ic->ic_des_bssid, join.bssid, 6);
    memcpy(joinBSSID, join.bssid, 6);
    ic->ic_flags |= IEEE80211_F_DESBSSID;
    ic->ic_wcl_scan_restricted = directJoinScan;
    memcpy(ic->ic_wcl_scan_channels, joinChannels, sizeof(joinChannels));
    memcpy(ic->ic_wcl_scan_channels6GHz, joinChannels6GHz, sizeof(joinChannels6GHz));
    const bool restartScan = supersedeScan || ic->ic_state == IEEE80211_S_SCAN;
    ic->ic_wcl_join_requested = true;
    ic->ic_wcl_scan_requested = false;
    ic->ic_wcl_scan_restart = restartScan;
    current_authtype_lower = join.lowerAuth;
    current_authtype_upper = join.upperAuth;
    explicit_bzero(&join, sizeof(join));
    wclBssValid = false;
    joinPending = true;
    assocNotified = firstBeaconNotified = portAuthorized = false;
    wclAssociatedBeacons = 0;
    bzero(wclBeaconInfo, sizeof(wclBeaconInfo));
    disassocIsVoluntary = false;
    joinTimer->setTimeoutMS(30000);
    if (restartScan || ic->ic_state != IEEE80211_S_SCAN) {
        int error = ic->ic_newstate(ic, IEEE80211_S_SCAN, -1);
        if (error) {
            WCL_LOG("transition to scan failed from state=%{public}d error=%{public}d",
                ic->ic_state, error);
            joinPending = false;
            joinTimer->cancelTimeout();
            ic->ic_wcl_join_requested = false;
            ic->ic_wcl_scan_restart = false;
            clearWCLPMKSA();
            ic->ic_wcl_enterprise = false;
            explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
            publishWCLDiagnostics(11, kIOReturnError);
            return kIOReturnError;
        }
    }
    WCL_LOG("join accepted target state=scan restart=%{public}d", (int)restartScan);
    setProperty("LastJoinSupersede", OSNumber::withNumber(supersedeScan ? 1 : 0, 32));
    publishWCLDiagnostics(12, kIOReturnSuccess);
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::resumeWCLJoin()
{
    if (!joinDeferred || wclStopping)
        return;
    AirportWCL::JoinRequest join = deferredJoin;
    explicit_bzero(&deferredJoin, sizeof(deferredJoin));
    joinDeferred = joinPending = false;
    joinTimer->cancelTimeout();
    IOReturn status = startWCLJoin(join);
    explicit_bzero(&join, sizeof(join));
    if (status != kIOReturnSuccess) {
        joinPending = true;
        finishWCLJoin(1, 0, status);
    }
}

void AirportItlwmSkywalkInterface::finishWCLJoin(uint16_t status, uint16_t reason, IOReturn driverStatus)
{
    if (!joinPending)
        return;
    AirportWCL::ConnectionEvent event = {};
    event.status = status;
    event.reason = reason;
    memcpy(event.peers[0].bssid, joinBSSID, 6);
    event.peers[0].driverStatus = driverStatus;
    joinPending = false;
    joinDeferred = false;
    explicit_bzero(&deferredJoin, sizeof(deferredJoin));
    joinTimer->cancelTimeout();
    WCL_LOG("finish status=%{public}u reason=%{public}u driverStatus=%{public}d",
        status, reason, (int)driverStatus);
    wclDiag.status = uint32_t(driverStatus);
    wclDiag.stage = 13;
    publishWCLDiagnostics(13, driverStatus);
    publishJoinProbe();
    instance->postMessage(this, AirportWCL::ConnectComplete, &event, sizeof(event), true);
    if (status) {
        portAuthorized = false;
        updateWCLLinkQuality(true);
        ieee80211com *ic = fHalService->get80211Controller();
        ic->ic_wcl_join_requested = false;
        clearWCLPMKSA();
        ic->ic_wcl_enterprise = false;
        explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    }
}

void AirportItlwmSkywalkInterface::wclJoinTimeout(OSObject *owner, IOTimerEventSource *)
{
    auto self = OSDynamicCast(AirportItlwmSkywalkInterface, owner);
    if (self && !self->wclStopping) {
        self->finishWCLJoin(1, 1004, kIOReturnTimeout);
        self->leaveWCLNetwork();
    }
}

IOReturn AirportItlwmSkywalkInterface::leaveWCLNetwork()
{
    ieee80211com *ic = fHalService->get80211Controller();
    portAuthorized = false;
    updateWCLLinkQuality(true);
    joinPending = false;
    joinDeferred = false;
    explicit_bzero(&deferredJoin, sizeof(deferredJoin));
    joinTimer->cancelTimeout();
    ic->ic_wcl_join_requested = false;
    wclAssociatedBeacons = 0;
    wclBssValid = false;
    disassocIsVoluntary = true;
    ic->ic_deauth_reason = IEEE80211_REASON_AUTH_LEAVE;
    if (ic->ic_state > IEEE80211_S_SCAN)
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
    ieee80211_disable_rsn(ic);
    ieee80211_disable_wep(ic);
    explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    clearWCLPMKSA();
    ic->ic_wcl_enterprise = false;
    ic->ic_flags &= ~(IEEE80211_F_PSK | IEEE80211_F_DESBSSID);
    ic->ic_des_esslen = 0;
    bzero(ic->ic_des_essid, sizeof(ic->ic_des_essid));
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::abortWCLJoin()
{
    leaveWCLNetwork();
    instance->postMessage(this, AirportWCL::JoinAbortComplete, nullptr, 0, true);
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::handleWCLLink(bool up)
{
    if (wclStopping)
        return;
    portAuthorized = up;
    if (!up && wclLinkIndicated) {
        AirportWCL::LinkStatusEvent event = {};
        memcpy(event.bssid, joinBSSID, sizeof(event.bssid));
        event.reason = 255;
        wclLinkIndicated = false;
        wclBssValid = false;
        instance->postMessage(this, AirportWCL::LinkStatus, &event, sizeof(event), true);
    }
    if (up && joinPending && firstBeaconNotified)
        finishWCLJoin(0, 0, kIOReturnSuccess);
    updateWCLLinkQuality(true);
}

void AirportItlwmSkywalkInterface::handleWCLEvent(int code, void *data)
{
    if (wclStopping)
        return;
    // Firmware initialization runs on systq, outside the native PostOffice gate.
    // Serialize only lifecycle notifications; never run synchronous WCL ioctls here.
    if ((code == IEEE80211_EVT_DRIVER_RESET_BEGIN || code == IEEE80211_EVT_DRIVER_READY ||
         code == IEEE80211_EVT_DRIVER_STOPPED) && !instance->getWorkQueue()->inGate()) {
        _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(12),
                                reinterpret_cast<void *>(uintptr_t(code)));
        return;
    }
    ieee80211com *ic = fHalService->get80211Controller();
    switch (code) {
        case IEEE80211_EVT_COUNTRY_CODE_UPDATE:
            deferWCLCountryUpdate();
            break;
        case IEEE80211_EVT_DRIVER_RESET_BEGIN: {
            portAuthorized = false;
            updateWCLLinkQuality(true);
            if (ic->ic_wcl_mac_reconfig) {
                break;
            }
            uint32_t reset = 0; // Native resetInterfacesBegin.
            instance->postMessage(this, AirportWCL::ResetInterface, &reset, sizeof(reset), true);
            break;
        }
        case IEEE80211_EVT_DRIVER_READY:
        case IEEE80211_EVT_DRIVER_STOPPED: {
            bool ready = code == IEEE80211_EVT_DRIVER_READY;
            if (!ready) {
                bool macReconfig = ic->ic_wcl_mac_reconfig;
                finishWCLScan(macReconfig ? kIOReturnAborted : kIOReturnOffline);
                if (macReconfig) {
                    /* Preserve the pending join until DRIVER_READY replays it. */
                    break;
                }
                finishWCLJoin(1, 0, kIOReturnOffline);
                portAuthorized = false;
                updateWCLLinkQuality(true);
                ic->ic_wcl_join_requested = false;
                clearWCLPMKSA();
                ic->ic_wcl_enterprise = false;
                explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
            }
            // An address application is requested by WCL itself, not a new
            // adapter reset. Replaying firmware-load events here rotates the
            // scan MAC again and recursively restarts the card.
            if (AirportWCL::consumeMacReconfiguration(ic->ic_wcl_mac_reconfig, ready)) {
                if (ready) {
                    resumeWCLJoin();
                    if (joinPending && ic->ic_state != IEEE80211_S_RUN) {
                        int retryError = ic->ic_newstate(ic, IEEE80211_S_SCAN, -1);
                        setProperty("LastJoinReadyRetry",
                                    OSNumber::withNumber(retryError, 32));
                    }
                }
                publishJoinProbe();
                break;
            }
            if (ready && joinPending && ic->ic_state != IEEE80211_S_RUN) {
                int retryError = ic->ic_newstate(ic, IEEE80211_S_SCAN, -1);
                setProperty("LastJoinReadyRetry",
                            OSNumber::withNumber(retryError, 32));
            }
            publishJoinProbe();
            if (ready) {
                uint32_t reset = 1; // Native resetInterfacesComplete, only after HAL success.
                instance->postMessage(this, AirportWCL::ResetInterface, &reset, sizeof(reset), true);
            }
            AirportWCL::DriverAvailability event = {};
            event.version = 3;
            event.available = ready;
            event.reason = ready ? 0xe0821803 : 0xe0821804;
            instance->postMessage(this, AirportWCL::DriverAvailable, &event, sizeof(event), true);
            if (ready)
                resumeWCLJoin();
            break;
        }
        case IEEE80211_EVT_BEACON: {
            auto beacon = static_cast<ieee80211_beacon_event *>(data);
            ++beaconPublishCounters.event_entries;
            if (!beacon) {
                ++beaconPublishCounters.event_null;
                break;
            }
            // Retain the actual associated beacon, including its advancing TSF.
            // WCL polls BEACON_INFO to distinguish fresh reception from a stale BSS.
            if (assocNotified && (joinPending || portAuthorized) &&
                IEEE80211_ADDR_EQ(beacon->node->ni_bssid, joinBSSID) &&
                beacon->frame && beacon->frame_length >= 36 &&
                beacon->frame_length <= 0x800 &&
                (beacon->frame[0] & 0xfc) == IEEE80211_FC0_SUBTYPE_BEACON) {
                uint32_t length = uint32_t(beacon->frame_length);
                bzero(wclBeaconInfo, sizeof(wclBeaconInfo));
                memcpy(wclBeaconInfo, &length, sizeof(length));
                memcpy(wclBeaconInfo + 4, beacon->frame, length);
                ++wclAssociatedBeacons;
                ++wclLqmBeacons;
                // WCL has no legacy LQMData instance at createLQMData().
                // Send the snapshot consumed by WCL instead of legacy 227/229.
                if (portAuthorized && (wclLqmBeacons % 8 == 0)) {
#if __IO80211_TARGET == __MAC_15_2
                    apple80211_rssi_data rssi = {};
                    if (getRSSI(&rssi) == kIOReturnSuccess) {
                        AirportWCL::SequoiaLqmUpdate update = {};
                        update.rssiValid = 1;
                        update.rssi = rssi.aggregate_rssi;
                        instance->postMessage(this, AirportWCL::LqmUpdate,
                            &update, sizeof(update), true);
                    }
#else
                    AirportWCL::LqmBeaconUpdate update;
                    if (AirportWCL::makeBeaconUpdate(
                            wclLqmBeacons - wclLqmReportedBeacons, update)) {
                        instance->postMessage(this, AirportWCL::LqmUpdate,
                            &update, sizeof(update), true);
                        wclLqmReportedBeacons = wclLqmBeacons;
                    }
#endif
                    updateWCLLinkQuality();
                }
            }
            if (scanPending || joinPending || ic->ic_state == IEEE80211_S_SCAN ||
                (portAuthorized && IEEE80211_ADDR_EQ(beacon->node->ni_bssid, joinBSSID))) {
                ++beaconPublishCounters.event_gate_pass;
                publishWCLBeacon(beacon->node, beacon->ies, beacon->length);
            } else {
                ++beaconPublishCounters.event_gate_skip;
            }
            if (joinPending && assocNotified && !firstBeaconNotified &&
                IEEE80211_ADDR_EQ(beacon->node->ni_bssid, joinBSSID)) {
                AirportWCL::FirstBeaconEvent event = {};
                memcpy(event.peer.bssid, joinBSSID, 6);
                if (!wclBssValid)
                    break;
                firstBeaconNotified = true;
                AirportWCL::LinkStatusEvent link = {};
                memcpy(link.bssid, joinBSSID, sizeof(link.bssid));
                link.up = 1;
                link.reason = 255;
                wclLinkIndicated = true;
                instance->postMessage(this, AirportWCL::LinkStatus, &link, sizeof(link), true);
                instance->postMessage(this, AirportWCL::FirstBeacon, &event, sizeof(event), true);
                if (portAuthorized)
                    finishWCLJoin(0, 0, kIOReturnSuccess);
            }
            break;
        }
        case IEEE80211_EVT_SCAN_DONE:
            // Emitted at end_scan entry: reflects the previous round's choose.
            publishJoinProbe();
            if (scanPending) {
                if (scanSkipCompletion)
                    scanSkipCompletion = false;
                else {
                    scanCompleted = true;
                    scanSource->setTimeoutMS(0);
                }
            }
            break;
        case IEEE80211_EVT_STA_ASSOC_DONE:
            if (joinPending && !assocNotified) {
                AirportWCL::AssociationEvent event = {};
                event.status = ic->ic_assoc_status;
                memcpy(event.bssid, joinBSSID, 6);
                event.driverStatus = event.status ? kIOReturnError : kIOReturnSuccess;
                assocNotified = !event.status;
                instance->postMessage(this, AirportWCL::AssocComplete, &event, sizeof(event), true);
                if (event.status)
                    finishWCLJoin(event.status, 0, kIOReturnError);
            }
            break;
        case IEEE80211_EVT_STA_DEAUTH: {
            portAuthorized = false;
            updateWCLLinkQuality(true);
            AirportWCL::DeauthEvent event = {};
            event.reason = ic->ic_deauth_reason;
            if (ic->ic_bss)
                memcpy(event.bssid, ic->ic_bss->ni_bssid, 6);
            instance->postMessage(this, AirportWCL::Deauth, &event, sizeof(event), true);
            finishWCLJoin(1, event.reason, kIOReturnOffline);
            break;
        }
        default: break;
    }
}

IOReturn AirportItlwmSkywalkInterface::getWCL_VALID_CHANNEL_COUNT(unsigned long *count)
{
    if (!count)
        return kIOReturnBadArgument;
    *count = 0;
    ieee80211com *ic = fHalService->get80211Controller();
    for (unsigned i = 1; i < IEEE80211_CHAN_MAX; ++i)
        if (isset(ic->ic_chan_active, i))
            ++*count;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_LINK_STATE_UPDATE(apple80211_wcl_update_link_state *data)
{
    if (!data)
        return kIOReturnBadArgument;
#if __IO80211_TARGET == __MAC_15_2
    const auto bytes = reinterpret_cast<const uint8_t *>(data);
    if (bytes[6]) {
        if (bytes[8])
            setCurrentApAddress(reinterpret_cast<ether_addr *>(data));
        if (bytes[7])
            setLinkState(kIO80211NetworkLinkUp, 0, false, 0);
    } else {
        uint32_t debounce = AirportWCL::read32(bytes + 12);
        setCurrentApAddress(nullptr);
        setLinkState(kIO80211NetworkLinkDown, 0, debounce != 0, debounce);
    }
    IOReturn status = kIOReturnSuccess;
#else
    IOReturn status = IO80211InfraInterface::setWCL_LINK_STATE_UPDATE(data);
#endif
    if (status == kIOReturnSuccess)
        updateWCLLinkQuality(true);
    return status;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_BSS_INFO(apple80211_beacon_msg *data)
{
    if (!data)
        return kIOReturnBadArgument;
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(5), data);
}

IOReturn AirportItlwmSkywalkInterface::getWCL_EXTENDED_BSS_INFO(apple80211_extended_bss_info *data)
{
    if (!data)
        return kIOReturnBadArgument;
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(6), data);
}

IOReturn AirportItlwmSkywalkInterface::copyWCLExtendedBss(void *data)
{
    ieee80211com *ic = fHalService->get80211Controller();
    if (!data || !ic->ic_bss || ic->ic_state != IEEE80211_S_RUN)
        return kIOReturnNotReady;
    static_assert(sizeof(apple80211_rate_set_data) == 0xbc, "Extended BSS rates size");
    static_assert(sizeof(apple80211_mcs_index_set_data) == 0x10, "Extended BSS MCS size");
    auto bytes = static_cast<uint8_t *>(data);
#if __IO80211_TARGET == __MAC_15_2
    bzero(bytes, 0x1e0);
#else
    bzero(bytes, 0x214);
#endif
    IOReturn status = getRATE_SET(reinterpret_cast<apple80211_rate_set_data *>(bytes));
    if (status)
        return status;
    status = getMCS_INDEX_SET(reinterpret_cast<apple80211_mcs_index_set_data *>(bytes + 0xbc));
    if (status)
        return status;
    apple80211_vht_mcs_index_set_data vht = {};
    vht.version = APPLE80211_VERSION;
    vht.mcs_map = 0xffff;
    if (ic->ic_bss->ni_flags & IEEE80211_NODE_VHT)
        vht.mcs_map = ic->ic_bss->ni_vht_mcsinfo.tx_mcs_map;
    memcpy(bytes + 0xcc, &vht, sizeof(vht));
    // Native updateMCSSet uses version + a 16-bit HE MCS/NSS map (8 bytes).
    uint32_t heVersion = APPLE80211_VERSION;
    uint16_t heMap = 0xffff;
    if (ic->ic_bss->ni_flags & IEEE80211_NODE_HE) {
        bool wide = ic->ic_bss->ni_chw == IEEE80211_CHAN_WIDTH_160;
        heMap = htole16(ieee80211_he_mcs_intersection(
            le16toh(wide ? ic->ic_he_mcs_nss_supp.rx_mcs_160 : ic->ic_he_mcs_nss_supp.rx_mcs_80),
            le16toh(wide ? ic->ic_bss->ni_he_mcs_nss_supp.tx_mcs_160 : ic->ic_bss->ni_he_mcs_nss_supp.tx_mcs_80)));
    }
    memcpy(bytes + 0xd4, &heVersion, sizeof(heVersion));
    memcpy(bytes + 0xd8, &heMap, sizeof(heMap));
    if (ic->ic_flags & IEEE80211_F_RSNON)
#if __IO80211_TARGET == __MAC_15_2
        ieee80211_add_rsn(bytes + 0xdd, ic, ic->ic_bss);
#else
        ieee80211_add_rsn(bytes + 0x113, ic, ic->ic_bss);
#endif
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_UPDATE_FAST_LANE(apple80211_fastlane *data)
{
    if (!data)
        return kIOReturnBadArgument;
    /*
     * Cisco/Apple Fast Lane: macOS asks the driver to enable it right after
     * the association completes when the AP advertises it (e.g. Aironet 3800).
     * This adapter has no Fast Lane QoS marking, but returning an error here
     * makes WCL treat it as "Update Bss fail" and tear the link down ~0.4 s
     * after LINK_STATE_IS_UP. Accept the request and ignore it.
     */
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_LOW_LATENCY_INFO(apple80211_low_latency_info *data)
{
    if (!data)
        return kIOReturnBadArgument;
    // No low-latency or P2P session is implemented by this adapter.
    bzero(data, 4);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_CHANNELS_INFO(apple80211ChannelInfo *data)
{
    if (!data)
        return kIOReturnBadArgument;
    auto info = reinterpret_cast<AirportWCL::ChannelInfo *>(data);
    bzero(info, sizeof(*info));
    ieee80211com *ic = fHalService->get80211Controller();
    for (unsigned i = 1; i <= IEEE80211_CHAN_MAX && info->count < 400; ++i) {
        if (!isset(ic->ic_chan_active, i))
            continue;
        const ieee80211_channel *channel = &ic->ic_channels[i];
        if (!channel->ic_freq)
            continue;
        unsigned number = ieee80211_chan2number(ic, channel);
        uint16_t spec = AirportWCL::channelSpec20(number, wclChannelBand(channel));
        if (!spec)
            continue;
        auto &entry = info->channels[info->count++];
        entry.channel = number;
        entry.channelSpec = spec;
        if (IEEE80211_IS_CHAN_6GHZ(channel))
            info->supports6GHz = 1;
        if (channel->ic_flags & IEEE80211_CHAN_DFS)
            entry.flags |= 2;
        if (channel->ic_flags & IEEE80211_CHAN_PASSIVE)
            entry.flags |= 4;
    }
    apple80211_country_code_data country = {};
    if (instance->getCOUNTRY_CODE(static_cast<OSObject *>(this), &country) == kIOReturnSuccess)
        memcpy(info->country, country.cc, 3);
    return info->count ? kIOReturnSuccess : kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::getCHANNELS_INFO(apple80211_channels_info *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (!_fCommandGate)
        return kIOReturnNotReady;
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(13), data);
}

IOReturn AirportItlwmSkywalkInterface::copyWCLChannels(void *data)
{
    auto info = static_cast<AirportWCL::NativeChannelInfo *>(data);
    bzero(info, sizeof(*info));
    ieee80211com *ic = fHalService->get80211Controller();
    for (unsigned i = 1; i <= IEEE80211_CHAN_MAX; ++i) {
        const ieee80211_channel *channel = &ic->ic_channels[i];
        if (!isset(ic->ic_chan_active, i) || !channel->ic_freq)
            continue;
        AirportWCL::appendChannel(*info, ieee80211_chan2number(ic, channel),
            wclChannelBand(channel),
            channel->ic_flags & IEEE80211_CHAN_DFS,
            channel->ic_flags & IEEE80211_CHAN_PASSIVE,
            !(channel->ic_reg_flags & IEEE80211_CHAN_NO_40MHZ) &&
                (IEEE80211_IS_CHAN_HT40(channel) || IEEE80211_IS_CHAN_VHT40(channel)),
            !(channel->ic_reg_flags & IEEE80211_CHAN_NO_80MHZ) &&
                (IEEE80211_IS_CHAN_VHT80(channel) || IEEE80211_IS_CHAN_6GHZ(channel)));
    }
    apple80211_country_code_data country = {};
    if (instance->getCOUNTRY_CODE(static_cast<OSObject *>(this), &country) == kIOReturnSuccess)
        memcpy(info->country, country.cc, sizeof(country.cc));
    return info->count ? kIOReturnSuccess : kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_TRAFFIC_COUNTERS(apple80211_wcl_traffic_counters *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (!_fCommandGate)
        return kIOReturnNotReady;
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(14), data);
}

IOReturn AirportItlwmSkywalkInterface::copyWCLTrafficCounters(void *data)
{
    ieee80211com *ic = fHalService->get80211Controller();
    uint64_t timestamp;
    absolutetime_to_nanoseconds(mach_absolute_time(), &timestamp);
    const auto counters = AirportWCL::makeTrafficCounters(
        ic->ic_wcl_tx_packets, ic->ic_wcl_rx_packets, timestamp);
    memcpy(data, &counters, sizeof(counters));
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_SET_SCAN_HOME_AWAY_TIME(scanHomeAndAwayTime *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (!_fCommandGate)
        return kIOReturnNotReady;
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(15), data);
}
#endif

#ifdef AIRPORT_WCL
IOReturn AirportItlwmSkywalkInterface::getBEACON_INFO(apple80211_beacon_info_t *data)
{
    if (!_fCommandGate || !data)
        return kIOReturnNotReady;
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(7), data);
}
#endif
