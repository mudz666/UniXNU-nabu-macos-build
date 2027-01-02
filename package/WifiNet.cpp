// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu, WCN3990) macOS 27.3 Apple80211 / ifnet network layer.
// Ported from UniXNU-sheng/package/WifiNet.cpp (macOS SHENG_WIFI_ETHERNET=1 path):
// zero IOKit C++ subclasses, zero __mod_init_func, cleanly decoupled behind nw_abi.h.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/OSAtomic.h>
#include <sys/kern_event.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_media.h>
#include <net/if_ether.h>
#include <net/kpi_interface.h>
extern "C" {
#include <net/bpf.h>
}
#include <net/if_types.h>
#include <netinet/in.h>
#include <sys/kpi_mbuf.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <kern/thread_call.h>
#include <pexpert/pexpert.h>
#include <sys/systm.h>
#include <stdarg.h>
#include "nw_abi.h"
#include "WifiScan.h"
#include "WifiScanResult.h"
#include "WifiScanPolicy.h"
#include "WifiLink.h"

static_assert(SHENG_WIFI_SCAN_FREQUENCIES == NW_WIFI_SCAN_FREQUENCIES_MAX,
              "scan frequencies max mismatch");

extern "C" bool nabu_ethernet_wifi_attach(
    int (*output)(mbuf_t),
    int (*request)(unsigned long, void *),
    int (*kernelRequest)(unsigned long, void *, void *, uint32_t));
extern "C" void nabu_ethernet_wifi_link(bool up);
extern "C" void nabu_ethernet_wifi_speed(uint64_t bps);
extern "C" ifnet_t nabu_ethernet_ifnet(void);
extern "C" void nabu_ethernet_ifname(char out[16]);
extern "C" int nabu_kev_post(struct kev_msg *) __asm__("_kev_post_msg");
extern "C" void proc_selfname(char *buf, int size);

#define SIOCSA80211 0x802869c8UL   // _IOW('i', 200, struct apple80211req)
#define SIOCGA80211 0xc02869c9UL   // _IOWR('i', 201, struct apple80211req)

namespace {

struct apple80211req {
    char req_if_name[16];
    int32_t req_type;
    int32_t req_val;
    uint32_t req_len;
    uint32_t req_kernel;
    user_addr_t req_data;
};
static_assert(sizeof(apple80211req) == 40 && __builtin_offsetof(apple80211req, req_data) == 32,
              "request layout");

enum {
    kSsid = 1, kAuthType = 2, kCipherKey = 3, kChannel = 4, kPowerSave = 5, kTxPower = 7,
    kRate = 8, kBssid = 9, kScanReq = 10, kScanResult = 11, kCardCaps = 12, kState = 13,
    kPhyMode = 14, kOpMode = 15, kRssi = 16, kNoise = 17, kPower = 19, kAssociate = 20,
    kAssociateResult = 21, kDisassociate = 22, kSupportedChannels = 27, kLocale = 28,
    kDeauth = 29, kDriverVersion = 43, kHardwareVersion = 44, kCountryCode = 51,
    kRadioInfo = 54, kMcs = 57, kScanReqMultiple = 86, kScanCacheClear = 90,
    kCurrentNetwork = 103, kChannelsInfo = 207, kHwSupportedChannels = 254,
    kAbortScan = 382, kVirtualIfState = 503, kDeviceTypeInDhcpAllow = 552,
    kProtocolCleanupComplete = 560, kConnectionId = 563,
};
enum { kScanTypeCached = 3 };
enum { kEvPowerChanged = 1, kEvSsidChanged = 2, kEvBssidChanged = 3, kEvLinkChanged = 4, kEvAssocDone = 9, kEvScanDone = 10 };
enum { kAssocPending = 0, kAssocOk = 1, kAssocFailed = 2, kAssocTimeout = 9, kAssocBadKey = 21 };

struct assoc_event27 {
    uint8_t attempts[10][52];
    uint32_t reserved[2], reason, result, has_result;
    uint8_t join_addr[6], join_pad[2];
};
static_assert(sizeof(assoc_event27) == 548 && __builtin_offsetof(assoc_event27, result) == 0x214 &&
              __builtin_offsetof(assoc_event27, has_result) == 0x218 &&
              __builtin_offsetof(assoc_event27, join_addr) == 0x21c, "26C5035r association event");

enum { kBssidChangeLinkDown = 2, kBssidChangeLinkUpJoin = 3 };
struct bssid_changed_event {
    uint32_t reserved[6];
    uint32_t reason;
};
static_assert(sizeof(bssid_changed_event) == 28 && __builtin_offsetof(bssid_changed_event, reason) == 0x18,
              "26C5035r bssid changed event");

using channel = sheng_wifi_channel;
struct channels_list { uint32_t version, count; channel list[401]; uint32_t unused; };
using scan_result = sheng_wifi_scan_result;

struct assoc_parameters {
    uint32_t ssid_length; uint8_t ssid[32]; uint8_t bssid[6], unused[2];
    uint32_t key_version, key_length, key_cipher; uint16_t key_flags, key_index; uint8_t key[64];
};
struct assoc_request {
    uint32_t version; uint16_t mode, auth_lower, auth_upper, unused;
    assoc_parameters network; uint8_t rest[0x250 - 0x88];
};
struct assoc_request27 {
    uint32_t version; uint16_t mode, unused; uint32_t auth_lower, auth_upper;
    assoc_parameters network; uint8_t rest[0x290 - 0x8c];
};
struct link_event {
    uint8_t down, unused0[3]; int32_t rssi; uint16_t snr, noise;
    uint8_t unused1[4]; uint8_t involuntary, unused2[3];
    uint32_t reason, subreason; uint8_t unused3[4];
};
static_assert(sizeof(scan_result) == SHENG_WIFI_SCAN_RESULT_BYTES, "scan result layout");
static_assert(sizeof(assoc_parameters) == 0x7c, "association network prefix");
static_assert(sizeof(assoc_request) == 592, "legacy association layout");
static_assert(sizeof(assoc_request27) == 656, "24A446 association layout");
static_assert(sizeof(channels_list) == 4824, "channel list layout");
static_assert(sizeof(link_event) == 32, "link event layout");

ifnet_t gIf = nullptr;
char gLastReqIfName[16] = {};
uint8_t gMac[6] = {};
lck_grp_t *gGrp = nullptr;
bool gPower = true;
bool gLinkSuppressed = false;
bool gKeyed = false;
uint32_t gRxFrames = 0, gRxErrors = 0;
int gRxLastError = 0;
uint32_t gRxNoBuffer = 0, gRxChains = 0, gRxLongest = 0;
mbuf_t gRxHead = nullptr, gRxTail = nullptr;
mbuf_t gRxSpare = nullptr, gRxSpareParked = nullptr;
uint32_t gRxPendingPackets = 0, gRxPendingBytes = 0, gRxBatches = 0;
uint32_t gTxRefused = 0;
int gAssocResult = kAssocPending;
bool gAssocModern = false;
bool gJoinPending = false;
uint32_t gConnectionId = 0;
uint32_t gVirtualIfState[5] = {};
volatile uint32_t gPowerSaveMode = 0;
uint64_t gLastPsScanMs = 0;
unsigned gScanCursor = 0, gScanning = 0;
sheng_wifi_air gAir = {};
uint64_t gLinkUpMs = 0;
unsigned gResultsShown = 0;
thread_call_t gCachedScan = nullptr;

uint64_t continuous_ms() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_continuous_time(), &ns);
    return ns / 1000000ULL;
}

void logf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void logf(const char *fmt, ...) {
    char line[192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    IOLog("%s\n", line);
}

void caller_name(char out[32]) {
    memset(out, 0, 32);
    proc_selfname(out, 32);
    if (out[0] == '\0') strlcpy(out, "?", 32);
}

void post_event(uint32_t code, const void *payload, size_t length) {
    char name[16] = {};
    if (!gIf) gIf = nabu_ethernet_ifnet();
    if (gIf != nullptr) {
        snprintf(name, sizeof name, "%s%u", ifnet_name(gIf), static_cast<unsigned>(ifnet_unit(gIf)));
    } else {
        nabu_ethernet_ifname(name);
        name[sizeof(name) - 1] = '\0';
        if (name[0] == '\0') {
            if (gLastReqIfName[0] != '\0') {
                strlcpy(name, gLastReqIfName, sizeof name);
            } else {
                strlcpy(name, "en0", sizeof name);
            }
        }
    }
    struct kev_msg msg;
    memset(&msg, 0, sizeof msg);
    msg.vendor_code = KEV_VENDOR_APPLE;
    msg.kev_class = 6;
    msg.kev_subclass = 1;
    msg.event_code = code;
    msg.dv[0].data_length = sizeof name;
    msg.dv[0].data_ptr = name;
    msg.dv[1].data_length = static_cast<uint32_t>(length);
    msg.dv[1].data_ptr = const_cast<void *>(payload);
    const int error = nabu_kev_post(&msg);
    if (error) {
        IOLog("WifiNet: event %u (%s) bytes %u -> %d\n",
              code, name, static_cast<unsigned>(length), error);
    }
}

void post_link(bool up) {
    gLinkUpMs = up ? continuous_ms() : 0;
    nabu_ethernet_wifi_link(up);
}

void post_link_down(bool involuntary, int reason) {
    post_link(false);
    memset(&gAir, 0, sizeof gAir);
    gLastPsScanMs = 0;
    link_event ev{};
    ev.down = 1;
    ev.involuntary = involuntary ? 1 : 0;
    ev.reason = static_cast<uint32_t>(reason);
    post_event(kEvLinkChanged, &ev, sizeof ev);
    bssid_changed_event bev{};
    bev.reason = kBssidChangeLinkDown;
    post_event(kEvSsidChanged, nullptr, 0);
    post_event(kEvBssidChanged, &bev, sizeof bev);
}

void post_association_result() {
    if (gAssocModern) {
        assoc_event27 event{};
        event.result = static_cast<uint32_t>(gAssocResult);
        event.has_result = 1;
        nw_wifi_status current{};
        nw_wifi_status_get(&current);
        memcpy(event.attempts[0], current.bssid, 6);
        memcpy(event.join_addr, current.bssid, 6);
        post_event(kEvAssocDone, &event, sizeof event);
    } else {
        post_event(kEvAssocDone, nullptr, 0);
    }
}

void disconnect_user() {
    const bool pending = __atomic_exchange_n(&gJoinPending, false, __ATOMIC_ACQ_REL);
    gLinkSuppressed = true;
    gAssocResult = kAssocFailed;
    nw_wifi_disconnect();
    nabu_wifi_wake();
    logf("WifiNet: explicit link down");
    post_link_down(false, 0);
    if (pending) post_association_result();
}

int wait_teardown() {
    nabu_wifi_wake();
    for (unsigned waited = 0; waited < 2000; waited += 10) {
        nw_wifi_status current{};
        nw_wifi_status_get(&current);
        if (current.state < NW_STA_AUTH && !nw_wifi_teardown_pending()) {
            gLinkSuppressed = false;
            return 0;
        }
        IOSleep(10);
    }
    logf("WifiNet: disconnect did not drain within 2000 ms");
    return ETIMEDOUT;
}

int drain_disconnect() {
    disconnect_user();
    return wait_teardown();
}

void visible_status(nw_wifi_status &st) {
    const bool power = __atomic_load_n(&gPower, __ATOMIC_ACQUIRE);
    nw_wifi_status_get(&st);
    if (power && gLinkSuppressed && st.state < NW_STA_AUTH && !nw_wifi_teardown_pending()) {
        gLinkSuppressed = false;
    }
    if (!power || gLinkSuppressed) {
        st.state = NW_STA_IDLE;
        st.ssid_len = 0;
        memset(st.ssid, 0, sizeof st.ssid);
        memset(st.bssid, 0, sizeof st.bssid);
        st.freq_mhz = 0;
        st.signal_dbm = 0;
    }
}

void on_scan_done() {
    __atomic_store_n(&gScanning, 0u, __ATOMIC_RELEASE);
    gScanCursor = 0;
    post_event(kEvScanDone, nullptr, 0);
}

void cached_scan_done(thread_call_param_t, thread_call_param_t) { on_scan_done(); }

void on_connect_done(int result) {
    if (!__atomic_load_n(&gPower, __ATOMIC_ACQUIRE) || gLinkSuppressed) {
        logf("WifiNet: ignore join completion after explicit disconnect: %d", result);
        return;
    }
    nw_wifi_status snapshot{};
    nw_wifi_status_get(&snapshot);
    if (result == NW_RES_OK && snapshot.state != NW_STA_UP) {
        logf("WifiNet: ignore authorization without an active link");
        return;
    }
    gAssocResult = result == NW_RES_OK ? kAssocOk
                 : result == NW_RES_BAD_KEY ? kAssocBadKey
                 : result == NW_RES_TIMEOUT ? kAssocTimeout
                 : kAssocFailed;
    const bool pending = __atomic_exchange_n(&gJoinPending, false, __ATOMIC_ACQ_REL);
    logf("WifiNet: join finished: result=%d", result);
    if (result == NW_RES_OK && ++gConnectionId == 0) gConnectionId = 1;
    post_link(result == NW_RES_OK);
    if (pending) post_association_result();
    if (result == NW_RES_OK) {
        bssid_changed_event bev{};
        bev.reason = kBssidChangeLinkUpJoin;
        post_event(kEvSsidChanged, nullptr, 0);
        post_event(kEvBssidChanged, &bev, sizeof bev);
        nw_wifi_status st{};
        nw_wifi_status_get(&st);
        link_event ev{};
        ev.rssi = st.signal_dbm;
        ev.noise = static_cast<uint16_t>(-95);
        ev.snr = static_cast<uint16_t>(st.signal_dbm > -95 ? st.signal_dbm + 95 : 0);
        post_event(kEvLinkChanged, &ev, sizeof ev);
    }
}

void on_link_lost(int reason) {
    logf("WifiNet: link lost: reason %d", reason);
    gAssocResult = kAssocFailed;
    post_link_down(true, reason);
}

void on_link_update(const nw_wifi_status *status) {
    if (!__atomic_load_n(&gPower, __ATOMIC_ACQUIRE) || gLinkSuppressed || status->state != NW_STA_UP) return;
    if (status->tx_rate_100kbps) {
        nabu_ethernet_wifi_speed(static_cast<uint64_t>(status->tx_rate_100kbps) * 100000ULL);
    }
    if (status->signal_dbm >= 0) return;
    link_event event{};
    event.rssi = status->signal_dbm;
    event.noise = static_cast<uint16_t>(-95);
    event.snr = static_cast<uint16_t>(status->signal_dbm > -95 ? status->signal_dbm + 95 : 0);
    post_event(kEvLinkChanged, &event, sizeof event);
}

struct Kinds { uint32_t arp, ip4, dhcp, ip6, other; } gKindsIn = {}, gKindsOut = {};

void note_frame(const uint8_t *e, size_t n, bool out) {
    Kinds &k = out ? gKindsOut : gKindsIn;
    const unsigned type = n >= 14 ? (static_cast<unsigned>(e[12]) << 8 | e[13]) : 0;
    const char *dir = out ? "out" : "in";
    if (type == 0x0806u) {
        k.arp++;
        return;
    }
    if (type == 0x86ddu) { k.ip6++; return; }
    if (type != 0x0800u || n < 34) { k.other++; return; }
    k.ip4++;
    const uint8_t *ip = e + 14;
    const unsigned ihl = static_cast<unsigned>(ip[0] & 15) * 4u;
    if (ip[9] != 17 || n < 14 + ihl + 8) return;
    const uint8_t *udp = ip + ihl;
    const unsigned sp = static_cast<unsigned>(udp[0]) << 8 | udp[1];
    const unsigned dp = static_cast<unsigned>(udp[2]) << 8 | udp[3];
    if (!((sp == 67 || sp == 68) && (dp == 67 || dp == 68))) return;
    k.dhcp++;
    const uint8_t *b = udp + 8;
    const size_t bl = n - static_cast<size_t>(b - e);
    unsigned msg = 0;
    for (size_t o = 240; bl >= 240 && o + 2 <= bl && b[o] != 255; o += b[o] ? 2 + b[o + 1] : 1) {
        if (b[o] == 53 && o + 2 < bl) { msg = b[o + 2]; break; }
    }
    static unsigned shown[2] = {};
    if (shown[out ? 1 : 0]++ < 4 && bl >= 240) {
        logf("WifiNet: dhcp %s type %u xid %02x%02x%02x%02x yiaddr %u.%u.%u.%u",
             dir, msg, b[4], b[5], b[6], b[7], b[16], b[17], b[18], b[19]);
    }
}

void free_rx_list(mbuf_t list) {
    while (list) {
        mbuf_t packet = list;
        list = mbuf_nextpkt(packet);
        mbuf_setnextpkt(packet, nullptr);
        mbuf_freem(packet);
    }
}

void age_rx_spares() {
    static uint32_t seen = 0;
    const uint32_t batches = gRxBatches;
    if (batches == seen) {
        free_rx_list(__atomic_exchange_n(&gRxSpareParked, static_cast<mbuf_t>(nullptr), __ATOMIC_ACQ_REL));
    }
    seen = batches;
}

void flush_rx() {
    if (gRxHead) {
        mbuf_t packets = gRxHead;
        const uint32_t count = gRxPendingPackets, bytes = gRxPendingBytes;
        gRxHead = gRxTail = nullptr;
        gRxPendingPackets = gRxPendingBytes = 0;
        const errno_t error = ifnet_input(gIf, packets, nullptr);
        gRxBatches++;
        if (error) {
            gRxErrors += count;
            gRxLastError = error;
        } else {
            ifnet_stat_increment_in(gIf, count, bytes, 0);
            gRxFrames += count;
        }
    }
    if (gRxSpare) {
        free_rx_list(__atomic_exchange_n(&gRxSpareParked, gRxSpare, __ATOMIC_ACQ_REL));
        gRxSpare = nullptr;
    }
}

mbuf_t allocate_rx(size_t length) {
    if (length <= 2048) {
        if (!gRxSpare) {
            gRxSpare = __atomic_exchange_n(&gRxSpareParked, static_cast<mbuf_t>(nullptr), __ATOMIC_ACQ_REL);
        }
        if (!gRxSpare) {
            unsigned chunks = 1;
            mbuf_allocpacket_list(32, MBUF_DONTWAIT, 2048, &chunks, &gRxSpare);
        }
        if (gRxSpare) {
            mbuf_t packet = gRxSpare;
            gRxSpare = mbuf_nextpkt(packet);
            mbuf_setnextpkt(packet, nullptr);
            return packet;
        }
    }
    mbuf_t packet = nullptr;
    if (mbuf_allocpacket(MBUF_DONTWAIT, length, nullptr, &packet)) return nullptr;
    return packet;
}

void note_packet(void *context, size_t length, nw_packet_reader reader, bool out) {
    uint8_t header[64];
    const size_t peek = length < sizeof(header) ? length : sizeof(header);
    if (reader(context, 0, header, peek)) return;
    bool dhcp = false;
    if (peek >= 42 && header[12] == 8 && header[13] == 0 && header[23] == 17) {
        const unsigned offset = 14 + (header[14] & 15) * 4;
        if (offset + 4 <= peek) {
            const unsigned sp = static_cast<unsigned>(header[offset]) << 8 | header[offset + 1];
            const unsigned dp = static_cast<unsigned>(header[offset + 2]) << 8 | header[offset + 3];
            dhcp = (sp == 67 || sp == 68) && (dp == 67 || dp == 68);
        }
    }
    if (dhcp && length <= 2000) {
        uint8_t frame[2000];
        if (!reader(context, 0, frame, length)) note_frame(frame, length, out);
    } else {
        note_frame(header, peek, out);
    }
}

void on_rx_packet_ex(void *context, size_t length, nw_packet_reader reader, uint32_t) {
    if (!gIf) gIf = nabu_ethernet_ifnet();
    if (!gIf || length < 14) return;
    enum : size_t { Align = 2 };
    mbuf_t m = allocate_rx(length + Align);
    if (!m && gRxHead) {
        flush_rx();
        m = allocate_rx(length + Align);
    }
    if (!m) { gRxNoBuffer++; return; }
    if (length > gRxLongest) gRxLongest = static_cast<uint32_t>(length);
    if (mbuf_next(m)) gRxChains++;
    size_t done = 0;
    bool first = true;
    for (mbuf_t n = m; n; n = mbuf_next(n)) {
        size_t room = mbuf_maxlen(n) - mbuf_leadingspace(n);
        if (first) {
            if (room < Align + 14) break;
            mbuf_setdata(n, static_cast<uint8_t *>(mbuf_datastart(n)) + mbuf_leadingspace(n) + Align, 0);
            room -= Align;
        }
        const size_t take = length - done < room ? length - done : room;
        if (reader(context, done, mbuf_data(n), take)) { done = 0; break; }
        mbuf_setlen(n, take);
        done += take;
        first = false;
    }
    if (done != length) { gRxNoBuffer++; mbuf_freem(m); return; }
    const uint8_t *frame = static_cast<const uint8_t *>(mbuf_data(m));
    const size_t held = mbuf_len(m);
    note_frame(frame, held, false);
    mbuf_pkthdr_setlen(m, length);
    mbuf_pkthdr_setrcvif(m, gIf);
    // Tap /dev/bpf before stripping 14B Ethernet header so IPConfiguration ARP/DHCP detection works.
    bpf_tap_in(gIf, DLT_EN10MB, m, nullptr, 0);
    mbuf_pkthdr_setheader(m, mbuf_data(m));
    mbuf_adj(m, 14);
    mbuf_setnextpkt(m, nullptr);
    if (gRxTail) mbuf_setnextpkt(gRxTail, m);
    else gRxHead = m;
    gRxTail = m;
    gRxPendingPackets++;
    gRxPendingBytes += static_cast<uint32_t>(length);
    if (gRxPendingPackets >= 32) flush_rx();
}

void on_rx_packet(void *context, size_t length, nw_packet_reader reader) {
    on_rx_packet_ex(context, length, reader, 0u);
}

int flat_read(void *context, size_t offset, void *destination, size_t length) {
    memcpy(destination, static_cast<uint8_t *>(context) + offset, length);
    return 0;
}

void on_rx(const uint8_t *eth, size_t length) {
    on_rx_packet_ex(const_cast<uint8_t *>(eth), length, flat_read, 0u);
}

const struct nw_wifi_events gEvents = {
    on_scan_done, on_connect_done, on_link_lost, on_rx,
    flush_rx, on_rx_packet, on_link_update, on_rx_packet_ex,
};

int mbuf_read(void *context, size_t offset, void *destination, size_t length) {
    return mbuf_copydata(static_cast<mbuf_t>(context), offset, length, destination);
}

void mbuf_release(void *context) {
    mbuf_freem(static_cast<mbuf_t>(context));
}

errno_t wifi_tx_errno(int result) {
    switch (result) {
    case -12:  return ENOMEM;
    case -22:  return EINVAL;
    case -105: return ENOBUFS;
    default:   return ENOBUFS;
    }
}

errno_t if_output(ifnet_t ifp, mbuf_t m) {
    const size_t length = mbuf_pkthdr_len(m);
    errno_t error = EINVAL;
    if (length >= 14 && length <= 2000) {
        if (mbuf_len(m) >= length) note_frame(static_cast<const uint8_t *>(mbuf_data(m)), length, true);
        else note_packet(m, length, mbuf_read, true);
        int wakeNeeded = 0;
        const int result = nw_wifi_tx_packet_ex(m, length, mbuf_read, mbuf_release, 0u, &wakeNeeded);
        if (result) {
            if (gTxRefused++ < 8) logf("WifiNet: tx dropped (%d)", result);
            error = wifi_tx_errno(result);
        } else {
            if (ifp) ifnet_stat_increment_out(ifp, 1, static_cast<uint32_t>(length), 0);
            if (wakeNeeded) nabu_wifi_wake();
            return 0;
        }
    }
    mbuf_freem(m);
    if (ifp) ifnet_stat_increment_out(ifp, 0, 0, 1);
    return error;
}

int ethernet_output(mbuf_t m) {
    if (!gIf) gIf = nabu_ethernet_ifnet();
    if (!gIf) {
        mbuf_freem(m);
        return ENOBUFS;
    }
    return if_output(gIf, m);
}

static uint32_t fresh_bss_count() {
    uint32_t fresh = 0;
    nw_bss_info b{};
    const int n = nw_wifi_bss_count();
    for (int i = 0; i < n; ++i) {
        if (nw_wifi_bss_get(i, &b) == 0 && !sheng_wifi_held_stale(b.age_ms)) {
            ++fresh;
        }
    }
    return fresh;
}

void fill_channel(channel &c, uint32_t mhz, uint8_t bw_code = NW_BW_UNKNOWN) {
    c.version = 1;
    c.channel = sheng_wifi_channel_number(mhz);
    c.flags = sheng_wifi_channel_flags(mhz, bw_code);
}

void fill_result(scan_result &r, const nw_bss_info &b, uint32_t requestBytes) {
    memset(&r, 0, sizeof r);
    r.version = 1;
    fill_channel(r.ch, b.freq_mhz);
    r.noise_known = 1;
    r.noise = -95;
    r.rssi = b.signal_dbm;
    r.snr = static_cast<int16_t>(b.signal_dbm + 95);
    r.beacon_interval = b.beacon_int;
    r.capability = b.caps;
    memcpy(r.bssid, b.bssid, 6);
    r.ssid_length = b.ssid_len;
    memcpy(r.ssid, b.ssid, 32);
    uint64_t now = 0;
    absolutetime_to_nanoseconds(mach_continuous_time(), &now);
    sheng_wifi_scan_result_stamp(&r, b.ie, b.ie_len, b.age_ms, now, requestBytes);
    r.rate_count = 0;
}

int copy_out(const apple80211req &rq, const void *src, size_t size) {
    if (rq.req_len == 0 || !rq.req_data) return EINVAL;
    const size_t n = rq.req_len < size ? rq.req_len : size;
    if (rq.req_kernel) { memcpy(reinterpret_cast<void *>(rq.req_data), src, n); return 0; }
    return copyout(src, rq.req_data, n);
}

int answer_value(apple80211req &rq, uint32_t value) {
    if (rq.req_len == 0 || !rq.req_data) { rq.req_val = static_cast<int32_t>(value); return 0; }
    const uint32_t w[2] = {1, value};
    return copy_out(rq, w, sizeof w);
}

int answer_bytes(apple80211req &rq, const void *src, uint32_t size) {
    if (!rq.req_data) return EINVAL;
    const uint32_t n = rq.req_len < size ? rq.req_len : size;
    rq.req_len = size;
    if (rq.req_kernel) { memcpy(reinterpret_cast<void *>(rq.req_data), src, n); return 0; }
    return copyout(src, rq.req_data, n);
}

int copy_in(const apple80211req &rq, void *dst, size_t size) {
    if (!rq.req_data) return EINVAL;
    memset(dst, 0, size);
    const size_t n = rq.req_len < size ? rq.req_len : size;
    if (rq.req_kernel) { memcpy(dst, reinterpret_cast<const void *>(rq.req_data), n); return 0; }
    return copyin(rq.req_data, dst, n);
}

int copy_association(const apple80211req &rq, assoc_parameters &out) {
    if (rq.req_len != sizeof(assoc_request) && rq.req_len != sizeof(assoc_request27)) {
        logf("WifiNet: unsupported association layout: %u bytes", rq.req_len);
        return EINVAL;
    }
    union { assoc_request legacy; assoc_request27 current; } wire;
    int error = copy_in(rq, &wire, sizeof wire);
    if (!error) {
        if (rq.req_len == sizeof(assoc_request27)) {
            if (wire.current.version != 1) error = EINVAL;
            else {
                out = wire.current.network;
                logf("WifiNet: join27 auth lower=%x upper=%x", wire.current.auth_lower, wire.current.auth_upper);
            }
        } else {
            if (wire.legacy.version != 1) error = EINVAL;
            else {
                out = wire.legacy.network;
                logf("WifiNet: join auth lower=%x upper=%x", wire.legacy.auth_lower, wire.legacy.auth_upper);
            }
        }
    }
    memset(&wire, 0, sizeof wire);
    return error;
}

void country(char cc[3]) {
    cc[0] = 'X'; cc[1] = 'X'; cc[2] = 0;
    int best = -200;
    nw_bss_info b{};
    for (int i = 0, n = nw_wifi_bss_count(); i < n; ++i) {
        if (nw_wifi_bss_get(i, &b) || b.signal_dbm <= best) continue;
        for (unsigned o = 0; o + 2 <= b.ie_len && o + 2 + b.ie[o + 1] <= b.ie_len; o += 2 + b.ie[o + 1]) {
            if (b.ie[o] == 7 && b.ie[o + 1] >= 2 &&
                b.ie[o + 2] >= 'A' && b.ie[o + 2] <= 'Z' &&
                b.ie[o + 3] >= 'A' && b.ie[o + 3] <= 'Z') {
                cc[0] = static_cast<char>(b.ie[o + 2]);
                cc[1] = static_cast<char>(b.ie[o + 3]);
                best = b.signal_dbm;
                break;
            }
        }
    }
    if (best == -200) {
        char fw[3] = {'X', 'X', 0};
        nw_wifi_country_get(fw);
        if (fw[0] >= 'A' && fw[0] <= 'Z' && fw[1] >= 'A' && fw[1] <= 'Z') {
            cc[0] = fw[0];
            cc[1] = fw[1];
        }
    }
}

int map_state(unsigned s) {
    switch (s) {
    case NW_STA_SCANNING: return 1;
    case NW_STA_AUTH:     return 2;
    case NW_STA_ASSOC:
    case NW_STA_KEYS:     return 3;
    case NW_STA_UP:       return 4;
    default:              return 0;
    }
}

int apple80211(bool set, apple80211req &rq) {
    nw_wifi_status st{};
    visible_status(st);
    const int type = rq.req_type;
    union Out { uint8_t raw[5120]; channels_list chans; scan_result res; };
    Out *outp = static_cast<Out *>(IOMallocData(sizeof(Out)));
    if (!outp) return ENOMEM;
    memset(outp, 0, sizeof(Out));
    struct Free { Out *p; ~Free() { IOFreeData(p, sizeof(Out)); } } freeOut{outp};
    Out &out = *outp;
    uint32_t *w = reinterpret_cast<uint32_t *>(out.raw);

    if (set) {
        switch (type) {
        case kPower: {
            char caller[32];
            caller_name(caller);
            uint32_t in[6] = {};
            if (copy_in(rq, in, sizeof in)) return EFAULT;
            const bool prev = __atomic_load_n(&gPower, __ATOMIC_ACQUIRE);
            const bool next = in[2] != 0;
            nw_wifi_status raw{};
            nw_wifi_status_get(&raw);
            if (next == prev && (!next || raw.state != NW_STA_OFF)) {
                logf("WifiNet: power set proc=\"%s\" in=[%u,%u,%u,%u] unchanged gPower=%u state=%u",
                     caller, in[0], in[1], in[2], in[3], prev ? 1u : 0u, raw.state);
                post_event(kEvPowerChanged, nullptr, 0);
                return 0;
            }
            if (next) {
                nw_wifi_power(1);
                if (!nw_wifi_teardown_pending()) gLinkSuppressed = false;
                __atomic_store_n(&gPower, true, __ATOMIC_RELEASE);
                nabu_wifi_wake();
                logf("WifiNet: power set proc=\"%s\" in=[%u,%u,%u,%u] gPower %u->1 state=%u",
                     caller, in[0], in[1], in[2], in[3], prev ? 1u : 0u, raw.state);
                post_event(kEvPowerChanged, nullptr, 0);
            } else {
                __atomic_store_n(&gPower, false, __ATOMIC_RELEASE);
                if (gCachedScan) thread_call_cancel(gCachedScan);
                __atomic_store_n(&gScanning, 0u, __ATOMIC_RELEASE);
                nw_wifi_power(0);
                if (raw.state >= NW_STA_AUTH || __atomic_load_n(&gJoinPending, __ATOMIC_ACQUIRE)) {
                    disconnect_user();
                } else {
                    nabu_wifi_wake();
                }
                logf("WifiNet: power set proc=\"%s\" in=[%u,%u,%u,%u] gPower %u->0 state=%u",
                     caller, in[0], in[1], in[2], in[3], prev ? 1u : 0u, raw.state);
                post_event(kEvPowerChanged, nullptr, 0);
            }
            return 0;
        }
        case kScanReq:
        case kScanReqMultiple: {
            char caller[32];
            caller_name(caller);
            if (!__atomic_load_n(&gPower, __ATOMIC_ACQUIRE)) {
                logf("WifiNet: scan req (%d) proc=\"%s\" rejected: !gPower", type, caller);
                return ENETDOWN;
            }
            if (gLinkSuppressed) {
                nw_wifi_status current{};
                nw_wifi_status_get(&current);
                if (current.state >= NW_STA_AUTH || nw_wifi_teardown_pending()) {
                    logf("WifiNet: scan req (%d) proc=\"%s\" rejected: busy state=%u", type, caller, current.state);
                    return EBUSY;
                }
                gLinkSuppressed = false;
            }
            uint32_t ssidLength = 0, scanType = 0, frequencies = 0;
            uint32_t mhz[SHENG_WIFI_SCAN_FREQUENCIES] = {};
            const uint8_t *ssid = nullptr;
            if (type == kScanReq) {
                const uint32_t copied = SHENG_WIFI_SCAN_ONE_CHANNELS +
                                        SHENG_WIFI_SCAN_CHANNELS_READ * SHENG_WIFI_SCAN_CHANNEL_ENTRY;
                if (copy_in(rq, out.raw, copied)) return EFAULT;
                memcpy(&ssidLength, out.raw + 16, 4);
                ssid = out.raw + 20;
                memcpy(&scanType, out.raw + 0x34, 4);
                frequencies = sheng_wifi_scan_frequencies(
                    out.raw, rq.req_len < copied ? rq.req_len : copied,
                    SHENG_WIFI_SCAN_ONE_CHANNEL_COUNT, SHENG_WIFI_SCAN_ONE_CHANNELS, mhz);
            } else {
                const uint32_t copied = SHENG_WIFI_SCAN_MULTIPLE_CHANNELS +
                                        SHENG_WIFI_SCAN_CHANNELS_READ * SHENG_WIFI_SCAN_CHANNEL_ENTRY;
                static_assert(0x900 >= SHENG_WIFI_SCAN_MULTIPLE_CHANNELS +
                              SHENG_WIFI_SCAN_CHANNELS_READ * SHENG_WIFI_SCAN_CHANNEL_ENTRY &&
                              0x900 + sizeof(sheng_wifi_scan_multiple) <= sizeof(Out),
                              "parsed names fit behind request");
                if (copy_in(rq, out.raw, copied)) return EFAULT;
                auto *names = reinterpret_cast<sheng_wifi_scan_multiple *>(out.raw + 0x900);
                const uint32_t held = rq.req_len < copied ? rq.req_len : copied;
                const int bad = sheng_wifi_scan_multiple_parse(out.raw, held, names);
                if (bad) return EINVAL;
                frequencies = sheng_wifi_scan_frequencies(
                    out.raw, held, SHENG_WIFI_SCAN_MULTIPLE_CHANNEL_COUNT,
                    SHENG_WIFI_SCAN_MULTIPLE_CHANNELS, mhz);
                scanType = names->scan_type;
                sheng_wifi_scan_multiple_target(names, &ssid, &ssidLength);
            }
            const uint32_t fresh = fresh_bss_count();
            {
                static unsigned said = 0;
                if (said++ < 24) {
                    logf("WifiNet: scan req (%d) proc=\"%s\" type=%u ssidLen=%u freqs=%u held=%d fresh=%u",
                         type, caller, scanType, ssidLength, frequencies, nw_wifi_bss_count(), fresh);
                }
            }
            if (scanType == kScanTypeCached && fresh > 0) {
                gScanCursor = 0;
                gResultsShown = 24;
                return 0;
            }
            const uint64_t now = continuous_ms();
            if (st.state != NW_STA_UP) gLinkUpMs = 0;
            else if (!gLinkUpMs) gLinkUpMs = now;
            const sheng_wifi_link link = st.state == NW_STA_UP ? ShengWifiLinkUp
                                       : st.state >= NW_STA_AUTH ? ShengWifiLinkJoining
                                       : ShengWifiLinkNone;
            const uint32_t psMode = __atomic_load_n(&gPowerSaveMode, __ATOMIC_ACQUIRE);
            const bool psThrottle = link == ShengWifiLinkUp && fresh > 0 &&
                                    (psMode == 1u || psMode == 2u) &&
                                    gLastPsScanMs != 0u && now >= gLastPsScanMs &&
                                    (now - gLastPsScanMs) < 60000u;
            if (psThrottle || !sheng_wifi_scan_on_air(&gAir, link, now - gLinkUpMs,
                                                      fresh > 0, mhz, frequencies, now)) {
                if (!gCachedScan) gCachedScan = thread_call_allocate(cached_scan_done, nullptr);
                if (!gCachedScan) return ENOMEM;
                gScanning = 1;
                gScanCursor = 0;
                gResultsShown = 24;
                uint64_t at = 0;
                clock_interval_to_deadline(500, kMillisecondScale, &at);
                thread_call_enter_delayed(gCachedScan, at);
                return 0;
            }
            const bool merged = __atomic_load_n(&gScanning, __ATOMIC_ACQUIRE) != 0;
            gScanning = 1;
            gScanCursor = 0;
            gResultsShown = link == ShengWifiLinkNone ? 0 : 24;
            const int result = nw_wifi_scan_frequencies(
                ssid && ssidLength && ssidLength <= 32 ? ssid : nullptr,
                ssid && ssidLength <= 32 ? ssidLength : 0,
                frequencies ? mhz : nullptr, frequencies);
            if (result) {
                __atomic_store_n(&gScanning, 0u, __ATOMIC_RELEASE);
                return ENETDOWN;
            }
            if (!merged) {
                sheng_wifi_air_mark(&gAir, mhz, frequencies, now);
                gLastPsScanMs = now;
            }
            nabu_wifi_wake();
            return 0;
        }
        case kAssociate: {
            assoc_parameters a{};
            struct Clear { assoc_parameters &p; ~Clear() { memset(&p, 0, sizeof p); } } clear{a};
            int error = copy_association(rq, a);
            if (error) return error;
            if (!a.ssid_length || a.ssid_length > 32 || a.key_length > 64) return EINVAL;
            if (a.key_length && !((a.key_cipher == 6 && a.key_length == 32) ||
                                  (a.key_cipher == 10 && a.key_length >= 8 && a.key_length <= 63))) {
                return EINVAL;
            }
            const bool hasBssid = (a.bssid[0] | a.bssid[1] | a.bssid[2] |
                                   a.bssid[3] | a.bssid[4] | a.bssid[5]) != 0;
            const bool hasKey = a.key_length != 0 && a.key_length <= 64;
            if (!__atomic_load_n(&gPower, __ATOMIC_ACQUIRE)) return ENETDOWN;
            nw_wifi_status current{};
            nw_wifi_status_get(&current);
            if (current.state >= NW_STA_AUTH) {
                logf("WifiNet: switching network: draining state %u", current.state);
                int derr = drain_disconnect();
                if (derr) return derr;
                if (!__atomic_load_n(&gPower, __ATOMIC_ACQUIRE)) return ENETDOWN;
            } else if (nw_wifi_teardown_pending()) {
                logf("WifiNet: waiting for pending teardown before join");
                int derr = wait_teardown();
                if (derr) return derr;
                if (!__atomic_load_n(&gPower, __ATOMIC_ACQUIRE)) return ENETDOWN;
            }
            char pass[65];
            memset(pass, 0, sizeof pass);
            if (hasKey) memcpy(pass, a.key, a.key_length);
            unsigned keyLength = a.key_length;
            if (hasKey && a.key_cipher == 6 && a.key_length == 32) {
                static const char hex[] = "0123456789abcdef";
                for (int i = 0; i < 32; ++i) {
                    pass[2 * i] = hex[a.key[i] >> 4];
                    pass[2 * i + 1] = hex[a.key[i] & 15];
                }
                keyLength = 64;
            }
            gAssocResult = kAssocPending;
            gAssocModern = (rq.req_len == sizeof(assoc_request27));
            gLinkSuppressed = false;
            __atomic_store_n(&gJoinPending, true, __ATOMIC_RELEASE);
            logf("WifiNet: join layout=%u ssid=\"%.*s\" bssid=%d keyLen=%u cipher=%u",
                 rq.req_len, a.ssid_length, reinterpret_cast<const char *>(a.ssid),
                 hasBssid ? 1 : 0, a.key_length, a.key_cipher);
            gKeyed = hasKey;
            const int r = nw_wifi_connect(a.ssid, a.ssid_length,
                                          hasBssid ? a.bssid : nullptr,
                                          hasKey ? pass : nullptr,
                                          hasKey ? keyLength : 0);
            if (!r) nabu_wifi_wake();
            else {
                gAssocResult = kAssocFailed;
                __atomic_store_n(&gJoinPending, false, __ATOMIC_RELEASE);
            }
            memset(pass, 0, sizeof pass);
            return r ? EINVAL : 0;
        }
        case kDisassociate:
        case kDeauth:
            logf("WifiNet: leave");
            disconnect_user();
            return 0;
        case kPowerSave: {
            uint32_t mode = 0;
            if (rq.req_len >= 8 && rq.req_data) {
                uint32_t v[2] = {};
                if (copy_in(rq, v, sizeof v)) return EFAULT;
                mode = v[1];
            } else if (rq.req_len >= 4 && rq.req_data) {
                if (copy_in(rq, &mode, sizeof mode)) return EFAULT;
            } else {
                mode = static_cast<uint32_t>(rq.req_val);
            }
            if (mode > 7u) return EINVAL;
            __atomic_store_n(&gPowerSaveMode, mode, __ATOMIC_RELEASE);
            return 0;
        }
        case kScanCacheClear:
            memset(&gAir, 0, sizeof gAir);
            gLastPsScanMs = 0;
            return 0;
        case kLocale:
        case kCountryCode:
        case kAuthType:
        case kCipherKey:
        case kAbortScan:
            return 0;
        case kVirtualIfState: {
            if (rq.req_len != sizeof gVirtualIfState || !rq.req_data) return EINVAL;
            uint32_t vif[5] = {};
            if (copy_in(rq, vif, sizeof vif)) return EFAULT;
            memcpy(gVirtualIfState, vif, sizeof gVirtualIfState);
            return 0;
        }
        case kProtocolCleanupComplete:
            return 0;
        default:
            return EOPNOTSUPP;
        }
    }

    // GET requests
    switch (type) {
    case kPower: {
        const bool pwrFlag = __atomic_load_n(&gPower, __ATOMIC_ACQUIRE);
        nw_wifi_status raw{};
        nw_wifi_status_get(&raw);
        const uint32_t pwr = (pwrFlag && raw.state != NW_STA_OFF) ? 1u : 0u;
        w[0] = 1; w[1] = 1; w[2] = pwr;
        return copy_out(rq, w, 24);
    }
    case kState:
        return answer_value(rq, static_cast<uint32_t>(__atomic_load_n(&gPower, __ATOMIC_ACQUIRE) ? map_state(st.state) : 0));
    case kOpMode:
        return answer_value(rq, 1);  // station
    case kAuthType:
        w[0] = 1; w[1] = 1; w[2] = gKeyed ? 0x10 : 0; w[3] = 0;
        return copy_out(rq, w, 16);
    case kPowerSave:
        return answer_value(rq, __atomic_load_n(&gPowerSaveMode, __ATOMIC_ACQUIRE));
    case kCardCaps:
        sheng_wifi_caps_fill(out.raw);
        return answer_bytes(rq, out.raw, SHENG_WIFI_CAPS_BYTES);
    case kPhyMode:
        w[0] = 1;
        w[1] = SHENG_APPLE80211_SUPPORTED_MODES;
        w[2] = st.state == NW_STA_UP ? sheng_wifi_apple_phy_mode(st.phy_mode, st.freq_mhz) : 0;
        return copy_out(rq, w, 12);
    case kSsid:
        if (st.state < NW_STA_ASSOC) return ENOENT;
        return answer_bytes(rq, st.ssid, st.ssid_len);
    case kBssid:
        if (st.state < NW_STA_ASSOC) return ENOENT;
        return answer_bytes(rq, st.bssid, 6);
    case kChannel:
        if (st.state < NW_STA_AUTH) return ENOENT;
        w[0] = 1;
        fill_channel(*reinterpret_cast<channel *>(out.raw + 4), st.freq_mhz, st.bw_code);
        return copy_out(rq, w, 16);
    case kRssi:
    case kNoise: {
        if (type == kRssi && st.state != NW_STA_UP) return ENOENT;
        const uint32_t v = static_cast<uint32_t>(type == kRssi ? st.signal_dbm : -95);
        w[0] = 1; w[1] = 1; w[2] = 0;
        for (int i = 3; i < 13; ++i) w[i] = v;
        return copy_out(rq, w, 13 * 4);
    }
    case kRate:
        return answer_value(rq, st.state == NW_STA_UP ? st.tx_rate_100kbps / 10 : 0);
    case kMcs:
        return answer_value(rq, st.state == NW_STA_UP ? st.mcs : 0);
    case kTxPower:
        return answer_value(rq, 15);
    case kDriverVersion:
    case kHardwareVersion: {
        const char *v = (type == kDriverVersion) ? "nabuwifi-wcn3990 1" : "WCN3990";
        strlcpy(reinterpret_cast<char *>(out.raw), v, 256);
        return copy_out(rq, out.raw, 256);
    }
    case kCountryCode: {
        char cc[3];
        country(cc);
        return answer_bytes(rq, cc, 3);
    }
    case kAssociateResult:
        return answer_value(rq, static_cast<uint32_t>(gAssocResult));
    case kSupportedChannels:
    case kHwSupportedChannels: {
        out.chans.version = 1;
        unsigned n = 0;
        const uint16_t *known = nullptr;
        const size_t count = sheng_wifi_supported_frequencies(&known);
        for (size_t i = 0; i < count; ++i) {
            fill_channel(out.chans.list[n], known[i]);
            out.chans.list[n].flags |= SHENG_APPLE80211_C_FLAG_ACTIVE;
            n++;
        }
        out.chans.count = n;
        return copy_out(rq, &out.chans, sizeof out.chans);
    }
    case kScanResult: {
        nw_bss_info b{};
        const int count = nw_wifi_bss_count();
        do {
            if (gScanCursor >= static_cast<unsigned>(count) ||
                nw_wifi_bss_get(static_cast<int>(gScanCursor), &b)) {
                gScanCursor = 0;
                return EIO;
            }
            gScanCursor++;
        } while (sheng_wifi_held_stale(b.age_ms));
        fill_result(out.res, b, rq.req_len);
        return copy_out(rq, &out.res, sizeof out.res);
    }
    case kCurrentNetwork: {
        if (st.state < NW_STA_ASSOC) return ENOENT;
        nw_bss_info b{};
        const int count = nw_wifi_bss_count();
        for (int i = 0; i < count; ++i) {
            if (!nw_wifi_bss_get(i, &b) && !memcmp(b.bssid, st.bssid, 6)) {
                fill_result(out.res, b, rq.req_len);
                out.res.rssi = static_cast<int16_t>(st.signal_dbm);
                out.res.snr = static_cast<int16_t>(st.signal_dbm > -95 && st.signal_dbm < 0 ? st.signal_dbm + 95 : 0);
                return copy_out(rq, &out.res, sizeof out.res);
            }
        }
        return ENOENT;
    }
    case kChannelsInfo: {
        const uint32_t hdr[4] = {1, 0, 0, 0};
        return copy_out(rq, hdr, sizeof hdr);
    }
    case kDeviceTypeInDhcpAllow: {
        if (rq.req_len == 0 || !rq.req_data) { rq.req_val = 0; return 0; }
        const uint32_t allow = 0;
        return copy_out(rq, &allow, sizeof allow);
    }
    case kConnectionId: {
        const uint32_t id = st.state == NW_STA_UP ? gConnectionId : 0;
        if (rq.req_len == 0 || !rq.req_data) { rq.req_val = static_cast<int32_t>(id); return 0; }
        return copy_out(rq, &id, sizeof id);
    }
    default:
        return EOPNOTSUPP;
    }
}

static const ifnet_t kKernelRequest = reinterpret_cast<ifnet_t>(static_cast<uintptr_t>(1));

errno_t if_ioctl(ifnet_t ifp, unsigned long cmd, void *data) {
    switch (cmd) {
    case SIOCGA80211:
    case SIOCSA80211: {
        auto *rq = static_cast<apple80211req *>(data);
        if (ifp != kKernelRequest) rq->req_kernel = 0;
        char reqIf[16] = {};
        if (rq->req_if_name[0] != '\0') {
            size_t n = 0;
            while (n < sizeof(reqIf) - 1 && rq->req_if_name[n] != '\0') {
                reqIf[n] = rq->req_if_name[n];
                ++n;
            }
            reqIf[n] = '\0';
            memcpy(gLastReqIfName, reqIf, sizeof(gLastReqIfName));
        }
        const uint32_t len = rq->req_len;
        const int32_t val = rq->req_val;
        const bool isSet = (cmd == SIOCSA80211);
        const int e = apple80211(isSet, *rq);
        static unsigned shown = 0;
        const int type = rq->req_type;
        const bool isUnexpectedErr = (e != 0 && e != EOPNOTSUPP && e != ENOENT && e != EIO);
        if (shown < 10 || isUnexpectedErr) {
            ++shown;
            if (shown <= 10 || isUnexpectedErr) {
                char caller[32];
                caller_name(caller);
                logf("WifiNet: req %u: %s proc=\"%s\" if=\"%s\" type %d %s len %u val %d -> %d (len %u val %d)",
                     shown, ifp == kKernelRequest ? "uc" : "ioctl", caller, reqIf, type,
                     isSet ? "set" : "get", len, val, e, rq->req_len, rq->req_val);
            }
        }
        return e;
    }
    case SIOCGIFMEDIA: {
        auto *m = static_cast<struct ifmediareq *>(data);
        nw_wifi_status st{};
        visible_status(st);
        m->ifm_current = IFM_IEEE80211 | IFM_AUTO;
        m->ifm_mask = 0;
        m->ifm_status = IFM_AVALID | (st.state == NW_STA_UP ? IFM_ACTIVE : 0);
        m->ifm_active = IFM_IEEE80211 | IFM_AUTO;
        m->ifm_count = 1;
        return 0;
    }
    case SIOCSIFFLAGS:
    case SIOCSIFMTU:
    case SIOCADDMULTI:
    case SIOCDELMULTI:
    case SIOCSIFADDR:
    case SIOCSIFMEDIA:
        return 0;
    default:
        return EOPNOTSUPP;
    }
}

void trafficLog(void *, wait_result_t) {
    for (;;) {
        IOSleep(1000);
        nw_wifi_status st{};
        nw_wifi_status_get(&st);
        age_rx_spares();
        if (!gIf) {
            gIf = nabu_ethernet_ifnet();
            if (!gIf) continue;
        }
        if (st.state != NW_STA_UP) continue;
        if (st.tx_rate_100kbps) {
            nabu_ethernet_wifi_speed(static_cast<uint64_t>(st.tx_rate_100kbps) * 100000ULL);
        }
    }
}

}  // namespace

extern "C" void nabu_wifi_net_start(const uint8_t mac[6]) {
    if (gGrp) return;
    memcpy(gMac, mac, 6);
    gGrp = lck_grp_alloc_init("nabu-wifi-net", LCK_GRP_ATTR_NULL);

    int (*const request)(unsigned long, void *) = [](unsigned long cmd, void *data) -> int {
        return if_ioctl(nullptr, cmd, data);
    };
    int (*const kernelRequest)(unsigned long, void *, void *, uint32_t) =
        [](unsigned long cmd, void *req, void *buffer, uint32_t capacity) -> int {
            if (cmd != SIOCGA80211 && cmd != SIOCSA80211) return EOPNOTSUPP;
            apple80211req rq;
            memcpy(&rq, req, sizeof rq);
            rq.req_kernel = 1;
            rq.req_data = reinterpret_cast<user_addr_t>(buffer);
            if (rq.req_len > capacity) rq.req_len = capacity;
            if (!rq.req_len) rq.req_data = 0;
            const int e = if_ioctl(kKernelRequest, cmd, &rq);
            static_cast<apple80211req *>(req)->req_val = rq.req_val;
            static_cast<apple80211req *>(req)->req_len = rq.req_len;
            return e;
        };

    bool attached = false;
    for (unsigned waited = 0;
         !(attached = nabu_ethernet_wifi_attach(ethernet_output, request, kernelRequest)) && waited < 30000;
         waited += 100) {
        IOSleep(100);
    }
    if (!attached) {
        logf("WifiNet: no NabuEthernet controller (ethernet=1) to attach en0");
        return;
    }
    gIf = nabu_ethernet_ifnet();
    nw_wifi_set_events(&gEvents);
    thread_t t = nullptr;
    if (kernel_thread_start(trafficLog, nullptr, &t) == KERN_SUCCESS) {
        thread_deallocate(t);
    }
    logf("WifiNet: attached to en0 (NabuEthernet) mac=%02x:%02x:%02x:%02x:%02x:%02x ifnet=%s",
         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], gIf ? "ready" : "pending");
}
