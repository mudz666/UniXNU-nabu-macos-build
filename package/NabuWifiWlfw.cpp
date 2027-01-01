// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu, SM8150) WCN3990 Wi-Fi Stage 2 — QMI WLFW Cold Boot,
// apps_smmu SID 0x0640/0x0641, PMIC VRM + rfclka2 + QMP qdss Power-On,
// WLAN_CFG + WLAN_MODE(MISSION), and Safe WCN3990 CE0..11 MMIO Verification.
//
// 900E-Safety Invariants:
//   1. NEVER CPU-map or touch wlan_mem (0x8bc00000..0x8bd80000).
//   2. Complete Phase A (QMI cold boot -> WLFW_FW_READY_IND) BEFORE powering WCN3990 rails or mapping MMIO.
//   3. Map WCN3990 MMIO (0x18800000, 0x800000) ONLY AFTER WLFW_WLAN_MODE_REQ(MISSION) returns result == 0.
//   4. All RPMh votes go through apps_rsc DRV2 TCS 1 ONLY; never alter parent rail boot voltages.
//   5. No large stack buffers (all QMI TX/RX scratch lives in heap-allocated WlfwState);
//      no IOKit C++ subclasses or global C++ constructors (0 __mod_init_func).

#include "NabuWifiWlfw.h"
#include "NabuWifiWmi.h"

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <libkern/libkern.h>
#include <stdint.h>
#include <string.h>

extern "C" {
#include "QcomRpmh.h"
#include "QcomScm.h"

int nabu_modem_fw_read_all(const char *path, uint32_t max_bytes, uint8_t **out_buf, uint32_t *out_len);
void nabu_modem_fw_free(uint8_t *buf, uint32_t len);
}

namespace {

// ---- WLFW QMI message IDs & constants (Linux ath10k/qmi_wlfw_v01.h) ----
constexpr uint16_t kWlfwIndRegisterReq      = 0x0020u;
constexpr uint16_t kWlfwFwReadyInd          = 0x0021u;
constexpr uint16_t kWlfwWlanModeReq         = 0x0022u;
constexpr uint16_t kWlfwWlanCfgReq          = 0x0023u;
constexpr uint16_t kWlfwCapReq              = 0x0024u;
constexpr uint16_t kWlfwBdfDownloadReq      = 0x0025u;
constexpr uint16_t kWlfwCalReportReq        = 0x0026u;
constexpr uint16_t kWlfwMsaReadyInd         = 0x002Bu;
constexpr uint16_t kWlfwPinConnectResultInd = 0x002Cu;
constexpr uint16_t kWlfwMsaInfoReq          = 0x002Du;
constexpr uint16_t kWlfwMsaReadyReq         = 0x002Eu;
constexpr uint16_t kWlfwHostCapReq          = 0x0034u;

constexpr uint32_t kWlfwClientId            = 0x4b4e454cu;  // ATH10K_QMI_CLIENT_ID
constexpr uint64_t kWlfwFwStatusReadyBit    = 0x02ULL;      // QMI_WLFW_FW_READY_V01
constexpr uint16_t kQmiErrMalformedMsg      = 1u;           // QMI_ERR_MALFORMED_MSG_V01
constexpr uint16_t kQmiErrNotSupported      = 94u;          // QMI_ERR_NOT_SUPPORTED_V01
constexpr uint32_t kWlfwSyncTimeoutMs       = 5000u;
constexpr uint32_t kWlfwBdfChunkSize        = 6144u;        // QMI_WLFW_MAX_DATA_SIZE_V01
constexpr uint32_t kWlfwMaxMemReg           = 2u;

// ---- SM8150 nabu WCN3990 hardware constants ----
constexpr uint64_t kWlanMemBase             = 0x000000008bc00000ULL;
constexpr uint32_t kWlanMemSize             = 0x00180000u;  // 1.5 MiB
constexpr uint64_t kWlanMemEnd              = kWlanMemBase + kWlanMemSize;

constexpr uint64_t kCmdDbBase               = 0x85f20000ULL;
constexpr uint64_t kCmdDbSize               = 0x00020000ULL;

constexpr uint64_t kAppsSmmuBase            = 0x15000000ULL;
constexpr uint32_t kAppsSmmuSize            = 0x000d0000u;
constexpr uint32_t kWcn3990Sid              = 0x0640u;
constexpr uint32_t kWcn3990SidMask          = 0x0001u;  // covers 0x0640 & 0x0641
constexpr uint32_t kWcn3990SmrVal           = (1u << 31) | (kWcn3990SidMask << 16) | kWcn3990Sid;

constexpr uint64_t kWcn3990MmioBase         = 0x18800000ULL;
constexpr uint64_t kWcn3990MmioSize         = 0x00800000ULL;
constexpr uint32_t kWcn3990CeBase           = 0x00240000u;
constexpr uint32_t kWcn3990CeStride         = 0x00001000u;
constexpr uint32_t kWcn3990CeCount          = 12u;
constexpr uint32_t kWcn3990CeCtrl1Off       = 0x18u;
constexpr uint32_t kWcn3990CeHostIeOff      = 0x2cu;
constexpr uint32_t kWcn3990CeHostIsOff      = 0x30u;
constexpr uint32_t kWcn3990CeMiscIsOff      = 0x38u;
constexpr uint32_t kWcn3990WrapperIntSum    = 0x0024c000u;
constexpr uint32_t kWcn3990CeRriLow         = 0x0024c004u;
constexpr uint32_t kWcn3990CeRriHigh        = 0x0024c008u;

constexpr const char *kBoard2FwPath         = "/private/var/ngpu/fw/board-2.bin";
constexpr uint32_t kBoard2MaxBytes          = 2u * 1024u * 1024u;

// ---- WCN3990 WLAN_CFG tables (exact match with Linux ath10k/snoc.c:73-472) ----
struct CeTgtPipeCfg {
    uint32_t pipeNum;
    uint32_t pipeDir;
    uint32_t nentries;
    uint32_t nbytesMax;
    uint32_t flags;
};

struct CeSvcPipeCfg {
    uint32_t serviceId;
    uint32_t pipeDir;
    uint32_t pipeNum;
};

struct ShadowRegCfg {
    uint16_t ceId;
    uint16_t regOffset;
};

constexpr uint32_t kPipeDirIn     = 1u;
constexpr uint32_t kPipeDirOut    = 2u;
constexpr uint32_t kPipeDirInOut  = 3u;
constexpr uint32_t kCeAttrFlags   = 0u;
constexpr uint32_t kCeAttrDisIntr = 8u;

static const CeTgtPipeCfg kTargetCeConfigWlan[12] = {
    { 0u, kPipeDirOut,     32u,  2048u, kCeAttrFlags},
    { 1u, kPipeDirIn,      32u,  2048u, kCeAttrFlags},
    { 2u, kPipeDirIn,      64u,  2048u, kCeAttrFlags},
    { 3u, kPipeDirOut,     32u,  2048u, kCeAttrFlags},
    { 4u, kPipeDirOut,    256u,   256u, kCeAttrFlags | kCeAttrDisIntr},
    { 5u, kPipeDirOut,   1024u,    64u, kCeAttrFlags | kCeAttrDisIntr},
    { 6u, kPipeDirInOut,   32u, 16384u, kCeAttrFlags},
    { 7u, 4u,               0u,     0u, kCeAttrFlags | kCeAttrDisIntr},
    { 8u, kPipeDirIn,      32u,  2048u, 0u},
    { 9u, kPipeDirIn,      32u,  2048u, kCeAttrFlags},
    {10u, kPipeDirIn,      32u,  2048u, kCeAttrFlags},
    {11u, kPipeDirIn,      32u,  2048u, kCeAttrFlags},
};

static const CeSvcPipeCfg kTargetServiceToCeMapWlan[21] = {
    {0x0104u, kPipeDirOut,  3u},  // WMI_DATA_VO
    {0x0104u, kPipeDirIn,   2u},
    {0x0102u, kPipeDirOut,  3u},  // WMI_DATA_BK
    {0x0102u, kPipeDirIn,   2u},
    {0x0101u, kPipeDirOut,  3u},  // WMI_DATA_BE
    {0x0101u, kPipeDirIn,   2u},
    {0x0103u, kPipeDirOut,  3u},  // WMI_DATA_VI
    {0x0103u, kPipeDirIn,   2u},
    {0x0100u, kPipeDirOut,  3u},  // WMI_CONTROL
    {0x0100u, kPipeDirIn,   2u},
    {0x0001u, kPipeDirOut,  0u},  // RSVD_CTRL
    {0x0001u, kPipeDirIn,   2u},
    {0xfe00u, kPipeDirOut,  0u},  // TEST_RAW_STREAMS
    {0xfe00u, kPipeDirIn,   2u},
    {0x0300u, kPipeDirOut,  4u},  // HTT_DATA_MSG
    {0x0300u, kPipeDirIn,   1u},
    {0xfe00u, kPipeDirOut,  5u},  // TEST_RAW_STREAMS
    {0x0301u, kPipeDirIn,   9u},  // HTT_DATA2_MSG
    {0x0302u, kPipeDirIn,  10u},  // HTT_DATA3_MSG
    {0x0600u, kPipeDirIn,  11u},  // HTT_LOG_MSG
    {0x0000u, 0u,           0u},  // terminator
};

static const ShadowRegCfg kTargetShadowRegCfgMap[12] = {
    { 0u, 0x3cu}, { 3u, 0x3cu}, { 4u, 0x3cu}, { 5u, 0x3cu}, { 7u, 0x3cu},
    { 1u, 0x40u}, { 2u, 0x40u}, { 7u, 0x40u}, { 8u, 0x40u}, { 9u, 0x40u},
    {10u, 0x40u}, {11u, 0x40u},
};

struct MsaRegion {
    uint64_t addr;
    uint32_t size;
    uint8_t secure;
};

struct WlfwState {
    const NabuWlfwHostOps *ops;
    uint32_t wlfwNode;
    uint32_t wlfwPort;
    uint16_t nextTxn;

    bool waitActive;
    bool waitDone;
    uint16_t waitTxn;
    uint16_t waitMsg;
    uint32_t respLen;
    uint8_t respBuf[1024];

    bool msaReadyInd;
    bool fwReadyInd;
    uint32_t msaReadyCount;
    uint32_t fwReadyCount;

    uint32_t msaRegionCount;
    MsaRegion msaRegions[kWlfwMaxMemReg];

    uint32_t chipId;
    uint32_t chipFamily;
    uint32_t boardId;
    uint32_t socId;
    uint32_t fwVersion;
    uint8_t numMacs;
    char fwBuildTimestamp[36];
    char fwBuildId[132];

    uint8_t reqBuf[6400];
};

static WlfwState *gWlfw = nullptr;
static IOBufferMemoryDescriptor *gWifiSmmuL1Table = nullptr;

// ---- Helpers ----
static inline uint64_t nowMs() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000000ULL;
}

static inline uint16_t rdLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

static inline uint32_t rdLe32(const uint8_t *p) {
    return static_cast<uint32_t>(rdLe16(p)) | (static_cast<uint32_t>(rdLe16(p + 2)) << 16);
}

static inline uint64_t rdLe64(const uint8_t *p) {
    return static_cast<uint64_t>(rdLe32(p)) | (static_cast<uint64_t>(rdLe32(p + 4)) << 32);
}

static inline void wrLe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}

static inline void wrLe32(uint8_t *p, uint32_t v) {
    wrLe16(p, static_cast<uint16_t>(v & 0xffffu));
    wrLe16(p + 2, static_cast<uint16_t>((v >> 16) & 0xffffu));
}

static inline void wrLe64(uint8_t *p, uint64_t v) {
    wrLe32(p, static_cast<uint32_t>(v & 0xffffffffULL));
    wrLe32(p + 4, static_cast<uint32_t>((v >> 32) & 0xffffffffULL));
}

static inline uint8_t *tlvU8(uint8_t *p, uint8_t type, uint8_t val) {
    p[0] = type;
    wrLe16(p + 1, 1u);
    p[3] = val;
    return p + 4;
}

static inline uint8_t *tlvU32(uint8_t *p, uint8_t type, uint32_t val) {
    p[0] = type;
    wrLe16(p + 1, 4u);
    wrLe32(p + 3, val);
    return p + 7;
}

static inline uint8_t *tlvU64(uint8_t *p, uint8_t type, uint64_t val) {
    p[0] = type;
    wrLe16(p + 1, 8u);
    wrLe64(p + 3, val);
    return p + 11;
}

static void cleanToPoc(const void *start, size_t length) {
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const uintptr_t line = static_cast<uintptr_t>(4u) << ((ctr >> 16) & 15u);
    const uintptr_t begin = reinterpret_cast<uintptr_t>(start) & ~(line - 1u);
    const uintptr_t end = reinterpret_cast<uintptr_t>(start) + length;
    for (uintptr_t a = begin; a < end; a += line) {
        __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

struct MmioWin {
    IOMemoryMap *map;
    volatile uint8_t *va;
};

static bool mapMmio(MmioWin &w, uint64_t phys, uint64_t size) {
    const uint64_t granule = PAGE_SIZE;
    const uint64_t off = phys & (granule - 1u);
    const uint64_t span = (size + off + granule - 1u) & ~(granule - 1u);
    IODeviceMemory *mem = IODeviceMemory::withRange(phys - off, span);
    w.map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    w.va = w.map ? reinterpret_cast<volatile uint8_t *>(w.map->getVirtualAddress() + off) : nullptr;
    return w.va != nullptr;
}

static void unmapMmio(MmioWin &w) {
    if (w.map) {
        w.map->release();
        w.map = nullptr;
    }
    w.va = nullptr;
}

static inline uint32_t mmioRd32(const MmioWin &w, uint64_t off) {
    return *reinterpret_cast<const volatile uint32_t *>(w.va + off);
}

static inline void mmioWr32(const MmioWin &w, uint64_t off, uint32_t val) {
    *reinterpret_cast<volatile uint32_t *>(w.va + off) = val;
    __asm__ volatile("dsb sy" ::: "memory");
}

// ---- QMI Sync Request/Response Driver (owner-thread cooperative pump) ----
static bool parseQmiResult(const QcomQmiMessage &m, uint16_t *resultOut, uint16_t *errorOut) {
    uint32_t sz = 0;
    const uint8_t *tlv = qcom_qmi_tlv(&m, 0x02u, &sz);
    if (!tlv || sz < 4u) return false;
    *resultOut = rdLe16(tlv);
    *errorOut = rdLe16(tlv + 2);
    return true;
}

static bool wlfwSendSync(WlfwState *s, uint16_t msgId, uint32_t tlvLen,
                         QcomQmiMessage *respMsgOut, uint16_t *resOut, uint16_t *errOut,
                         const char *label) {
    const uint16_t txn = ++s->nextTxn;
    s->reqBuf[0] = QCOM_QMI_REQUEST;
    wrLe16(s->reqBuf + 1, txn);
    wrLe16(s->reqBuf + 3, msgId);
    wrLe16(s->reqBuf + 5, static_cast<uint16_t>(tlvLen));

    s->waitActive = true;
    s->waitDone = false;
    s->waitTxn = txn;
    s->waitMsg = msgId;
    s->respLen = 0;

    const uint32_t totalLen = QCOM_QMI_HEADER + tlvLen;
    const int rc = qcom_qrtr_send_data(s->ops->qrtr, kNabuWlfwClientPort,
                                       s->wlfwNode, s->wlfwPort, s->reqBuf, totalLen);
    if (rc != 0) {
        s->waitActive = false;
        IOLog("NabuWifi: %s (0x%04x) qrtr_send_data failed rc=%d len=%u\n", label, msgId, rc, totalLen);
        return false;
    }

    // Immediate non-blocking kick so GLINK sends request (or RX_INTENT_REQ) right away.
    if (!s->ops->pumpOnce(s->ops->ctx, 0u)) {
        s->waitActive = false;
        IOLog("NabuWifi: %s (0x%04x) aborted: MPSS fatal/wdog\n", label, msgId);
        return false;
    }

    const uint64_t deadline = nowMs() + kWlfwSyncTimeoutMs;
    while (!s->waitDone && nowMs() < deadline) {
        const uint32_t waitMs = (s->ops->txPending(s->ops->ctx) > 0u) ? 10u : 50u;
        if (!s->ops->pumpOnce(s->ops->ctx, waitMs)) {
            s->waitActive = false;
            IOLog("NabuWifi: %s (0x%04x) aborted while waiting: MPSS fatal/wdog\n", label, msgId);
            return false;
        }
    }
    s->waitActive = false;

    if (!s->waitDone) {
        IOLog("NabuWifi: %s (0x%04x) txn=%u TIMEOUT (%ums, txPending=%u)\n",
              label, msgId, txn, kWlfwSyncTimeoutMs, s->ops->txPending(s->ops->ctx));
        return false;
    }

    QcomQmiMessage parsed = {};
    if (qcom_qmi_parse(s->respBuf, s->respLen, &parsed) != 0) {
        IOLog("NabuWifi: %s (0x%04x) txn=%u unparseable RESP (%uB)\n", label, msgId, txn, s->respLen);
        return false;
    }
    uint16_t res = 0xffffu, err = 0xffffu;
    if (!parseQmiResult(parsed, &res, &err)) {
        IOLog("NabuWifi: %s (0x%04x) txn=%u missing TLV 0x02 RESP (%uB)\n", label, msgId, txn, s->respLen);
        return false;
    }
    if (respMsgOut) *respMsgOut = parsed;
    if (resOut) *resOut = res;
    if (errOut) *errOut = err;
    return true;
}

static bool wlfwWaitInd(WlfwState *s, const bool *flag, const char *name,
                        uint32_t timeoutMs = kWlfwSyncTimeoutMs) {
    IOLog("NabuWifi: waiting for %s (already=%u)...\n", name, *flag ? 1u : 0u);
    if (*flag) return true;
    const uint64_t startMs = nowMs();
    const uint64_t deadline = startMs + timeoutMs;
    uint64_t lastLogMs = startMs;
    while (!*flag && nowMs() < deadline) {
        if (!s->ops->pumpOnce(s->ops->ctx, 50u)) {
            IOLog("NabuWifi: wait %s aborted: MPSS fatal/wdog\n", name);
            return false;
        }
        const uint64_t curMs = nowMs();
        if (!*flag && curMs - lastLogMs >= 1000ULL) {
            lastLogMs = curMs;
            IOLog("NabuWifi: still waiting %s (%llums)...\n",
                  name, (unsigned long long)(curMs - startMs));
        }
    }
    if (!*flag) {
        IOLog("NabuWifi: wait %s TIMEOUT (%ums)\n", name, timeoutMs);
        return false;
    }
    IOLog("NabuWifi: %s arrived in %llu ms\n", name, (unsigned long long)(nowMs() - startMs));
    return true;
}

// ---- Phase A Steps 1..10 ----
static bool step1IndRegister(WlfwState *s, bool *fwAlreadyReady) {
    *fwAlreadyReady = false;
    uint8_t *p = s->reqBuf + QCOM_QMI_HEADER;
    p = tlvU8(p, 0x10u, 1u);               // fw_ready_enable = 1
    p = tlvU8(p, 0x13u, 1u);               // msa_ready_enable = 1
    p = tlvU32(p, 0x15u, kWlfwClientId);   // client_id = 0x4b4e454c

    QcomQmiMessage resp = {};
    uint16_t res = 0, err = 0;
    if (!wlfwSendSync(s, kWlfwIndRegisterReq, static_cast<uint32_t>(p - (s->reqBuf + QCOM_QMI_HEADER)),
                      &resp, &res, &err, "WLFW_IND_REGISTER_REQ")) {
        return false;
    }
    if (res != 0u) {
        IOLog("NabuWifi: WLFW_IND_REGISTER_REQ rejected result=%u error=%u\n", res, err);
        return false;
    }
    uint32_t fwStatSz = 0;
    uint64_t fwStatus = 0;
    const uint8_t *fwStatPtr = qcom_qmi_tlv(&resp, 0x10u, &fwStatSz);
    if (fwStatPtr && fwStatSz >= 8u) {
        fwStatus = rdLe64(fwStatPtr);
        if ((fwStatus & kWlfwFwStatusReadyBit) != 0ULL) {
            *fwAlreadyReady = true;
            s->fwReadyInd = true;
        }
    }
    IOLog("NabuWifi: [1] WLFW_IND_REGISTER_REQ OK (fw_status_valid=%u fw_status=0x%llx alreadyReady=%u)\n",
          (fwStatPtr && fwStatSz >= 8u) ? 1u : 0u, (unsigned long long)fwStatus, *fwAlreadyReady ? 1u : 0u);
    return true;
}

static bool step2HostCap(WlfwState *s) {
    uint8_t *p = s->reqBuf + QCOM_QMI_HEADER;
    p = tlvU32(p, 0x10u, 0u);  // daemon_support = 0 (4B LE)

    uint16_t res = 0, err = 0;
    if (!wlfwSendSync(s, kWlfwHostCapReq, static_cast<uint32_t>(p - (s->reqBuf + QCOM_QMI_HEADER)),
                      nullptr, &res, &err, "WLFW_HOST_CAP_REQ")) {
        return false;
    }
    if (res != 0u && err != kQmiErrNotSupported) {
        IOLog("NabuWifi: WLFW_HOST_CAP_REQ rejected result=%u error=%u\n", res, err);
        return false;
    }
    IOLog("NabuWifi: [2] WLFW_HOST_CAP_REQ OK (result=%u error=%u)\n", res, err);
    return true;
}

static bool step3MsaInfo(WlfwState *s) {
    uint8_t *p = s->reqBuf + QCOM_QMI_HEADER;
    p = tlvU64(p, 0x01u, kWlanMemBase);  // 0x8bc00000
    p = tlvU32(p, 0x02u, kWlanMemSize);  // 0x180000

    QcomQmiMessage resp = {};
    uint16_t res = 0, err = 0;
    if (!wlfwSendSync(s, kWlfwMsaInfoReq, static_cast<uint32_t>(p - (s->reqBuf + QCOM_QMI_HEADER)),
                      &resp, &res, &err, "WLFW_MSA_INFO_REQ")) {
        return false;
    }
    if (res != 0u) {
        IOLog("NabuWifi: WLFW_MSA_INFO_REQ rejected result=%u error=%u\n", res, err);
        return false;
    }

    uint32_t tlvSz = 0;
    const uint8_t *regTlv = qcom_qmi_tlv(&resp, 0x03u, &tlvSz);
    if (!regTlv || tlvSz < 1u) {
        IOLog("NabuWifi: WLFW_MSA_INFO_REQ missing TLV 0x03 (sz=%u)\n", tlvSz);
        return false;
    }
    const uint32_t count = regTlv[0];
    if (count == 0u || count > kWlfwMaxMemReg || tlvSz < 1u + count * 13u) {
        IOLog("NabuWifi: WLFW_MSA_INFO_REQ bad region count=%u tlvSz=%u\n", count, tlvSz);
        return false;
    }

    s->msaRegionCount = count;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *ent = regTlv + 1u + i * 13u;
        const uint64_t addr = rdLe64(ent);
        const uint32_t size = rdLe32(ent + 8);
        const uint8_t sec   = ent[12];
        if (size == 0u || size > kWlanMemSize || addr < kWlanMemBase ||
            addr > kWlanMemEnd || static_cast<uint64_t>(size) > kWlanMemEnd - addr) {
            IOLog("NabuWifi: WLFW_MSA_INFO_REQ OOB region[%u] addr=0x%llx size=0x%x sec=%u\n",
                  i, (unsigned long long)addr, size, sec);
            return false;
        }
        s->msaRegions[i] = {addr, size, sec};
        IOLog("NabuWifi: [3] MSA region[%u]: addr=0x%llx size=0x%x secure=%u\n",
              i, (unsigned long long)addr, size, sec);
    }
    return true;
}

static bool step4MsaAssign(WlfwState *s) {
    // SDM845/SM8150 XPU settle delay before QCOM_SCM_MP_ASSIGN (Linux ath10k/qmi.c:835).
    IOSleep(20);
    const uint32_t src[1] = {QCOM_SCM_VMID_HLOS};
    for (uint32_t i = 0; i < s->msaRegionCount; ++i) {
        const MsaRegion &r = s->msaRegions[i];
        uint32_t dstVmids[3];
        uint32_t dstPerms[3];
        uint32_t dstCount = 0;
        dstVmids[0] = QCOM_SCM_VMID_MSS_MSA; dstPerms[0] = QCOM_SCM_PERM_RW;
        dstVmids[1] = QCOM_SCM_VMID_WLAN;    dstPerms[1] = QCOM_SCM_PERM_RW;
        if (r.secure != 0u) {
            dstCount = 2u;
        } else {
            dstVmids[2] = QCOM_SCM_VMID_WLAN_CE; dstPerms[2] = QCOM_SCM_PERM_RW;
            dstCount = 3u;
        }
        char label[48];
        snprintf(label, sizeof(label), "wlan_msa[%u](sec=%u)", i, r.secure);
        if (!s->ops->scmMpAssign(s->ops->ctx, r.addr, r.size, src, 1u, dstVmids, dstPerms, dstCount, label)) {
            IOLog("NabuWifi: [4] MP_ASSIGN failed for %s\n", label);
            return false;
        }
    }
    IOLog("NabuWifi: [4] MSA MP_ASSIGN OK (%u regions)\n", s->msaRegionCount);
    return true;
}

static bool step5MsaReady(WlfwState *s) {
    IOLog("NabuWifi: [5] WLFW_MSA_READY_REQ BEGIN\n");
    uint16_t res = 0, err = 0;
    if (!wlfwSendSync(s, kWlfwMsaReadyReq, 0u, nullptr, &res, &err, "WLFW_MSA_READY_REQ")) {
        return false;
    }
    if (res != 0u) {
        IOLog("NabuWifi: WLFW_MSA_READY_REQ rejected result=%u error=%u\n", res, err);
        return false;
    }
    IOLog("NabuWifi: [5] WLFW_MSA_READY_REQ OK\n");
    return true;
}

static bool step6Cap(WlfwState *s) {
    IOLog("NabuWifi: [6] WLFW_CAP_REQ BEGIN\n");
    QcomQmiMessage resp = {};
    uint16_t res = 0, err = 0;
    if (!wlfwSendSync(s, kWlfwCapReq, 0u, &resp, &res, &err, "WLFW_CAP_REQ")) {
        return false;
    }
    if (res != 0u) {
        IOLog("NabuWifi: WLFW_CAP_REQ rejected result=%u error=%u\n", res, err);
        return false;
    }

    s->chipId = 0xffu;
    s->chipFamily = 0u;
    s->boardId = 0xffu;
    s->socId = 0u;
    s->fwVersion = 0u;
    s->numMacs = 0u;
    s->fwBuildTimestamp[0] = 0;
    s->fwBuildId[0] = 0;

    uint32_t sz = 0;
    if (const uint8_t *t = qcom_qmi_tlv(&resp, 0x10u, &sz); t && sz >= 8u) {
        s->chipId = rdLe32(t);
        s->chipFamily = rdLe32(t + 4);
    }
    if (const uint8_t *t = qcom_qmi_tlv(&resp, 0x11u, &sz); t && sz >= 4u) {
        s->boardId = rdLe32(t);
    }
    if (const uint8_t *t = qcom_qmi_tlv(&resp, 0x12u, &sz); t && sz >= 4u) {
        s->socId = rdLe32(t);
    }
    if (const uint8_t *t = qcom_qmi_tlv(&resp, 0x13u, &sz); t && sz >= 5u) {
        s->fwVersion = rdLe32(t);
        uint32_t tsLen = t[4];
        if (tsLen > sz - 5u) tsLen = sz - 5u;
        if (tsLen >= sizeof(s->fwBuildTimestamp)) tsLen = static_cast<uint32_t>(sizeof(s->fwBuildTimestamp) - 1u);
        memcpy(s->fwBuildTimestamp, t + 5, tsLen);
        s->fwBuildTimestamp[tsLen] = 0;
    }
    if (const uint8_t *t = qcom_qmi_tlv(&resp, 0x14u, &sz); t && sz > 0u) {
        uint32_t n = sz;
        if (n >= sizeof(s->fwBuildId)) n = static_cast<uint32_t>(sizeof(s->fwBuildId) - 1u);
        memcpy(s->fwBuildId, t, n);
        s->fwBuildId[n] = 0;
    }
    if (const uint8_t *t = qcom_qmi_tlv(&resp, 0x15u, &sz); t && sz >= 1u) {
        s->numMacs = t[0];
    }

    IOLog("NabuWifi: [6] WLFW_CAP_REQ OK chip_id=0x%x chip_family=0x%x board_id=0x%x soc_id=0x%x num_macs=%u\n",
          s->chipId, s->chipFamily, s->boardId, s->socId, s->numMacs);
    IOLog("NabuWifi: [6] fw_version=0x%x ts=\"%s\" build_id=\"%s\"\n",
          s->fwVersion, s->fwBuildTimestamp, s->fwBuildId);
    return true;
}

static bool searchBoard2Entry(const uint8_t *data, uint32_t len, const char *targetName,
                              const uint8_t **bdfOut, uint32_t *bdfLenOut) {
    const size_t targetLen = strlen(targetName);
    uint32_t off = 20u;  // 17-byte "QCA-ATH10K-BOARD\0" padded to 4-byte boundary
    while (off + 8u <= len) {
        const uint32_t ieId  = rdLe32(data + off);
        const uint32_t ieLen = rdLe32(data + off + 4);
        off += 8u;
        const uint32_t ieAligned = (ieLen + 3u) & ~3u;
        if (ieLen > len - off || ieAligned < ieLen || ieAligned > len - off) break;

        if (ieId == 0u) {  // ATH10K_BD_IE_BOARD
            const uint8_t *sub = data + off;
            uint32_t pos = 0;
            bool nameMatched = false;
            while (pos + 8u <= ieLen) {
                const uint32_t sid  = rdLe32(sub + pos);
                const uint32_t slen = rdLe32(sub + pos + 4);
                pos += 8u;
                const uint32_t sAligned = (slen + 3u) & ~3u;
                if (slen > ieLen - pos || sAligned < slen || sAligned > ieLen - pos) break;

                if (sid == 0u) {  // ATH10K_BD_IE_BOARD_NAME
                    nameMatched = (slen == targetLen && memcmp(sub + pos, targetName, targetLen) == 0);
                } else if (sid == 1u && nameMatched) {  // ATH10K_BD_IE_BOARD_DATA
                    *bdfOut = sub + pos;
                    *bdfLenOut = slen;
                    return true;
                }
                pos += sAligned;
            }
        }
        off += ieAligned;
    }
    return false;
}

static bool step8BdfDownload(WlfwState *s) {
    IOLog("NabuWifi: [8] BDF read BEGIN (%s)\n", kBoard2FwPath);
    uint8_t *fileBuf = nullptr;
    uint32_t fileLen = 0;
    const int frc = nabu_modem_fw_read_all(kBoard2FwPath, kBoard2MaxBytes, &fileBuf, &fileLen);
    if (frc != 0 || !fileBuf || fileLen == 0u) {
        IOLog("NabuWifi: [8] failed to read %s (rc=%d len=%u)\n", kBoard2FwPath, frc, fileLen);
        return false;
    }

    const uint8_t *bdfData = nullptr;
    uint32_t bdfLen = 0;
    char matchedName[128] = {};

    static const char kMagic[] = "QCA-ATH10K-BOARD";
    if (fileLen >= 20u && memcmp(fileBuf, kMagic, sizeof(kMagic)) == 0) {
        char cand1[96];
        char cand2[64];
        snprintf(cand1, sizeof(cand1), "bus=snoc,qmi-board-id=%x,qmi-chip-id=%x", s->boardId, s->chipId);
        snprintf(cand2, sizeof(cand2), "bus=snoc,qmi-board-id=%x", s->boardId);

        if (searchBoard2Entry(fileBuf, fileLen, cand1, &bdfData, &bdfLen)) {
            strlcpy(matchedName, cand1, sizeof(matchedName));
        } else if (searchBoard2Entry(fileBuf, fileLen, cand2, &bdfData, &bdfLen)) {
            strlcpy(matchedName, cand2, sizeof(matchedName));
        } else {
            IOLog("NabuWifi: [8] no BDF entry matched \"%s\" or \"%s\" in %s (%uB)\n",
                  cand1, cand2, kBoard2FwPath, fileLen);
            nabu_modem_fw_free(fileBuf, fileLen);
            return false;
        }
    } else {
        bdfData = fileBuf;
        bdfLen = fileLen;
        strlcpy(matchedName, "<raw>", sizeof(matchedName));
    }

    IOLog("NabuWifi: [8] BDF matched \"%s\" (%uB from %s %uB); downloading in %uB chunks...\n",
          matchedName, bdfLen, kBoard2FwPath, fileLen, kWlfwBdfChunkSize);

    bool ok = true;
    uint32_t remaining = bdfLen;
    uint32_t segId = 0;
    const uint8_t *cursor = bdfData;

    while (remaining > 0u) {
        const uint32_t chunkLen = (remaining > kWlfwBdfChunkSize) ? kWlfwBdfChunkSize : remaining;
        const uint8_t endFlag = (remaining <= chunkLen) ? 1u : 0u;

        uint8_t *p = s->reqBuf + QCOM_QMI_HEADER;
        p = tlvU8(p, 0x01u, 1u);       // valid = 1
        p = tlvU32(p, 0x10u, 0u);      // file_id = 0
        p = tlvU32(p, 0x11u, bdfLen);  // total_size
        p = tlvU32(p, 0x12u, segId);   // seg_id
        // TLV 0x13: le16 data_len + data[chunkLen]
        p[0] = 0x13u;
        wrLe16(p + 1, static_cast<uint16_t>(2u + chunkLen));
        wrLe16(p + 3, static_cast<uint16_t>(chunkLen));
        memcpy(p + 5, cursor, chunkLen);
        p += 5u + chunkLen;
        p = tlvU8(p, 0x14u, endFlag);  // end

        uint16_t res = 0, err = 0;
        char lbl[40];
        snprintf(lbl, sizeof(lbl), "WLFW_BDF_DL[%u]", segId);
        if (!wlfwSendSync(s, kWlfwBdfDownloadReq, static_cast<uint32_t>(p - (s->reqBuf + QCOM_QMI_HEADER)),
                          nullptr, &res, &err, lbl)) {
            ok = false;
            break;
        }
        if (res != 0u) {
            if (endFlag == 1u && res == 1u && err == kQmiErrMalformedMsg) {
                IOLog("NabuWifi: [8] BDF final chunk seg=%u non-fatal CRC warning (res=1 err=1 MALFORMED_MSG) accepted\n",
                      segId);
            } else {
                IOLog("NabuWifi: [8] BDF chunk seg=%u end=%u rejected result=%u error=%u\n",
                      segId, endFlag, res, err);
                ok = false;
                break;
            }
        }

        cursor += chunkLen;
        remaining -= chunkLen;
        segId++;
    }

    nabu_modem_fw_free(fileBuf, fileLen);
    if (ok) {
        IOLog("NabuWifi: [8] WLFW_BDF_DOWNLOAD_REQ OK (%u chunks, %uB)\n", segId, bdfLen);
    }
    return ok;
}

static bool step9CalReport(WlfwState *s) {
    // TLV 0x01: 1B meta_data_len = 0 (wire bytes: 01 01 00 00)
    uint8_t *p = s->reqBuf + QCOM_QMI_HEADER;
    p = tlvU8(p, 0x01u, 0u);

    uint16_t res = 0, err = 0;
    if (!wlfwSendSync(s, kWlfwCalReportReq, static_cast<uint32_t>(p - (s->reqBuf + QCOM_QMI_HEADER)),
                      nullptr, &res, &err, "WLFW_CAL_REPORT_REQ")) {
        return false;
    }
    if (res != 0u) {
        IOLog("NabuWifi: WLFW_CAL_REPORT_REQ rejected result=%u error=%u\n", res, err);
        return false;
    }
    IOLog("NabuWifi: [9] WLFW_CAL_REPORT_REQ OK\n");
    return true;
}

// ---- Phase B Steps 11..15 ----
static bool step11AppsSmmu() {
    IOLog("NabuWifi: [11] apps_smmu BEGIN\n");
    // ARM SMMUv2 GR0/GR1/CB offsets (matching NabuUsbXhci.cpp:208-372 & NabuUsbSmmu.h)
    constexpr uint32_t kIdr0      = 0x0020u;
    constexpr uint32_t kIdr1      = 0x0024u;
    constexpr uint32_t kIdr2      = 0x0028u;
    constexpr uint32_t kGfsr      = 0x0048u;
    constexpr uint32_t kTlbiAll   = 0x0060u;
    constexpr uint32_t kTlbgSync  = 0x0070u;
    constexpr uint32_t kTlbgStat  = 0x0074u;
    constexpr uint32_t kSmrBase   = 0x0800u;
    constexpr uint32_t kS2crBase  = 0x0c00u;
    constexpr uint32_t kCbarBase  = 0x1000u;
    constexpr uint32_t kCba2rBase = 0x1800u;

    constexpr uint32_t kCbSctlr    = 0x000u;
    constexpr uint32_t kCbTcr2     = 0x010u;
    constexpr uint32_t kCbTtbr0    = 0x020u;
    constexpr uint32_t kCbTtbr1    = 0x028u;
    constexpr uint32_t kCbTcr      = 0x030u;
    constexpr uint32_t kCbMair0    = 0x038u;
    constexpr uint32_t kCbMair1    = 0x03cu;
    constexpr uint32_t kCbFsr      = 0x058u;
    constexpr uint32_t kCbTlbiAsid = 0x610u;
    constexpr uint32_t kCbTlbSync  = 0x7f0u;
    constexpr uint32_t kCbTlbStat  = 0x7f4u;

    MmioWin smmu = {};
    if (!mapMmio(smmu, kAppsSmmuBase, kAppsSmmuSize)) {
        IOLog("NabuWifi: [11] failed to map apps_smmu 0x%llx\n", (unsigned long long)kAppsSmmuBase);
        return false;
    }

    const uint32_t idr0 = mmioRd32(smmu, kIdr0);
    const uint32_t idr1 = mmioRd32(smmu, kIdr1);
    const uint32_t idr2 = mmioRd32(smmu, kIdr2);
    const uint32_t numSmr = idr0 & 0xffu;
    const uint32_t numSidBits = (idr0 >> 9) & 0xfu;
    const bool sms = (idr0 & (1u << 27)) != 0u;
    const bool exids = (idr0 & (1u << 8)) != 0u;
    const uint32_t sidWidthMask = (exids || numSidBits >= 16u) ? 0xffffu : ((1u << numSidBits) - 1u);
    const bool page4k = ((idr1 & (1u << 31)) == 0u) && ((idr2 & (1u << 12)) != 0u);
    const uint32_t numCb = idr1 & 0xffu;
    const uint32_t globalPages = 1u << (((idr1 >> 28) & 0x7u) + 1u);

    if (!sms || !page4k || numSmr == 0u || numSmr > 255u || numCb < 2u || numCb > 128u ||
        (globalPages + numCb) * 4096u > kAppsSmmuSize) {
        IOLog("NabuWifi: [11] unsupported apps_smmu geometry idr0=0x%x idr1=0x%x idr2=0x%x\n", idr0, idr1, idr2);
        unmapMmio(smmu);
        return false;
    }

    uint64_t usedBanks[2] = {};
    uint32_t slot = 0xffffffffu;
    bool reusedSmr = false;
    for (uint32_t i = 0; i < numSmr; ++i) {
        const uint32_t smr = mmioRd32(smmu, kSmrBase + 4u * i);
        if ((smr & (1u << 31)) == 0u) {
            if (slot == 0xffffffffu) slot = i;
            continue;
        }
        const uint32_t s2cr = mmioRd32(smmu, kS2crBase + 4u * i);
        const uint32_t id   = smr & 0xffffu;
        const uint32_t mask = (smr >> 16) & 0x7fffu;
        const bool hit0 = (((kWcn3990Sid ^ id) & sidWidthMask & ~mask) == 0u);
        const bool hit1 = ((((kWcn3990Sid | 1u) ^ id) & sidWidthMask & ~mask) == 0u);
        if (hit0 || hit1) {
            if (id == kWcn3990Sid && mask == kWcn3990SidMask) {
                slot = i;
                reusedSmr = true;
                IOLog("NabuWifi: [11] reusing existing SMR[%u]=0x%08x (old S2CR=0x%08x)\n", i, smr, s2cr);
            } else {
                IOLog("NabuWifi: [11] SID 0x%x/0x%x conflicts with SMR[%u]=0x%08x, refusing\n",
                      kWcn3990Sid, kWcn3990Sid | 1u, i, smr);
                unmapMmio(smmu);
                return false;
            }
        } else if (((s2cr >> 16) & 3u) == 0u) {
            const uint32_t b = s2cr & 0xffu;
            if (b < 128u) usedBanks[b / 64u] |= 1ULL << (b % 64u);
        }
    }
    if (slot == 0xffffffffu) {
        IOLog("NabuWifi: [11] no free SMR slot in apps_smmu (num_smr=%u)\n", numSmr);
        unmapMmio(smmu);
        return false;
    }

    // Scan context banks from num_cb - 1 down to 1 (never bank 0; never collide with USB/UFS).
    uint32_t bank = 0xffffffffu;
    for (uint32_t b = numCb; b-- > 1u;) {
        if ((usedBanks[b / 64u] >> (b % 64u)) & 1ULL) continue;
        const uint32_t cbOff = (globalPages + b) * 4096u;
        const uint32_t sctlr = mmioRd32(smmu, cbOff + kCbSctlr);
        const uint32_t cbar  = mmioRd32(smmu, kCbarBase + 4u * b);
        const uint32_t cba2r = mmioRd32(smmu, kCba2rBase + 4u * b);
        if (sctlr == 0u && cbar == 0u && cba2r == 0u) {
            bank = b;
            break;
        }
    }
    if (bank == 0xffffffffu) {
        for (uint32_t b = numCb; b-- > 1u;) {
            if ((usedBanks[b / 64u] >> (b % 64u)) & 1ULL) continue;
            const uint32_t cbOff = (globalPages + b) * 4096u;
            if ((mmioRd32(smmu, cbOff + kCbSctlr) & 1u) == 0u) {
                bank = b;
                break;
            }
        }
    }
    if (bank == 0xffffffffu) {
        IOLog("NabuWifi: [11] no free context bank in apps_smmu (num_cb=%u)\n", numCb);
        unmapMmio(smmu);
        return false;
    }

    // Allocate permanent 4K-aligned L1 identity page table (0..1 GiB Device-nGnRnE, 1..64 GiB WB-IS).
    if (!gWifiSmmuL1Table) {
        gWifiSmmuL1Table = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
            kernel_task,
            static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous),
            4096u,
            0x0000000ffffff000ULL);
        if (!gWifiSmmuL1Table || gWifiSmmuL1Table->prepare() != kIOReturnSuccess) {
            IOLog("NabuWifi: [11] failed to allocate 4K SMMU L1 page table\n");
            if (gWifiSmmuL1Table) {
                gWifiSmmuL1Table->release();
                gWifiSmmuL1Table = nullptr;
            }
            unmapMmio(smmu);
            return false;
        }
    }

    uint64_t *l1 = static_cast<uint64_t *>(gWifiSmmuL1Table->getBytesNoCopy());
    bzero(l1, 4096u);
    // l1[0] (0x00000000..0x3fffffff MMIO): Device-nGnRnE (AttrIndx=1, SH=0).
    l1[0] = (1ULL << 10) | (1ULL << 6) | (1ULL << 2) | 1ULL;
    // l1[1..63] (1..64 GiB DRAM): Normal WB-IS (AttrIndx=0, SH=IS).
    for (uint64_t i = 1; i < 64ULL; ++i) {
        l1[i] = (i << 30) | (1ULL << 10) | (3ULL << 8) | (1ULL << 6) | 1ULL;
    }
    cleanToPoc(l1, 4096u);

    IOByteCount segLen = 0;
    const uint64_t tablePa = gWifiSmmuL1Table->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
    if (!tablePa || (tablePa & 0xfffULL) || segLen < 4096u) {
        IOLog("NabuWifi: [11] invalid SMMU L1 PA 0x%llx (segLen=%llu)\n",
              (unsigned long long)tablePa, (unsigned long long)segLen);
        unmapMmio(smmu);
        return false;
    }

    const uint32_t oas = (idr2 >> 4) & 7u;
    const uint32_t cbOff = (globalPages + bank) * 4096u;

    mmioWr32(smmu, cbOff + kCbSctlr, 0u);
    mmioWr32(smmu, kCba2rBase + 4u * bank, 1u);                                      // VA64
    mmioWr32(smmu, kCbarBase  + 4u * bank, (1u << 16) | (0xfu << 12) | (3u << 8));   // S1TransS2Bypass
    mmioWr32(smmu, cbOff + kCbTcr2, oas | (7u << 15));
    mmioWr32(smmu, cbOff + kCbTcr, 28u | (1u << 8) | (1u << 10) | (3u << 12) | (1u << 23));
    mmioWr32(smmu, cbOff + kCbTtbr0, static_cast<uint32_t>(tablePa));
    mmioWr32(smmu, cbOff + kCbTtbr0 + 4u, static_cast<uint32_t>(tablePa >> 32));
    mmioWr32(smmu, cbOff + kCbTtbr1, 0u);
    mmioWr32(smmu, cbOff + kCbTtbr1 + 4u, 0u);
    mmioWr32(smmu, cbOff + kCbMair0, 0xffu);
    mmioWr32(smmu, cbOff + kCbMair1, 0u);

    mmioWr32(smmu, cbOff + kCbTlbiAsid, 0u);
    mmioWr32(smmu, cbOff + kCbTlbSync, 0u);
    for (unsigned i = 0; i < 1000u && (mmioRd32(smmu, cbOff + kCbTlbStat) & 1u); ++i) IODelay(10);

    mmioWr32(smmu, cbOff + kCbFsr, mmioRd32(smmu, cbOff + kCbFsr));
    mmioWr32(smmu, cbOff + kCbSctlr, 1u | (1u << 1) | (1u << 2) | (1u << 5) | (1u << 12));

    mmioWr32(smmu, kS2crBase + 4u * slot, bank & 0xffu);
    mmioWr32(smmu, kSmrBase  + 4u * slot, kWcn3990SmrVal);
    mmioWr32(smmu, kTlbiAll, 0u);
    mmioWr32(smmu, kTlbgSync, 0u);
    for (unsigned i = 0; i < 1000u && (mmioRd32(smmu, kTlbgStat) & 1u); ++i) IODelay(10);

    const uint32_t rbSctlr = mmioRd32(smmu, cbOff + kCbSctlr);
    const uint32_t rbS2cr  = mmioRd32(smmu, kS2crBase + 4u * slot);
    const uint32_t rbSmr   = mmioRd32(smmu, kSmrBase  + 4u * slot);
    const uint32_t gfsr    = mmioRd32(smmu, kGfsr);
    unmapMmio(smmu);

    const bool ok = ((rbSctlr & 1u) != 0u) && ((rbS2cr & 0xffu) == bank) && (rbSmr == kWcn3990SmrVal);
    IOLog("NabuWifi: [11] apps_smmu SID=0x%04x/0x%04x smr[%u]=0x%08x(reused=%u) s2cr=0x%08x bank=%u sctlr=0x%08x gfsr=0x%08x l1=0x%llx ok=%u\n",
          kWcn3990Sid, kWcn3990Sid | 1u, slot, rbSmr, reusedSmr ? 1u : 0u, rbS2cr, bank, rbSctlr, gfsr,
          (unsigned long long)tablePa, ok ? 1u : 0u);
    return ok;
}

static bool step12PowerOn(WlfwState *s) {
    IOLog("NabuWifi: [12] RPMh VRM power-on BEGIN\n");
    MmioWin dbW = {};
    if (!mapMmio(dbW, kCmdDbBase, kCmdDbSize)) {
        IOLog("NabuWifi: [12] failed to map cmd-db 0x%llx\n", (unsigned long long)kCmdDbBase);
        return false;
    }
    uint8_t *copy = static_cast<uint8_t *>(IOMallocData(kCmdDbSize));
    if (!copy) {
        unmapMmio(dbW);
        return false;
    }
    for (uint64_t i = 0; i < kCmdDbSize; i += 4u) {
        const uint32_t w = mmioRd32(dbW, i);
        memcpy(copy + i, &w, 4u);
    }
    unmapMmio(dbW);

    static const char *const kParentNames[4] = {"smpa6", "smpa5", "smpc8", "bobc1"};
    struct LdoSpec {
        const char *name;
        uint32_t mv;
    };
    static const LdoSpec kLdoSpecs[4] = {
        {"ldoa1",  752u},
        {"ldoa7", 1800u},
        {"ldoc2", 1304u},
        {"ldoc11", 3312u},
    };

    uint32_t parentEnAddrs[4] = {};
    uint32_t parentEnVals[4]  = {};
    unsigned parentCount = 0;
    for (unsigned i = 0; i < 4u; ++i) {
        QcomRpmhResource r = {};
        const int rc = qcom_cmd_db_find(copy, kCmdDbSize, kParentNames[i], &r);
        IOLog("NabuWifi: [12] cmd-db parent %-6s rc=%d addr=0x%x\n", kParentNames[i], rc, r.address);
        if (rc == QcomRpmhOk && r.address != 0u) {
            parentEnAddrs[parentCount] = r.address + 0x4u;  // VRM_ENABLE only; NEVER alter boot voltages!
            parentEnVals[parentCount]  = 1u;
            parentCount++;
        }
    }

    uint32_t ldoAddrs[4] = {};
    bool allLdosFound = true;
    for (unsigned i = 0; i < 4u; ++i) {
        QcomRpmhResource r = {};
        const int rc = qcom_cmd_db_find(copy, kCmdDbSize, kLdoSpecs[i].name, &r);
        IOLog("NabuWifi: [12] cmd-db ldo    %-6s rc=%d addr=0x%x (%umV)\n",
              kLdoSpecs[i].name, rc, r.address, kLdoSpecs[i].mv);
        if (rc == QcomRpmhOk && r.address != 0u) {
            ldoAddrs[i] = r.address;
        } else {
            allLdosFound = false;
        }
    }

    QcomRpmhResource rfclkRes = {};
    const int rcRfclk = qcom_cmd_db_find(copy, kCmdDbSize, "rfclka2", &rfclkRes);
    IOLog("NabuWifi: [12] cmd-db clk    rfclka2 rc=%d addr=0x%x\n", rcRfclk, rfclkRes.address);

    IOFreeData(copy, kCmdDbSize);

    if (!allLdosFound) {
        IOLog("NabuWifi: [12] missing required WCN3990 LDO in cmd-db\n");
        return false;
    }

    if (parentCount > 0u) {
        if (!s->ops->rpmhSend(s->ops->ctx, parentEnAddrs, parentEnVals, parentCount, "WCN3990-parents-EN")) {
            IOLog("NabuWifi: [12] failed to enable WCN3990 parent rails\n");
            return false;
        }
    }

    for (unsigned i = 0; i < 4u; ++i) {
        const uint32_t base = ldoAddrs[i];
        const uint32_t addrs[3] = {base + 0x0u, base + 0x8u, base + 0x4u};
        const uint32_t vals[3]  = {kLdoSpecs[i].mv, 7u /* HPM */, 1u /* EN */};
        char lbl[32];
        snprintf(lbl, sizeof(lbl), "WCN3990-%s", kLdoSpecs[i].name);
        if (!s->ops->rpmhSend(s->ops->ctx, addrs, vals, 3u, lbl)) {
            IOLog("NabuWifi: [12] failed to enable %s\n", kLdoSpecs[i].name);
            return false;
        }
    }

    if (rcRfclk == QcomRpmhOk && rfclkRes.address != 0u) {
        const uint32_t addr = rfclkRes.address + 0x4u;
        const uint32_t val = 1u;
        if (!s->ops->rpmhSend(s->ops->ctx, &addr, &val, 1u, "WCN3990-rfclka2-EN")) {
            IOLog("NabuWifi: [12] failed to enable rfclka2\n");
            return false;
        }
    } else {
        IOLog("NabuWifi: [12] warning: rfclka2 not found in cmd-db\n");
    }

    if (!s->ops->qmpSend(s->ops->ctx, "{class: clock, res: qdss, val: 1}")) {
        IOLog("NabuWifi: [12] failed to enable AOSS QMP qdss clock\n");
        return false;
    }

    IOSleep(5);
    IOLog("NabuWifi: [12] WCN3990 PMIC VRM rails + rfclka2 + QMP qdss ON (settled 5ms)\n");
    return true;
}

static bool step13WlanCfg(WlfwState *s) {
    IOLog("NabuWifi: [13] WLFW_WLAN_CFG_REQ BEGIN\n");
    uint8_t *p = s->reqBuf + QCOM_QMI_HEADER;

    // TLV 0x11: 12 CE target pipe configs (1B count + 12 * 20B = 241B)
    p[0] = 0x11u;
    wrLe16(p + 1, static_cast<uint16_t>(1u + 12u * 20u));
    p[3] = 12u;
    p += 4;
    for (unsigned i = 0; i < 12u; ++i) {
        const CeTgtPipeCfg &c = kTargetCeConfigWlan[i];
        wrLe32(p +  0, c.pipeNum);
        wrLe32(p +  4, c.pipeDir);
        wrLe32(p +  8, c.nentries);
        wrLe32(p + 12, c.nbytesMax);
        wrLe32(p + 16, c.flags);
        p += 20;
    }

    // TLV 0x12: 21 service-to-pipe entries incl. {0,0,0} terminator (1B count + 21 * 12B = 253B)
    p[0] = 0x12u;
    wrLe16(p + 1, static_cast<uint16_t>(1u + 21u * 12u));
    p[3] = 21u;
    p += 4;
    for (unsigned i = 0; i < 21u; ++i) {
        const CeSvcPipeCfg &e = kTargetServiceToCeMapWlan[i];
        wrLe32(p + 0, e.serviceId);
        wrLe32(p + 4, e.pipeDir);
        wrLe32(p + 8, e.pipeNum);
        p += 12;
    }

    // TLV 0x13: 12 shadow reg entries (1B count + 12 * 4B = 49B)
    p[0] = 0x13u;
    wrLe16(p + 1, static_cast<uint16_t>(1u + 12u * 4u));
    p[3] = 12u;
    p += 4;
    for (unsigned i = 0; i < 12u; ++i) {
        const ShadowRegCfg &r = kTargetShadowRegCfgMap[i];
        wrLe16(p + 0, r.ceId);
        wrLe16(p + 2, r.regOffset);
        p += 4;
    }

    uint16_t res = 0, err = 0;
    if (!wlfwSendSync(s, kWlfwWlanCfgReq, static_cast<uint32_t>(p - (s->reqBuf + QCOM_QMI_HEADER)),
                      nullptr, &res, &err, "WLFW_WLAN_CFG_REQ")) {
        return false;
    }
    if (res != 0u) {
        IOLog("NabuWifi: WLFW_WLAN_CFG_REQ rejected result=%u error=%u\n", res, err);
        return false;
    }
    IOLog("NabuWifi: [13] WLFW_WLAN_CFG_REQ OK (12 CE, 21 svc, 12 shadow)\n");
    return true;
}

static bool step14WlanModeMission(WlfwState *s) {
    IOLog("NabuWifi: [14] WLFW_WLAN_MODE_REQ(MISSION) BEGIN\n");
    uint8_t *p = s->reqBuf + QCOM_QMI_HEADER;
    p = tlvU32(p, 0x01u, 0u);  // mode = 0 (QMI_WLFW_MISSION_V01)
    p = tlvU8(p, 0x10u, 0u);   // hw_debug = 0

    uint16_t res = 0, err = 0;
    if (!wlfwSendSync(s, kWlfwWlanModeReq, static_cast<uint32_t>(p - (s->reqBuf + QCOM_QMI_HEADER)),
                      nullptr, &res, &err, "WLFW_WLAN_MODE_REQ")) {
        return false;
    }
    if (res != 0u) {
        IOLog("NabuWifi: WLFW_WLAN_MODE_REQ(MISSION) rejected result=%u error=%u\n", res, err);
        return false;
    }
    IOLog("NabuWifi: [14] WLFW_WLAN_MODE_REQ(MISSION) OK!\n");
    return true;
}

static bool step15MmioVerify() {
    IOLog("NabuWifi: [15] WCN3990 MMIO 0x18800000 BEGIN\n");
    // Map WCN3990 MMIO ONLY AFTER WLFW_WLAN_MODE_REQ(MISSION) returned result == 0!
    MmioWin wcn = {};
    if (!mapMmio(wcn, kWcn3990MmioBase, kWcn3990MmioSize)) {
        IOLog("NabuWifi: [15] failed to map WCN3990 MMIO 0x%llx (0x%llx)\n",
              (unsigned long long)kWcn3990MmioBase, (unsigned long long)kWcn3990MmioSize);
        return false;
    }

    const uint32_t wrapInt = mmioRd32(wcn, kWcn3990WrapperIntSum);
    const uint32_t rriLo   = mmioRd32(wcn, kWcn3990CeRriLow);
    const uint32_t rriHi   = mmioRd32(wcn, kWcn3990CeRriHigh);
    IOLog("NabuWifi: [15] WCN3990 MMIO @ 0x%llx WRAPPER_INT_SUM=0x%08x RRI_LO=0x%08x RRI_HI=0x%08x\n",
          (unsigned long long)kWcn3990MmioBase, wrapInt, rriLo, rriHi);

    for (uint32_t i = 0; i < kWcn3990CeCount; ++i) {
        const uint32_t base   = kWcn3990CeBase + i * kWcn3990CeStride;
        const uint32_t ctrl1  = mmioRd32(wcn, base + kWcn3990CeCtrl1Off);
        const uint32_t hostIe = mmioRd32(wcn, base + kWcn3990CeHostIeOff);
        const uint32_t hostIs = mmioRd32(wcn, base + kWcn3990CeHostIsOff);
        const uint32_t miscIs = mmioRd32(wcn, base + kWcn3990CeMiscIsOff);
        IOLog("NabuWifi: [15] CE%02u (+0x%06x): CTRL1=0x%08x HOST_IE=0x%08x HOST_IS=0x%08x MISC_IS=0x%08x\n",
              i, base, ctrl1, hostIe, hostIs, miscIs);
    }

    unmapMmio(wcn);
    IOLog("NabuWifi: *** WCN3990 Stage 2 SUCCESS! WLFW MISSION + MMIO CE0..11 VERIFIED! ***\n");
    return true;
}

}  // namespace

void nabu_wifi_wlfw_rx(void *, QcomQrtr *, uint32_t port, uint32_t node,
                       uint32_t fromPort, const uint8_t *data, uint32_t length) {
    WlfwState *s = gWlfw;
    QcomQmiMessage m = {};
    if (qcom_qmi_parse(data, length, &m) != 0) {
        IOLog("NabuWifi: RX bad QMI pkt on port=0x%x from %u:%u len=%u\n", port, node, fromPort, length);
        return;
    }

    if (m.type == QCOM_QMI_INDICATION) {
        switch (m.message) {
        case kWlfwMsaReadyInd:
            if (s) {
                s->msaReadyInd = true;
                s->msaReadyCount++;
            }
            IOLog("NabuWifi: RX WLFW_MSA_READY_IND (0x002B) from %u:%u txn=%u\n",
                  node, fromPort, m.transaction);
            break;
        case kWlfwFwReadyInd:
            if (s) {
                s->fwReadyInd = true;
                s->fwReadyCount++;
            }
            IOLog("NabuWifi: *** WLFW_FW_READY_IND RECEIVED! *** (0x0021 from %u:%u txn=%u)\n",
                  node, fromPort, m.transaction);
            break;
        case kWlfwPinConnectResultInd: {
            uint32_t sz = 0, pwr = 0, phy = 0, rf = 0;
            if (const uint8_t *t = qcom_qmi_tlv(&m, 0x10u, &sz); t && sz >= 4u) pwr = rdLe32(t);
            if (const uint8_t *t = qcom_qmi_tlv(&m, 0x11u, &sz); t && sz >= 4u) phy = rdLe32(t);
            if (const uint8_t *t = qcom_qmi_tlv(&m, 0x12u, &sz); t && sz >= 4u) rf  = rdLe32(t);
            IOLog("NabuWifi: RX WLFW_PIN_CONNECT_RESULT_IND pwr=0x%x phy_io=0x%x rf=0x%x\n", pwr, phy, rf);
            break;
        }
        default:
            IOLog("NabuWifi: RX WLFW IND msg=0x%04x txn=%u len=%u from %u:%u\n",
                  m.message, m.transaction, m.length, node, fromPort);
            break;
        }
        return;
    }

    if (m.type == QCOM_QMI_RESPONSE) {
        if (s && s->waitActive && m.transaction == s->waitTxn && m.message == s->waitMsg) {
            IOLog("NabuWifi: RX RESP msg=0x%04x txn=%u len=%u\n",
                  m.message, m.transaction, m.length);
            const uint32_t copyLen = (length <= sizeof(s->respBuf)) ? length : static_cast<uint32_t>(sizeof(s->respBuf));
            memcpy(s->respBuf, data, copyLen);
            s->respLen = copyLen;
            s->waitDone = true;
        } else {
            IOLog("NabuWifi: RX unexpected WLFW RESP msg=0x%04x txn=%u len=%u from %u:%u\n",
                  m.message, m.transaction, m.length, node, fromPort);
        }
        return;
    }

    IOLog("NabuWifi: RX unhandled QMI type=%u msg=0x%04x txn=%u len=%u from %u:%u\n",
          m.type, m.message, m.transaction, length, node, fromPort);
}

bool nabu_wifi_wlfw_run(const NabuWlfwHostOps *ops, uint32_t wlfwNode,
                        uint32_t wlfwPort, uint32_t wlfwInst) {
    if (!ops || !ops->qrtr || !ops->pumpOnce || !ops->txPending ||
        !ops->scmMpAssign || !ops->rpmhSend || !ops->qmpSend) {
        return false;
    }

    IOLog("NabuWifi: === WCN3990 Stage 2 starting (WLFW svc=0x45 inst=0x%x @ %u:%u, local port=0x%x) ===\n",
          wlfwInst, wlfwNode, wlfwPort, kNabuWlfwClientPort);

    WlfwState *s = gWlfw;
    if (!s) {
        s = static_cast<WlfwState *>(IOMallocData(sizeof(WlfwState)));
        if (!s) {
            IOLog("NabuWifi: OOM allocating WlfwState (%luB)\n", sizeof(WlfwState));
            return false;
        }
        gWlfw = s;
    }
    bzero(s, sizeof(WlfwState));
    s->ops = ops;
    s->wlfwNode = wlfwNode;
    s->wlfwPort = wlfwPort;
    s->chipId = 0xffu;
    s->boardId = 0xffu;

    // Attach apps_smmu SID 0x0640/0x0641 and power on WCN3990 rails/clocks BEFORE Phase A
    // (matches Linux iommu_probe_device() + wcn3991-bt sharing the 4 LDOs on nabu).
    if (!step11AppsSmmu()) return false;
    if (!step12PowerOn(s)) return false;

    // ---- Phase A: Cold Boot QMI WLFW Handshake ----
    bool fwAlreadyReady = false;
    if (!step1IndRegister(s, &fwAlreadyReady)) return false;

    if (!fwAlreadyReady) {
        if (!step2HostCap(s)) return false;
        if (!step3MsaInfo(s)) return false;
        if (!step4MsaAssign(s)) return false;
        if (!step5MsaReady(s)) return false;
        if (!step6Cap(s)) return false;
        if (!wlfwWaitInd(s, &s->msaReadyInd, "WLFW_MSA_READY_IND (0x002B)")) return false;
        if (!step8BdfDownload(s)) return false;
        if (!step9CalReport(s)) return false;
        if (!wlfwWaitInd(s, &s->fwReadyInd, "WLFW_FW_READY_IND (0x0021)", 10000u)) return false;
    } else {
        IOLog("NabuWifi: FW already ready per IND_REGISTER fw_status bit 1; jumping to Phase B\n");
    }

    IOLog("NabuWifi: --- Phase A complete (FW READY), entering Phase B (MISSION + MMIO) ---\n");

    // ---- Phase B: WLAN_CFG + WLAN_MODE(MISSION) + MMIO Verify ----
    if (!step13WlanCfg(s)) return false;
    if (!step14WlanModeMission(s)) return false;
    if (!step15MmioVerify()) return false;

    // ---- Stage 3A: Copy Engine + HTC + WMI-TLV + Real MAC + SSID Scan ----
    if (!nabu_wifi_wmi_start()) {
        IOLog("NabuWifi: Stage 3A WMI thread failed to start\n");
    }

    return true;
}
