// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu, SM8150) WCN3990 Wi-Fi Stage 1 — MPSS PAS Bring-Up + SMP2P + GLINK + QRTR + PD-Mapper + TFTP.
//
// Boot-arg `nabu-modem`:
//   0 (or absent): disabled, returns immediately.
//   1: read-only survey (SMEM $TOC, (0,1) partition, items 435/428/478/479/480/421, QMP, RSC, cmd-db, PAS_IS_SUPPORTED(4)).
//   2: full Stage 1 PAS boot of modem.mbn (PAS ID 4 @ 0x8e000000, span 0x3000000), SMP2P, GLINK "IPCRTR",
//      QRTR, PD-Mapper (svc=0x40), TFTP (svc=0x1000 serving wlanmdsp.mbn), and WLFW (svc=0x45) discovery.
//
// 900E-Safety Invariants (SM8150 nabu):
//   1. mpss_mem base = 0x8e000000, PAS_MEM_SETUP size = qcom_mdt_span(modem.mbn) = 0x3000000 (NOT 0x9600000!).
//   2. Map 0x8e000000 (0x3000000) with kIOMapWriteCombineCache, load/zero all PT_LOAD segments, dsb sy,
//      and UNMAP COMPLETELY before PAS_AUTH_AND_RESET(4). Never touch 0x8e000000..0x97600000 afterward.
//   3. Metadata buffer (4K-aligned, physically contiguous, 40-bit mask 0x000000fffffff000ULL) is dc-civac cleaned
//      before PAS_INIT_IMAGE(4, meta_pa) and kept alive until PAS_AUTH_AND_RESET(4) completes.
//   4. RPMh votes use apps_rsc DRV2 (0x18220000 + 0xd00) TCS 1 ONLY (GPU owns TCS 0).
//      Before PAS_AUTH_AND_RESET: vote mss.lvl=max, cx.lvl=max, xo.lvl=3.
//      On SMP2P handover (bit 2) or error cleanup: drop ONLY mss.lvl to 0 — NEVER zero cx.lvl or xo.lvl!
//   5. Pure kernel thread via kernel_thread_start; no IOKit C++ subclass or global C++ constructors.

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSData.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

extern "C" {
#include "QcomGlink.h"
#include "QcomMdt.h"
#include "QcomQmp.h"
#include "QcomQrtr.h"
#include "QcomRpmh.h"
#include "QcomScm.h"
#include "QcomSmem.h"
#include "QcomSmp2p.h"
#include "QcomTftpQrtr.h"
}
#include "NabuWifiWlfw.h"

extern "C" {

bool nabu_modem_adt_lookup(const char *prop, const uint8_t **outPtr, uint32_t *outLen) {
    if (!prop || !outPtr || !outLen) return false;
    *outPtr = nullptr;
    *outLen = 0;
    IORegistryEntry *node = IORegistryEntry::fromPath("/nabu-wifi-fw", gIODTPlane);
    if (!node) return false;
    OSData *blob = OSDynamicCast(OSData, node->getProperty(prop));
    const bool ok = blob && blob->getLength() > 0;
    if (ok) {
        *outPtr = static_cast<const uint8_t *>(blob->getBytesNoCopy());
        *outLen = blob->getLength();
    }
    node->release();
    return ok;
}

int nabu_modem_addon_ready(void);
int nabu_modem_fw_open(const char *path, void **handle_out, uint64_t *size_out);
int nabu_modem_fw_read(void *handle, uint64_t offset, void *to, size_t length);
void nabu_modem_fw_close(void *handle);
int nabu_modem_fw_read_all(const char *path, uint32_t max_bytes, uint8_t **out_buf, uint32_t *out_len);
void nabu_modem_fw_free(uint8_t *buf, uint32_t len);

int armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *),
                      void *arg, uint32_t *count, uint64_t *last)
    __attribute__((weak_import));
}

namespace {

// SM8150 nabu hardware map
constexpr uint64_t kSmemBase       = 0x86000000ULL;
constexpr uint64_t kSmemSize       = 0x00200000ULL;
constexpr uint64_t kTcsrMutex3Base = 0x01f43000ULL;
constexpr uint64_t kApcsBase       = 0x17c00000ULL;
constexpr uint32_t kApcsIpcReg     = 0x000cu;
constexpr uint32_t kApcsBitAop     = 1u << 0;
constexpr uint32_t kApcsBitGlink   = 1u << 12;
constexpr uint32_t kApcsBitSmp2p   = 1u << 14;
constexpr uint64_t kAossQmpBase    = 0x0c300000ULL;
constexpr uint32_t kAossQmpBytes   = 0x400u;
constexpr uint64_t kRscDrv2Base    = 0x18220000ULL;
constexpr uint32_t kRscTcsOffset   = 0x0d00u;
constexpr unsigned kRscTcsIndex    = 1u;  // TCS 0 belongs to Adreno GPU!
constexpr uint64_t kCmdDbBase      = 0x85f20000ULL;
constexpr uint64_t kCmdDbSize      = 0x00020000ULL;

constexpr uint64_t kMpssMemBase    = 0x8e000000ULL;
constexpr uint64_t kMpssMemMaxSize = 0x09600000ULL;
constexpr uint32_t kPasIdMpss      = 4u;
constexpr uint64_t kRmtfsMemSize   = 0x00300000ULL;

// SMEM host & item IDs for MPSS
constexpr uint16_t kRemotePid      = 1u;  // MPSS
constexpr uint16_t kItemSmp2pIn    = 435u;
constexpr uint16_t kItemSmp2pOut   = 428u;
constexpr uint16_t kItemGlinkDesc  = 478u;
constexpr uint16_t kItemGlinkTx    = 479u;
constexpr uint16_t kItemGlinkRx    = 480u;
constexpr uint16_t kItemCrashMss   = 421u;
constexpr uint32_t kGlinkFifoBytes = 0x4000u;

// GIC INTIDs (32 + SPI)
constexpr uint32_t kIntidSmp2p     = 483u;  // SPI 451, edge
constexpr uint32_t kIntidGlink     = 481u;  // SPI 449, edge
constexpr uint32_t kIntidWdog      = 298u;  // SPI 266, edge

// SMP2P slave-kernel bits
constexpr uint32_t kSmp2pFatal     = 1u << 0;
constexpr uint32_t kSmp2pReady     = 1u << 1;
constexpr uint32_t kSmp2pHandover  = 1u << 2;
constexpr uint32_t kSmp2pStopAck   = 1u << 3;

// Event bits
constexpr uint32_t kEvSmp2p        = 1u << 0;
constexpr uint32_t kEvGlink        = 1u << 1;
constexpr uint32_t kEvWdog         = 1u << 2;

// GLINK / QRTR / TFTP / RMTFS sizing
constexpr uint32_t kIpcrtrIntentSize  = 2048u;  // 8 intents = 16 KiB
constexpr uint32_t kIpcrtrIntentCount = 8u;
constexpr uint32_t kTxSlotSize        = QCOM_QRTR_MAX_PACKET;  // 8192B (fits 6220B BDF chunk)
constexpr uint32_t kTxQueueDepth      = 16u;    // 16 x 8 KiB = 128 KiB heap total
constexpr uint32_t kQrtrLocalNode     = 1u;
constexpr uint32_t kServlocPort       = 1u;
constexpr uint32_t kWlfwServiceId     = 0x45u;
constexpr uint32_t kRmtfsSvcId        = 0x0eu;
constexpr uint32_t kRmtfsInst         = 0x1u;
constexpr uint32_t kRmtfsPort         = 0x10u;

constexpr uint16_t kRmtfsMsgOpen      = 0x01u;
constexpr uint16_t kRmtfsMsgClose     = 0x02u;
constexpr uint16_t kRmtfsMsgRwIovec   = 0x03u;
constexpr uint16_t kRmtfsMsgAllocBuff = 0x04u;
constexpr uint16_t kRmtfsMsgGetDevErr = 0x05u;
constexpr uint16_t kRmtfsMsgForceSync = 0x06u;

constexpr unsigned kRmtfsPartCount    = 4u;

struct RmtfsPartDef {
    const char *qmiPath;
    const char *fwPath;
    uint32_t size;
};

static const RmtfsPartDef kRmtfsPartDefs[kRmtfsPartCount] = {
    {"/boot/modem_fs1", "/private/var/ngpu/fw/modemst1.img", 8u * 1024u * 1024u},
    {"/boot/modem_fs2", "/private/var/ngpu/fw/modemst2.img", 8u * 1024u * 1024u},
    {"/boot/modem_fsg", "/private/var/ngpu/fw/fsg.img",      8u * 1024u * 1024u},
    {"/boot/modem_fsc", "/private/var/ngpu/fw/fsc.img",      256u * 1024u},
};

struct ScmMemMapInfo {
    uint64_t addr;
    uint64_t size;
};
static_assert(sizeof(ScmMemMapInfo) == 16u, "ScmMemMapInfo must be 16 bytes");

struct ScmVmPerm {
    uint32_t vmid;
    uint32_t perm;
    uint64_t ctx;
    uint32_t ctx_size;
    uint32_t unused;
};
static_assert(sizeof(ScmVmPerm) == 24u, "ScmVmPerm must be 24 bytes");

constexpr const char *kModemFwPath    = "/private/var/ngpu/fw/modem.mbn";
constexpr const char *kWlanMdspFwPath = "/private/var/ngpu/fw/wlanmdsp.mbn";

struct Window {
    IOMemoryMap *map;
    volatile uint8_t *va;
};

struct TxSlot {
    uint32_t length;
    uint8_t data[kTxSlotSize];
};

struct ModemState {
    Window smemW;
    Window mutexW;
    Window apcsW;
    Window aossW;
    Window rscW;
    IOBufferMemoryDescriptor *rmtfsDesc;
    uint8_t *rmtfsVa;
    uint64_t rmtfsPa;
    bool rmtfsAssigned;

    IOBufferMemoryDescriptor *scmBufDesc;
    uint8_t *scmBufVa;
    uint64_t scmBufPa;

    uint8_t *rmtfsBufs[kRmtfsPartCount];
    bool rmtfsFromFile[kRmtfsPartCount];
    uint32_t rmtfsOpenCount;
    uint32_t rmtfsCloseCount;
    uint32_t rmtfsAllocCount;
    uint32_t rmtfsRwCount;
    uint64_t rmtfsReadBytes;
    uint64_t rmtfsWriteBytes;

    QcomSmem smem;
    QcomSmemPartition part;
    bool hasPart;

    QcomSmp2p smp2p;
    int stopEntry;
    uint32_t slaveBits;
    bool handedOver;
    bool fatalLogged;

    QcomQmp qmp;
    QcomRscLayout rscLayout;
    QcomRpmhResource mssRes;
    QcomRpmhResource cxRes;
    QcomRpmhResource xoRes;
    uint32_t mssMaxIdx;
    uint32_t cxMaxIdx;
    bool haveCmdDbRes;

    QcomMdtImage mdt;

    QcomGlink glink;
    QcomGlinkChannel *ipcrtr;
    uint8_t *ipcrtrStorage;
    bool glinkStarted;
    uint32_t loggedUnknownOpens;

    QcomQrtr qrtr;
    QcomTftpServer tftp;
    bool wlfwFound;
    uint32_t wlfwNode;
    uint32_t wlfwPort;
    uint32_t wlfwInst;
    bool wlfwStage2Attempted;
    bool wlfwStage2Ok;

    TxSlot *txQueue;
    uint32_t txHead;
    uint32_t txCount;
    uint32_t txDropped;

    volatile uint32_t pendingEvents;
    volatile uint32_t smp2pIrqs;
    volatile uint32_t glinkIrqs;
    volatile uint32_t wdogIrqs;
};

static ModemState *gModem = nullptr;
static IOLock *gScmLock = nullptr;
static IOLock *gScmBufLock = nullptr;
static volatile uint32_t gStarted = 0;

static inline uint64_t nowUs() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000ULL;
}

static inline uint64_t nowMs() {
    return nowUs() / 1000ULL;
}

static bool mapWindow(Window &w, uint64_t base, uint64_t size, IOOptionBits cache = kIOMapInhibitCache) {
    const uint64_t granule = PAGE_SIZE;
    const uint64_t offset = base & (granule - 1u);
    const uint64_t span = (size + offset + granule - 1u) & ~(granule - 1u);
    IODeviceMemory *mem = IODeviceMemory::withRange(base - offset, span);
    w.map = mem ? mem->map(kIOMapAnywhere | cache) : nullptr;
    if (mem) mem->release();
    w.va = w.map ? reinterpret_cast<volatile uint8_t *>(w.map->getVirtualAddress() + offset) : nullptr;
    return w.va != nullptr;
}

static void unmapWindow(Window &w) {
    if (w.map) {
        w.map->release();
        w.map = nullptr;
    }
    w.va = nullptr;
}

static inline uint32_t rd32(const Window &w, uint64_t off) {
    return *reinterpret_cast<volatile uint32_t *>(w.va + off);
}

static inline void wr32(const Window &w, uint64_t off, uint32_t val) {
    *reinterpret_cast<volatile uint32_t *>(w.va + off) = val;
    __asm__ volatile("dsb sy" ::: "memory");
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

// WC/Device-safe memory helpers: aligned 64-bit volatile stores with byte head/tail
// so Clang never emits `dc zva` or folds loops into bzero/memcpy.
static void wcZero(volatile uint8_t *dst, size_t len) {
    while (len && (reinterpret_cast<uintptr_t>(dst) & 7u)) {
        *dst++ = 0;
        --len;
    }
    volatile uint64_t *d64 = reinterpret_cast<volatile uint64_t *>(dst);
    while (len >= 8u) {
        *d64++ = 0ULL;
        len -= 8u;
    }
    dst = reinterpret_cast<volatile uint8_t *>(d64);
    while (len) {
        *dst++ = 0;
        --len;
    }
    __asm__ volatile("" ::: "memory");
}

static void wcCopy(volatile uint8_t *dst, const uint8_t *src, size_t len) {
    while (len && (reinterpret_cast<uintptr_t>(dst) & 7u)) {
        *dst++ = *src++;
        --len;
    }
    volatile uint64_t *d64 = reinterpret_cast<volatile uint64_t *>(dst);
    while (len >= 8u) {
        uint64_t v = 0;
        memcpy(&v, src, sizeof(v));
        *d64++ = v;
        src += 8u;
        len -= 8u;
    }
    dst = reinterpret_cast<volatile uint8_t *>(d64);
    while (len) {
        *dst++ = *src++;
        --len;
    }
    __asm__ volatile("" ::: "memory");
}

static void wakeModem(uint32_t bits) {
    if (!gModem) return;
    __atomic_fetch_or(&gModem->pendingEvents, bits, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&gModem->pendingEvents);
}

static uint32_t waitEvents(uint32_t ms) {
    uint32_t bits = __atomic_exchange_n(&gModem->pendingEvents, 0u, __ATOMIC_ACQ_REL);
    if (bits) return bits;
    assert_wait_timeout((event_t)&gModem->pendingEvents, THREAD_UNINT, ms, kMillisecondScale);
    bits = __atomic_exchange_n(&gModem->pendingEvents, 0u, __ATOMIC_ACQ_REL);
    if (bits) {
        clear_wait(current_thread(), THREAD_AWAKENED);
        return bits;
    }
    thread_block(THREAD_CONTINUE_NULL);
    return __atomic_exchange_n(&gModem->pendingEvents, 0u, __ATOMIC_ACQ_REL);
}

// ---- GIC SPI IRQ handlers (interrupt context: record & wake only) ----
static void smp2pIrq(void *) {
    if (!gModem) return;
    __atomic_fetch_add(&gModem->smp2pIrqs, 1u, __ATOMIC_RELAXED);
    wakeModem(kEvSmp2p);
}

static void glinkIrq(void *) {
    if (!gModem) return;
    __atomic_fetch_add(&gModem->glinkIrqs, 1u, __ATOMIC_RELAXED);
    wakeModem(kEvGlink);
}

static void wdogIrq(void *) {
    if (!gModem) return;
    __atomic_fetch_add(&gModem->wdogIrqs, 1u, __ATOMIC_RELAXED);
    wakeModem(kEvWdog);
}

// ---- APCS IPC doorbells (0x17c0000c) ----
static void kickAop(void *) {
    wr32(gModem->apcsW, kApcsIpcReg, kApcsBitAop);
}

static void kickGlink(void *) {
    wr32(gModem->apcsW, kApcsIpcReg, kApcsBitGlink);
}

static void kickSmp2p() {
    wr32(gModem->apcsW, kApcsIpcReg, kApcsBitSmp2p);
}

// ---- Serialized SMC64 PAS calls (matching NabuScmCall.h) ----
struct ScmReply {
    int64_t transport;
    int64_t result;
    uint64_t continuation;
    uint64_t elapsedUs;
    uint32_t calls;
    uint32_t interrupted;
    uint32_t busy;
    bool timedOut;
};

static ScmReply scmCallEx(uint32_t fn, uint32_t arginfo,
                          uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    const uint64_t startUs = nowUs();
    constexpr uint64_t kTimeoutUs = 10000000ULL;  // 10s for 5MB PAS_AUTH_AND_RESET
    constexpr uint32_t kMaxResumes = 100000u;
    constexpr uint32_t kMaxBusy = 20u;

    ScmReply rep = {};
    rep.transport = -1;

    for (uint32_t busyTry = 0; busyTry <= kMaxBusy; ++busyTry) {
        uint64_t curFn = fn;
        uint64_t session = 0;
        uint32_t resumes = 0;

        IOLockLock(gScmLock);
        for (;;) {
            register uint64_t x0 __asm__("x0") = curFn;
            register uint64_t x1 __asm__("x1") = arginfo;
            register uint64_t x2 __asm__("x2") = a0;
            register uint64_t x3 __asm__("x3") = a1;
            register uint64_t x4 __asm__("x4") = a2;
            register uint64_t x5 __asm__("x5") = a3;
            register uint64_t x6 __asm__("x6") = session;
            register uint64_t x7 __asm__("x7") = 0;
            __asm__ volatile(
                "dsb sy\n\tsmc #0\n\tisb"
                : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
                :
                : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory", "cc");
            rep.calls++;
            rep.transport = static_cast<int32_t>(x0);
            rep.result = static_cast<int32_t>(x1);
            rep.continuation = x6;
            rep.elapsedUs = nowUs() - startUs;

            if (x0 == static_cast<uint64_t>(QCOM_SCM_INTERRUPTED)) {
                rep.interrupted++;
                if (++resumes >= kMaxResumes || rep.elapsedUs >= kTimeoutUs) {
                    rep.timedOut = true;
                    break;
                }
                curFn = QCOM_SCM_INTERRUPTED;
                session = x6;
                continue;
            }
            break;
        }
        IOLockUnlock(gScmLock);

        if (rep.timedOut) break;
        if (rep.transport == QCOM_SCM_V2_EBUSY) {
            if (busyTry == kMaxBusy || rep.elapsedUs >= kTimeoutUs) {
                rep.timedOut = true;
                break;
            }
            rep.busy++;
            IOSleep(30);
            continue;
        }
        break;
    }

    IOLog("NabuModem: SMC fn=0x%08x info=0x%x args=(0x%llx,0x%llx,0x%llx,0x%llx) -> x0=%lld x1=%lld calls=%u intr=%u busy=%u us=%llu%s\n",
          fn, arginfo, (unsigned long long)a0, (unsigned long long)a1,
          (unsigned long long)a2, (unsigned long long)a3,
          (long long)rep.transport, (long long)rep.result, rep.calls, rep.interrupted, rep.busy,
          (unsigned long long)rep.elapsedUs, rep.timedOut ? " TIMEOUT" : "");
    return rep;
}

static ScmReply scmCall(uint32_t cmd, uint32_t arginfo, uint64_t a0, uint64_t a1, uint64_t a2) {
    return scmCallEx(qcom_scm_fn(QCOM_SCM_SVC_PIL, cmd), arginfo, a0, a1, a2, 0ULL);
}

static bool scmOk(const ScmReply &r) {
    return !r.timedOut && r.transport == 0 && r.result == 0;
}

static bool ensureScmBuf() {
    if (!gModem) return false;
    if (gModem->scmBufDesc && gModem->scmBufVa && gModem->scmBufPa) return true;
    constexpr uint32_t kBufSize = 0x1000u;
    static const uint64_t kMasks[2] = {
        0x00000000fffff000ULL,
        0x000000fffffff000ULL,
    };
    for (unsigned i = 0; i < 2u; ++i) {
        IOBufferMemoryDescriptor *desc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
            kernel_task,
            (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous,
            kBufSize,
            kMasks[i]);
        if (!desc || desc->prepare() != kIOReturnSuccess) {
            if (desc) desc->release();
            continue;
        }
        uint8_t *va = static_cast<uint8_t *>(desc->getBytesNoCopy());
        IOByteCount segLen = 0;
        const uint64_t pa = desc->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
        if (!va || !pa || (pa & 0xfffULL) || segLen < kBufSize || (pa >> 40)) {
            IOLog("NabuModem: scmBuf candidate[%u] rejected va=%p pa=0x%llx len=%llu\n",
                  i, va, (unsigned long long)pa, (unsigned long long)segLen);
            desc->complete();
            desc->release();
            continue;
        }
        bzero(va, kBufSize);
        gModem->scmBufDesc = desc;
        gModem->scmBufVa = va;
        gModem->scmBufPa = pa;
        IOLog("NabuModem: pre-allocated reusable 4K scmBuf pa=0x%llx va=%p (mask=0x%llx)\n",
              (unsigned long long)pa, va, (unsigned long long)kMasks[i]);
        return true;
    }
    IOLog("NabuModem: failed to pre-allocate reusable 4K scmBuf\n");
    return false;
}

static bool scmMpAssignRegion(uint64_t addr, uint64_t size,
                              const uint32_t *srcVmids, uint32_t srcCount,
                              const uint32_t *dstVmids, const uint32_t *dstPerms, uint32_t dstCount,
                              const char *label) {
    if (!gModem || !srcVmids || !dstVmids || !dstPerms || srcCount == 0u || srcCount > 8u ||
        dstCount == 0u || dstCount > 4u) {
        IOLog("NabuModem: MP_ASSIGN %s invalid args (src=%u dst=%u)\n", label, srcCount, dstCount);
        return false;
    }

    constexpr uint32_t kBufSize = 0x1000u;
    IOLockLock(gScmBufLock);
    if (!ensureScmBuf()) {
        IOLockUnlock(gScmBufLock);
        IOLog("NabuModem: MP_ASSIGN %s failed to get reusable 4K DMA buffer\n", label);
        return false;
    }
    uint8_t *va = gModem->scmBufVa;
    const uint64_t bufPa = gModem->scmBufPa;
    if (!va || !bufPa || (bufPa & 0xfffULL) || (bufPa >> 40)) {
        IOLockUnlock(gScmBufLock);
        IOLog("NabuModem: MP_ASSIGN %s invalid DMA buffer PA=0x%llx\n",
              label, (unsigned long long)bufPa);
        return false;
    }
    bzero(va, kBufSize);

    // +0x000: src[srcCount]
    memcpy(va + 0x000u, srcVmids, srcCount * sizeof(uint32_t));

    // +0x040: mem_to_map = { addr, size }
    const ScmMemMapInfo mapInfo = {addr, size};
    memcpy(va + 0x040u, &mapInfo, sizeof(mapInfo));

    // +0x080: dest[dstCount]
    ScmVmPerm dest[4] = {};
    for (uint32_t i = 0; i < dstCount; ++i) {
        dest[i] = {dstVmids[i], dstPerms[i], 0ULL, 0u, 0u};
    }
    const uint32_t destBytes = dstCount * static_cast<uint32_t>(sizeof(ScmVmPerm));
    memcpy(va + 0x080u, dest, destBytes);

    // +0x100: ext_args[4] = { src_sz, dest_pa=bufPa+0x080, dest_sz, spare=0 }
    const uint64_t extArgs[4] = {
        static_cast<uint64_t>(srcCount) * sizeof(uint32_t),
        bufPa + 0x080ULL,
        static_cast<uint64_t>(destBytes),
        0ULL,
    };
    memcpy(va + 0x100u, extArgs, sizeof(extArgs));

    cleanToPoc(va, kBufSize);

    const uint32_t fn = qcom_scm_fn(QCOM_SCM_SVC_MP, QCOM_SCM_MP_ASSIGN);
    constexpr uint32_t kArgInfo = 0x1117u;
    IOLog("NabuModem: MP_ASSIGN %s BEGIN addr=0x%llx size=0x%llx bufPa=0x%llx dst=%u\n",
          label, (unsigned long long)addr, (unsigned long long)size,
          (unsigned long long)bufPa, dstCount);
    const ScmReply rep = scmCallEx(fn, kArgInfo,
                                   bufPa + 0x040ULL, 16ULL,
                                   bufPa + 0x000ULL, bufPa + 0x100ULL);
    IOLockUnlock(gScmBufLock);

    IOLog("NabuModem: MP_ASSIGN %s (0x%llx, 0x%llx, dst=%u) -> x0=%lld x1=%lld us=%llu\n",
          label, (unsigned long long)addr, (unsigned long long)size, dstCount,
          (long long)rep.transport, (long long)rep.result, (unsigned long long)rep.elapsedUs);
    return scmOk(rep);
}

static bool assignRmtfsMem() {
    if (gModem->rmtfsAssigned) return true;
    IOBufferMemoryDescriptor *desc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task,
        (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous,
        kRmtfsMemSize,
        0x00000000fffff000ULL);
    if (!desc || desc->prepare() != kIOReturnSuccess) {
        IOLog("NabuModem: failed to allocate/prepare XNU-owned rmtfs_mem (0x%llxB)\n",
              (unsigned long long)kRmtfsMemSize);
        if (desc) desc->release();
        return false;
    }
    uint8_t *va = static_cast<uint8_t *>(desc->getBytesNoCopy());
    IOByteCount segLen = 0;
    const uint64_t pa = desc->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
    if (!va || !pa || (pa & 0xfffULL) || segLen < kRmtfsMemSize || (pa >> 32)) {
        IOLog("NabuModem: invalid XNU-owned rmtfs_mem buffer va=%p pa=0x%llx segLen=%llu\n",
              va, (unsigned long long)pa, (unsigned long long)segLen);
        desc->complete();
        desc->release();
        return false;
    }
    bzero(va, static_cast<size_t>(kRmtfsMemSize));
    cleanToPoc(va, static_cast<size_t>(kRmtfsMemSize));

    const uint32_t src[1] = {QCOM_SCM_VMID_HLOS};
    const uint32_t dstVmids[2] = {QCOM_SCM_VMID_HLOS, QCOM_SCM_VMID_MSS_MSA};
    const uint32_t dstPerms[2] = {QCOM_SCM_PERM_RW, QCOM_SCM_PERM_RW};
    if (!scmMpAssignRegion(pa, kRmtfsMemSize, src, 1u, dstVmids, dstPerms, 2u, "rmtfs_mem")) {
        desc->complete();
        desc->release();
        return false;
    }
    gModem->rmtfsDesc = desc;
    gModem->rmtfsVa = va;
    gModem->rmtfsPa = pa;
    gModem->rmtfsAssigned = true;
    IOLog("NabuModem: allocated XNU-owned rmtfs_mem pa=0x%llx va=%p size=0x%llx (zero RAM overlap!)\n",
          (unsigned long long)pa, va, (unsigned long long)kRmtfsMemSize);
    return true;
}

// ---- SMEM + TCSR HW Mutex 3 ----
static bool lockSmem() {
    for (unsigned i = 0; i < 2000; ++i) {
        wr32(gModem->mutexW, 0, 1u);
        if (rd32(gModem->mutexW, 0) == 1u) return true;
        IODelay(10);
    }
    IOLog("NabuModem: TCSR HW mutex 3 lock timeout (val=0x%x)\n", rd32(gModem->mutexW, 0));
    return false;
}

static void unlockSmem() {
    wr32(gModem->mutexW, 0, 0u);
}

static int allocSmemItem(uint16_t itemId, uint32_t size) {
    if (!gModem->hasPart) return QcomSmemNoPartition;
    if (!lockSmem()) return -16;
    const int rc = qcom_smem_alloc(&gModem->smem, &gModem->part, itemId, size);
    unlockSmem();
    return (rc == QcomSmemExists) ? QcomSmemOk : rc;
}

static volatile uint8_t *findSmemItem(uint16_t itemId, uint32_t *sizeOut = nullptr) {
    if (!gModem->hasPart) return nullptr;
    uint32_t off = 0, bytes = 0;
    if (qcom_smem_find(&gModem->smem, &gModem->part, itemId, &off, &bytes) != QcomSmemOk) return nullptr;
    if (sizeOut) *sizeOut = bytes;
    return gModem->smemW.va + off;
}

static void logCrashReason(const char *tag) {
    QcomSmemPartition global = {};
    uint32_t off = 0, size = 0;
    const char *where = nullptr;
    const int prc = qcom_smem_partition(&gModem->smem, QCOM_SMEM_HOST_GLOBAL, QCOM_SMEM_HOST_GLOBAL, &global);
    const int frcGlobal = (prc == QcomSmemOk)
                              ? qcom_smem_find(&gModem->smem, &global, kItemCrashMss, &off, &size)
                              : prc;
    if (frcGlobal == QcomSmemOk && size) {
        where = "global";
    } else if (gModem->hasPart) {
        const int frcPart = qcom_smem_find(&gModem->smem, &gModem->part, kItemCrashMss, &off, &size);
        if (frcPart == QcomSmemOk && size) {
            where = "part(0,1)";
        } else {
            IOLog("NabuModem: %s crash-reason: SMEM item %u absent (global rc=%d, part(0,1) rc=%d)\n",
                  tag, kItemCrashMss, frcGlobal, frcPart);
            return;
        }
    } else {
        IOLog("NabuModem: %s crash-reason: SMEM item %u absent (global rc=%d, no part(0,1))\n",
              tag, kItemCrashMss, frcGlobal);
        return;
    }
    char text[160];
    size_t n = 0;
    for (; n < sizeof(text) - 1 && n < size; ++n) {
        const char c = static_cast<char>(gModem->smemW.va[off + n]);
        if (!c) break;
        text[n] = (c >= 32 && c < 127) ? c : '.';
    }
    text[n] = 0;
    IOLog("NabuModem: %s SMEM[421] [%s] (%uB): \"%s\"\n", tag, where, size, n ? text : "<empty>");
}

// ---- cmd-db & RPMh (apps_rsc DRV2, TCS 1 ONLY) ----
static bool loadCmdDbResources() {
    Window dbW = {};
    if (!mapWindow(dbW, kCmdDbBase, kCmdDbSize, kIOMapInhibitCache)) {
        IOLog("NabuModem: failed to map cmd-db @ 0x%llx\n", (unsigned long long)kCmdDbBase);
        return false;
    }
    uint8_t *copy = static_cast<uint8_t *>(IOMallocData(kCmdDbSize));
    if (!copy) {
        unmapWindow(dbW);
        return false;
    }
    for (uint64_t i = 0; i < kCmdDbSize; i += 4) {
        const uint32_t w = rd32(dbW, i);
        memcpy(copy + i, &w, 4);
    }
    unmapWindow(dbW);

    uint32_t ver = 0, magic = 0;
    memcpy(&ver, copy, 4);
    memcpy(&magic, copy + 4, 4);
    IOLog("NabuModem: cmd-db @ 0x%llx ver=0x%x magic=0x%08x\n",
          (unsigned long long)kCmdDbBase, ver, magic);

    const int rcMss = qcom_cmd_db_find(copy, kCmdDbSize, "mss.lvl", &gModem->mssRes);
    const int rcCx  = qcom_cmd_db_find(copy, kCmdDbSize, "cx.lvl",  &gModem->cxRes);
    const int rcXo  = qcom_cmd_db_find(copy, kCmdDbSize, "xo.lvl",  &gModem->xoRes);
    IOFreeData(copy, kCmdDbSize);

    IOLog("NabuModem: cmd-db mss.lvl rc=%d addr=0x%x lvls=%u | cx.lvl rc=%d addr=0x%x lvls=%u | xo.lvl rc=%d addr=0x%x lvls=%u\n",
          rcMss, gModem->mssRes.address, gModem->mssRes.level_count,
          rcCx,  gModem->cxRes.address,  gModem->cxRes.level_count,
          rcXo,  gModem->xoRes.address,  gModem->xoRes.level_count);

    if (rcMss != QcomRpmhOk || rcCx != QcomRpmhOk || rcXo != QcomRpmhOk) return false;
    if (qcom_rpmh_level_index(&gModem->mssRes, 0xffffffffu, &gModem->mssMaxIdx) != QcomRpmhOk ||
        qcom_rpmh_level_index(&gModem->cxRes,  0xffffffffu, &gModem->cxMaxIdx)  != QcomRpmhOk) {
        return false;
    }
    IOLog("NabuModem: RPMh max indices mss=%u (lvl=%u) cx=%u (lvl=%u) xo=3\n",
          gModem->mssMaxIdx, gModem->mssRes.levels[gModem->mssMaxIdx],
          gModem->cxMaxIdx,  gModem->cxRes.levels[gModem->cxMaxIdx]);
    gModem->haveCmdDbRes = true;
    return true;
}

static bool rpmhSendTcs1(const uint32_t *addrs, const uint32_t *vals, unsigned count, const char *label) {
    if (!count || count > 4u) {
        IOLog("NabuModem: RPMh %s invalid request (count=%u)\n", label, count);
        return false;
    }

    // Exact 1:1 SM8150 RSC v1.7 polled sequence (verified in NativeAdrenoA6xxPower.cpp:598-667).
    const uint32_t tcsBase = kRscTcsOffset + kRscTcsIndex * 672u;
    const uint32_t tcsBit = 1u << kRscTcsIndex;

    const uint32_t control = rd32(gModem->rscW, tcsBase + 0x14u);
    const uint32_t ctrlSeq[3] = {
        control & ~(1u << 24),
        control & ~((1u << 24) | (1u << 16)),
        (1u << 16),
    };
    for (unsigned step = 0; step < 3u; ++step) {
        const uint32_t target = ctrlSeq[step];
        wr32(gModem->rscW, tcsBase + 0x14u, target);
        bool ok = false;
        uint32_t obs = 0;
        for (unsigned i = 0; i < 1000u; ++i) {
            obs = rd32(gModem->rscW, tcsBase + 0x14u);
            if (obs == target) {
                ok = true;
                break;
            }
            IODelay(1);
        }
        if (!ok) {
            IOLog("NabuModem: RPMh TCS%u %s ctrl step=%u timeout want=0x%08x got=0x%08x\n",
                  kRscTcsIndex, label, step, target, obs);
            return false;
        }
    }

    // Clear IRQ status and ensure TCS IRQ enable bit is set
    wr32(gModem->rscW, kRscTcsOffset + 0x08u, tcsBit);
    wr32(gModem->rscW, kRscTcsOffset + 0x00u, rd32(gModem->rscW, kRscTcsOffset + 0x00u) | tcsBit);

    for (unsigned c = 0; c < count; ++c) {
        wr32(gModem->rscW, tcsBase + 0x30u + c * 20u, 0x10108u);  // MSGID_WRITE_RESPONSE
        wr32(gModem->rscW, tcsBase + 0x34u + c * 20u, addrs[c]);
        wr32(gModem->rscW, tcsBase + 0x38u + c * 20u, vals[c]);
    }

    const uint32_t mask = (1u << count) - 1u;
    wr32(gModem->rscW, tcsBase + 0x10u, mask);                   // wait_for_cmpl
    wr32(gModem->rscW, tcsBase + 0x1cu, mask);                   // cmd_enable
    wr32(gModem->rscW, tcsBase + 0x14u, (1u << 16) | (1u << 24)); // AMC | TRIGGER

    constexpr uint32_t kCmdDoneMask = (1u << 8) | (1u << 16);
    bool irqDone = false;
    bool cmdOk = false;
    for (unsigned i = 0; i < 10000u; ++i) {
        irqDone = (rd32(gModem->rscW, kRscTcsOffset + 0x04u) & tcsBit) != 0;
        bool allDone = true;
        for (unsigned c = 0; c < count; ++c) {
            if ((rd32(gModem->rscW, tcsBase + 0x3cu + c * 20u) & kCmdDoneMask) != kCmdDoneMask) {
                allDone = false;
                break;
            }
        }
        cmdOk = allDone;
        if (irqDone || cmdOk) {
            break;
        }
        IODelay(10);
    }

    if (!irqDone && !cmdOk) {
        const uint32_t irqStat = rd32(gModem->rscW, kRscTcsOffset + 0x04u);
        const uint32_t ctrlNow = rd32(gModem->rscW, tcsBase + 0x14u);
        const uint32_t cmd0Stat = rd32(gModem->rscW, tcsBase + 0x3cu);
        IOLog("NabuModem: RPMh TCS%u %s TIMEOUT irq_status=0x%08x ctrl=0x%08x cmd0_stat=0x%08x\n",
              kRscTcsIndex, label, irqStat, ctrlNow, cmd0Stat);
    }

    if (irqDone && !cmdOk) {
        cmdOk = true;
        for (unsigned c = 0; c < count; ++c) {
            bool ok = false;
            uint32_t st = 0;
            for (unsigned i = 0; i < 1000u; ++i) {
                st = rd32(gModem->rscW, tcsBase + 0x3cu + c * 20u);
                if ((st & kCmdDoneMask) == kCmdDoneMask) {
                    ok = true;
                    break;
                }
                IODelay(1);
            }
            if (!ok) {
                IOLog("NabuModem: RPMh TCS%u %s cmd%u stat timeout got=0x%08x\n",
                      kRscTcsIndex, label, c, st);
                cmdOk = false;
            }
        }
    }

    wr32(gModem->rscW, tcsBase + 0x1cu, 0u);
    wr32(gModem->rscW, kRscTcsOffset + 0x08u, tcsBit);

    IOLog("NabuModem: RPMh TCS%u %s polled count=%u irq_done=%u cmd_ok=%u\n",
          kRscTcsIndex, label, count, irqDone ? 1u : 0u, cmdOk ? 1u : 0u);
    return cmdOk;
}

static bool voteModemUp() {
    if (!gModem->haveCmdDbRes) return false;
    const uint32_t addrs[3] = {gModem->mssRes.address, gModem->cxRes.address, gModem->xoRes.address};
    const uint32_t vals[3]  = {gModem->mssMaxIdx, gModem->cxMaxIdx, 3u};
    return rpmhSendTcs1(addrs, vals, 3u, "UP(mss=max,cx=max,xo=3)");
}

// 900E-Safety Rule #5: On handover or error cleanup, drop ONLY mss.lvl to 0. NEVER zero cx.lvl or xo.lvl!
static void dropMssOnly() {
    if (!gModem->haveCmdDbRes) return;
    const uint32_t addr = gModem->mssRes.address;
    const uint32_t val = 0u;
    (void)rpmhSendTcs1(&addr, &val, 1u, "HANDOVER(mss=0 ONLY, cx/xo preserved)");
}

// ---- Read-only survey (nabu-modem=1 and first step of nabu-modem=2) ----
static void runSurvey() {
    const uint32_t tocOff = static_cast<uint32_t>(kSmemSize) - 0x1000u;
    const uint32_t tocMagic = qcom_smem_read32(&gModem->smem, tocOff);
    const uint32_t tocVer   = qcom_smem_read32(&gModem->smem, tocOff + 4u);
    const uint32_t tocCnt   = qcom_smem_read32(&gModem->smem, tocOff + 8u);
    IOLog("NabuModem: survey SMEM @ 0x%llx $TOC magic=0x%08x ver=%u entries=%u\n",
          (unsigned long long)kSmemBase, tocMagic, tocVer, tocCnt);

    const int prc = qcom_smem_partition(&gModem->smem, QCOM_SMEM_HOST_APPS, kRemotePid, &gModem->part);
    gModem->hasPart = (prc == QcomSmemOk);
    if (gModem->hasPart) {
        IOLog("NabuModem: survey SMEM part(0,1) OK off=0x%x size=0x%x cacheline=%u\n",
              gModem->part.offset, gModem->part.size, gModem->part.cacheline);
        const uint16_t ids[5] = {kItemSmp2pIn, kItemSmp2pOut, kItemGlinkDesc, kItemGlinkTx, kItemGlinkRx};
        uint32_t sizes[5] = {};
        uint32_t mask = 0;
        for (unsigned i = 0; i < 5; ++i) {
            if (findSmemItem(ids[i], &sizes[i])) mask |= 1u << i;
        }
        IOLog("NabuModem: survey SMEM items mask=0x%x (435=%uB 428=%uB 478=%uB 479=%uB 480=%uB)\n",
              mask, sizes[0], sizes[1], sizes[2], sizes[3], sizes[4]);
        if (volatile uint8_t *in = findSmemItem(kItemSmp2pIn, nullptr)) {
            QcomSmp2p view = {};
            view.in = reinterpret_cast<volatile uint32_t *>(in);
            view.local_pid = 0;
            view.remote_pid = kRemotePid;
            const int chk = qcom_smp2p_check_in(view.in, 0, kRemotePid);
            const int idx = (chk == 0) ? qcom_smp2p_find_in(&view, "slave-kernel") : -1;
            const uint32_t val = (idx >= 0) ? qcom_smp2p_in_value(&view, idx) : 0u;
            IOLog("NabuModem: survey SMP2P[435] check=%d slave-kernel idx=%d val=0x%x\n", chk, idx, val);
        }
    } else {
        IOLog("NabuModem: survey SMEM part(0,1) MISSING rc=%d\n", prc);
    }

    logCrashReason("survey");

    // QMP read-only state
    const uint32_t qMagic = rd32(gModem->aossW, 0);
    const uint32_t qVer   = rd32(gModem->aossW, 4);
    const uint32_t qULink = rd32(gModem->aossW, 12);
    const uint32_t qUCh   = rd32(gModem->aossW, 20);
    const uint32_t qMLink = rd32(gModem->aossW, 36);
    const uint32_t qMLAck = rd32(gModem->aossW, 40);
    const uint32_t qMCh   = rd32(gModem->aossW, 44);
    const uint32_t qMCAck = rd32(gModem->aossW, 48);
    const uint32_t qMSize = rd32(gModem->aossW, 52);
    const uint32_t qMOff  = rd32(gModem->aossW, 56);
    IOLog("NabuModem: survey QMP magic=0x%08x ver=%u box=0x%x/0x%x ucore=%x/%x mcore=%x/%x/%x/%x\n",
          qMagic, qVer, qMOff, qMSize, qULink, qUCh, qMLink, qMLAck, qMCh, qMCAck);

    // RSC DRV2 read-only state
    const uint32_t drvId  = rd32(gModem->rscW, 0);
    const uint32_t drvCfg = rd32(gModem->rscW, 0x0cu);
    const QcomRscLayout &l = gModem->rscLayout;
    const uint32_t tcs0En = rd32(gModem->rscW, kRscTcsOffset + l.cmd_enable);
    const uint32_t tcs1En = rd32(gModem->rscW, kRscTcsOffset + l.tcs_stride + l.cmd_enable);
    IOLog("NabuModem: survey RSC DRV2 id=0x%08x cfg=0x%08x tcs0_en=0x%x tcs1_en=0x%x\n",
          drvId, drvCfg, tcs0En, tcs1En);

    // cmd-db lookup (read-only)
    (void)loadCmdDbResources();

    // PAS_IS_SUPPORTED(4) read-only SMC query
    const ScmReply sup = scmCall(QCOM_SCM_PAS_IS_SUPPORTED, qcom_scm_args(1, QCOM_SCM_VAL, 0, 0), kPasIdMpss, 0, 0);
    IOLog("NabuModem: survey PAS_IS_SUPPORTED(%u) -> transport=%lld supported=%lld\n",
          kPasIdMpss, (long long)sup.transport, (long long)sup.result);
}

// ---- GLINK TX ring queue & QRTR callbacks ----
static int qrtrSendCb(void *, const uint8_t *packet, uint32_t length) {
    if (!gModem || !gModem->txQueue || !packet || !length || length > kTxSlotSize) return -1;
    if (gModem->txCount >= kTxQueueDepth) {
        gModem->txDropped++;
        IOLog("NabuModem: QRTR TX queue full (dropped=%u, len=%u)\n", gModem->txDropped, length);
        return -1;
    }
    TxSlot &slot = gModem->txQueue[(gModem->txHead + gModem->txCount) % kTxQueueDepth];
    slot.length = length;
    memcpy(slot.data, packet, length);
    gModem->txCount++;
    return 0;
}

static void pumpGlinkTx() {
    if (!gModem->glinkStarted || !gModem->ipcrtr || !gModem->ipcrtr->up) return;
    while (gModem->txCount > 0) {
        TxSlot &slot = gModem->txQueue[gModem->txHead];
        const int rc = qcom_glink_send(&gModem->glink, gModem->ipcrtr, slot.data, slot.length);
        if (rc != QcomGlinkOk) {
            if (rc != QcomGlinkAgain) {
                IOLog("NabuModem: GLINK send error rc=%d len=%u\n", rc, slot.length);
            }
            break;
        }
        gModem->txHead = (gModem->txHead + 1u) % kTxQueueDepth;
        gModem->txCount--;
    }
}

// PD-Mapper (svc=0x40, inst=0x101, port=1)
static const char *const kWlanPdServices[] = {"kernel/elf_loader", "wlan/fw", nullptr};
static const char *const kRootPdServices[] = {"gps/gps_service", nullptr};
static const QcomPdDomain kModemDomains[] = {
    {"msm/modem/wlan_pd", 180u, kWlanPdServices},
    {"msm/modem/root_pd", 180u, kRootPdServices},
};

static void servlocRx(void *, QcomQrtr *q, uint32_t port, uint32_t node, uint32_t fromPort,
                      const uint8_t *data, uint32_t length) {
    QcomQmiMessage m = {};
    char svcName[80] = "<unparsed>";
    uint32_t msgId = 0, txn = 0, offVal = 0;
    if (qcom_qmi_parse(data, length, &m) == 0) {
        msgId = m.message;
        txn = m.transaction;
        uint32_t sz = 0;
        if (const uint8_t *nm = qcom_qmi_tlv(&m, 0x01u, &sz)) {
            uint32_t n = (sz < sizeof(svcName) - 1u) ? sz : (sizeof(svcName) - 1u);
            while (n && nm[n - 1u] == 0) --n;
            memcpy(svcName, nm, n);
            svcName[n] = 0;
        }
        uint32_t osz = 0;
        const uint8_t *sk = qcom_qmi_tlv(&m, 0x10u, &osz);
        if (sk && osz == 4u) {
            memcpy(&offVal, sk, 4u);
        }
    }

    uint8_t answer[512];
    const uint32_t ansLen = qcom_servloc_answer(
        kModemDomains, static_cast<unsigned>(sizeof(kModemDomains) / sizeof(kModemDomains[0])),
        data, length, answer, sizeof(answer));
    int sendRc = -1;
    if (ansLen) {
        sendRc = qcom_qrtr_send_data(q, port, node, fromPort, answer, ansLen);
    }
    IOLog("NabuModem: servloc RX from %u:%u msg=0x%x txn=%u svc=\"%s\" off=%u -> ans=%uB rc=%d\n",
          node, fromPort, msgId, txn, svcName, offVal, ansLen, sendRc);
}

// TFTP (svc=0x1000, serving wlanmdsp.mbn)
static bool basenameIsWlanMdsp(const char *path) {
    if (!path || !path[0]) return false;
    const char *base = path;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') base = p + 1;
    }
    return qcom_tftp_strieq(base, "wlanmdsp.mbn") != 0;
}

static int tftpReadCb(void *, const char *reqPath, uint8_t **outBuf, uint32_t *outLen) {
    if (!basenameIsWlanMdsp(reqPath)) return -1;
    const int rc = nabu_modem_fw_read_all(kWlanMdspFwPath, QCOM_TFTP_MAX_FILE_SZ, outBuf, outLen);
    if (rc) {
        IOLog("NabuModem: TFTP failed to load %s for \"%s\" (rc=%d)\n", kWlanMdspFwPath, reqPath, rc);
        return -1;
    }
    return 0;
}

static void tftpFreeCb(void *, uint8_t *buf, uint32_t len) {
    nabu_modem_fw_free(buf, len);
}

static void tftpLogCb(void *, const char *op, const char *path, uint32_t a, uint32_t b) {
    IOLog("NabuModem: TFTP %s file=\"%s\" a=%u b=%u\n", op ? op : "?", path ? path : "", a, b);
}

static void tftpRx(void *, QcomQrtr *, uint32_t port, uint32_t node, uint32_t fromPort,
                   const uint8_t *data, uint32_t length) {
    if ((port >= QCOM_TFTP_LISTEN_PORT0 && port < QCOM_TFTP_PORT_MIN) ||
        (port >= QCOM_TFTP_PORT_MIN && port <= QCOM_TFTP_PORT_MAX)) {
        qcom_tftp_on_packet(&gModem->tftp, port, node, fromPort, data, length);
    } else {
        IOLog("NabuModem: QRTR unrouted DATA dst_port=0x%x from %u:%u len=%u\n",
              port, node, fromPort, length);
    }
}

// ---- In-kernel RMTFS QMI server (svc=0x0e, inst=0x1, port=0x10) ----
static inline uint16_t qmiLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

static inline uint32_t qmiLe32(const uint8_t *p) {
    return static_cast<uint32_t>(qmiLe16(p)) | (static_cast<uint32_t>(qmiLe16(p + 2)) << 16);
}

static inline void qmiPut16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}

static inline void qmiPut32(uint8_t *p, uint32_t v) {
    qmiPut16(p, static_cast<uint16_t>(v & 0xffffu));
    qmiPut16(p + 2, static_cast<uint16_t>((v >> 16) & 0xffffu));
}

static inline void qmiPut64(uint8_t *p, uint64_t v) {
    qmiPut32(p, static_cast<uint32_t>(v & 0xffffffffULL));
    qmiPut32(p + 4, static_cast<uint32_t>((v >> 32) & 0xffffffffULL));
}

static inline uint8_t *qmiWriteResultTlv(uint8_t *p, uint16_t result, uint16_t error) {
    p[0] = 0x02u;
    qmiPut16(p + 1, 4u);
    qmiPut16(p + 3, result);
    qmiPut16(p + 5, error);
    return p + 7;
}

static bool rmtfsEnsurePartLoaded(unsigned idx) {
    if (idx >= kRmtfsPartCount) return false;
    if (gModem->rmtfsBufs[idx]) return true;

    const RmtfsPartDef &def = kRmtfsPartDefs[idx];
    uint8_t *buf = static_cast<uint8_t *>(IOMallocData(def.size));
    if (!buf) {
        IOLog("NabuModem: rmtfs OOM allocating %uB for %s\n", def.size, def.qmiPath);
        return false;
    }
    bzero(buf, def.size);

    void *h = nullptr;
    uint64_t fileSz = 0;
    const int orc = nabu_modem_fw_open(def.fwPath, &h, &fileSz);
    if (orc == 0) {
        const size_t toRead = (fileSz < def.size) ? static_cast<size_t>(fileSz) : static_cast<size_t>(def.size);
        const int rrc = nabu_modem_fw_read(h, 0ULL, buf, toRead);
        nabu_modem_fw_close(h);
        if (rrc == 0) {
            gModem->rmtfsFromFile[idx] = true;
            IOLog("NabuModem: rmtfs loaded %s (%zu/%uB from %s)\n",
                  def.qmiPath, toRead, def.size, def.fwPath);
        } else {
            bzero(buf, def.size);
            gModem->rmtfsFromFile[idx] = false;
            IOLog("NabuModem: rmtfs read error %s (rc=%d), using zero-filled %uB RAM buffer\n",
                  def.fwPath, rrc, def.size);
        }
    } else {
        gModem->rmtfsFromFile[idx] = false;
        IOLog("NabuModem: rmtfs %s missing (rc=%d), using zero-filled %uB RAM buffer\n",
              def.fwPath, orc, def.size);
    }

    gModem->rmtfsBufs[idx] = buf;
    return true;
}

static void rmtfsRx(void *, QcomQrtr *q, uint32_t port, uint32_t node, uint32_t fromPort,
                    const uint8_t *data, uint32_t length) {
    QcomQmiMessage m = {};
    if (qcom_qmi_parse(data, length, &m) != 0) {
        IOLog("NabuModem: rmtfs unparseable QMI pkt from %u:%u len=%u\n", node, fromPort, length);
        return;
    }
    if (m.type != QCOM_QMI_REQUEST) {
        IOLog("NabuModem: rmtfs ignoring non-REQ type=%u msg=0x%x txn=%u from %u:%u\n",
              m.type, m.message, m.transaction, node, fromPort);
        return;
    }

    uint8_t resp[64];
    uint8_t *p = resp + QCOM_QMI_HEADER;

    switch (m.message) {
    case kRmtfsMsgOpen: {
        gModem->rmtfsOpenCount++;
        uint32_t pathSz = 0;
        const uint8_t *pathPtr = qcom_qmi_tlv(&m, 0x01u, &pathSz);
        char pathStr[128];
        if (pathPtr) {
            while (pathSz && pathPtr[pathSz - 1u] == 0) --pathSz;
            const uint32_t copyLen = (pathSz < sizeof(pathStr) - 1u) ? pathSz : (sizeof(pathStr) - 1u);
            memcpy(pathStr, pathPtr, copyLen);
            pathStr[copyLen] = 0;
        } else {
            pathStr[0] = 0;
        }

        int found = -1;
        for (unsigned i = 0; i < kRmtfsPartCount; ++i) {
            if (strcmp(pathStr, kRmtfsPartDefs[i].qmiPath) == 0) {
                found = static_cast<int>(i);
                break;
            }
        }
        if (found >= 0 && rmtfsEnsurePartLoaded(static_cast<unsigned>(found))) {
            const uint32_t callerId = static_cast<uint32_t>(found) + 1u;
            p = qmiWriteResultTlv(p, 0u, 0u);
            p[0] = 0x10u;
            qmiPut16(p + 1, 4u);
            qmiPut32(p + 3, callerId);
            p += 7;
            IOLog("NabuModem: rmtfs OPEN from %u:%u txn=%u path=\"%s\" -> caller_id=%u (%uB, %s)\n",
                  node, fromPort, m.transaction, pathStr, callerId,
                  kRmtfsPartDefs[found].size, gModem->rmtfsFromFile[found] ? "file" : "zero-ram");
        } else {
            p = qmiWriteResultTlv(p, 1u, 1u);
            IOLog("NabuModem: rmtfs OPEN from %u:%u txn=%u path=\"%s\" -> REJECTED (found=%d)\n",
                  node, fromPort, m.transaction, pathStr, found);
        }
        break;
    }

    case kRmtfsMsgClose: {
        gModem->rmtfsCloseCount++;
        uint32_t cidSz = 0;
        const uint8_t *cidPtr = qcom_qmi_tlv(&m, 0x01u, &cidSz);
        const uint32_t callerId = (cidPtr && cidSz == 4u) ? qmiLe32(cidPtr) : 0u;
        p = qmiWriteResultTlv(p, 0u, 0u);
        IOLog("NabuModem: rmtfs CLOSE from %u:%u txn=%u caller_id=%u -> OK\n",
              node, fromPort, m.transaction, callerId);
        break;
    }

    case kRmtfsMsgAllocBuff: {
        gModem->rmtfsAllocCount++;
        uint32_t cidSz = 0, bszSz = 0;
        const uint8_t *cidPtr = qcom_qmi_tlv(&m, 0x01u, &cidSz);
        const uint8_t *bszPtr = qcom_qmi_tlv(&m, 0x02u, &bszSz);
        const uint32_t callerId = (cidPtr && cidSz == 4u) ? qmiLe32(cidPtr) : 0u;
        const uint32_t buffSize = (bszPtr && bszSz == 4u) ? qmiLe32(bszPtr) : 0u;
        if (gModem->rmtfsVa && gModem->rmtfsPa && bszPtr && bszSz == 4u && buffSize <= kRmtfsMemSize) {
            p = qmiWriteResultTlv(p, 0u, 0u);
            p[0] = 0x10u;
            qmiPut16(p + 1, 8u);
            qmiPut64(p + 3, gModem->rmtfsPa);
            p += 11;
            IOLog("NabuModem: rmtfs ALLOC_BUFF from %u:%u txn=%u caller_id=%u size=0x%x -> pa=0x%llx\n",
                  node, fromPort, m.transaction, callerId, buffSize, (unsigned long long)gModem->rmtfsPa);
        } else {
            p = qmiWriteResultTlv(p, 1u, 1u);
            IOLog("NabuModem: rmtfs ALLOC_BUFF from %u:%u txn=%u caller_id=%u size=0x%x -> ERROR (ready=%u)\n",
                  node, fromPort, m.transaction, callerId, buffSize,
                  (gModem->rmtfsVa && gModem->rmtfsPa) ? 1u : 0u);
        }
        break;
    }

    case kRmtfsMsgRwIovec: {
        gModem->rmtfsRwCount++;
        uint32_t cidSz = 0, dirSz = 0, iovSz = 0, fsSz = 0;
        const uint8_t *cidPtr = qcom_qmi_tlv(&m, 0x01u, &cidSz);
        const uint8_t *dirPtr = qcom_qmi_tlv(&m, 0x02u, &dirSz);
        const uint8_t *iovPtr = qcom_qmi_tlv(&m, 0x03u, &iovSz);
        const uint8_t *fsPtr  = qcom_qmi_tlv(&m, 0x04u, &fsSz);

        const uint32_t callerId = (cidPtr && cidSz == 4u) ? qmiLe32(cidPtr) : 0u;
        const uint8_t dir = (dirPtr && dirSz == 1u) ? dirPtr[0] : 0xffu;
        const uint8_t forceSync = (fsPtr && fsSz >= 1u) ? fsPtr[0] : 0u;
        const uint8_t count = (iovPtr && iovSz >= 1u) ? iovPtr[0] : 0u;

        bool ok = (gModem->rmtfsVa != nullptr) &&
                  (gModem->rmtfsPa != 0ULL) &&
                  (callerId >= 1u && callerId <= kRmtfsPartCount) &&
                  (gModem->rmtfsBufs[callerId - 1u] != nullptr) &&
                  (dir <= 1u) &&
                  (iovPtr != nullptr) &&
                  (iovSz >= 1u + static_cast<uint32_t>(count) * 12u);

        uint32_t firstSec = 0, firstPa = 0, firstNsec = 0;
        uint64_t totalBytes = 0;

        if (ok) {
            const unsigned idx = callerId - 1u;
            uint8_t *partBuf = gModem->rmtfsBufs[idx];
            const uint64_t partSize = kRmtfsPartDefs[idx].size;

            for (unsigned i = 0; i < count; ++i) {
                const uint8_t *ent = iovPtr + 1u + i * 12u;
                const uint32_t secAddr = qmiLe32(ent + 0u);
                const uint32_t dataPa  = qmiLe32(ent + 4u);
                const uint32_t numSec  = qmiLe32(ent + 8u);
                if (i == 0u) {
                    firstSec = secAddr;
                    firstPa = dataPa;
                    firstNsec = numSec;
                }
                if (numSec == 0u) continue;
                const uint64_t dataPa64 = static_cast<uint64_t>(dataPa);
                if (dataPa64 < gModem->rmtfsPa ||
                    dataPa64 >= gModem->rmtfsPa + kRmtfsMemSize) {
                    IOLog("NabuModem: rmtfs RW_IOVEC bad PA caller=%u dir=%u iov[%u] sec=%u pa=0x%08x nsec=%u\n",
                          callerId, dir, i, secAddr, dataPa, numSec);
                    ok = false;
                    break;
                }
                const uint64_t memOff  = dataPa64 - gModem->rmtfsPa;
                const uint64_t byteOff = static_cast<uint64_t>(secAddr) * 512ULL;
                const uint64_t byteLen = static_cast<uint64_t>(numSec) * 512ULL;
                if (memOff > kRmtfsMemSize || byteLen > kRmtfsMemSize - memOff ||
                    byteOff > partSize || byteLen > partSize - byteOff) {
                    IOLog("NabuModem: rmtfs RW_IOVEC OOB caller=%u dir=%u iov[%u] sec=%u pa=0x%08x nsec=%u (partSz=%llu)\n",
                          callerId, dir, i, secAddr, dataPa, numSec, (unsigned long long)partSize);
                    ok = false;
                    break;
                }
                if (dir == 0u) {
                    memcpy(gModem->rmtfsVa + memOff, partBuf + byteOff, static_cast<size_t>(byteLen));
                    cleanToPoc(gModem->rmtfsVa + memOff, static_cast<size_t>(byteLen));
                    gModem->rmtfsReadBytes += byteLen;
                } else {
                    cleanToPoc(gModem->rmtfsVa + memOff, static_cast<size_t>(byteLen));
                    memcpy(partBuf + byteOff, gModem->rmtfsVa + memOff, static_cast<size_t>(byteLen));
                    gModem->rmtfsWriteBytes += byteLen;
                }
                totalBytes += byteLen;
            }
        }

        p = qmiWriteResultTlv(p, ok ? 0u : 1u, ok ? 0u : 1u);
        if (!ok || gModem->rmtfsRwCount <= 20u || (gModem->rmtfsRwCount % 50u) == 0u) {
            IOLog("NabuModem: rmtfs RW_IOVEC #%u caller=%u dir=%s cnt=%u iov0=(sec=%u pa=0x%08x nsec=%u) bytes=%llu sync=%u -> %s (totR=%lluB totW=%lluB)\n",
                  gModem->rmtfsRwCount, callerId,
                  (dir == 0u) ? "READ" : ((dir == 1u) ? "WRITE" : "?"),
                  count, firstSec, firstPa, firstNsec,
                  (unsigned long long)totalBytes, forceSync,
                  ok ? "OK" : "ERR",
                  (unsigned long long)gModem->rmtfsReadBytes,
                  (unsigned long long)gModem->rmtfsWriteBytes);
        }
        break;
    }

    case kRmtfsMsgGetDevErr: {
        uint32_t cidSz = 0;
        const uint8_t *cidPtr = qcom_qmi_tlv(&m, 0x01u, &cidSz);
        const uint32_t callerId = (cidPtr && cidSz == 4u) ? qmiLe32(cidPtr) : 0u;
        p = qmiWriteResultTlv(p, 0u, 0u);
        p[0] = 0x10u;
        qmiPut16(p + 1, 1u);
        p[3] = 0u;
        p += 4;
        IOLog("NabuModem: rmtfs GET_DEV_ERROR from %u:%u txn=%u caller_id=%u -> status=0\n",
              node, fromPort, m.transaction, callerId);
        break;
    }

    case kRmtfsMsgForceSync: {
        p = qmiWriteResultTlv(p, 0u, 0u);
        IOLog("NabuModem: rmtfs FORCE_SYNC from %u:%u txn=%u -> OK (ram-overlay)\n",
              node, fromPort, m.transaction);
        break;
    }

    default: {
        p = qmiWriteResultTlv(p, 1u, 1u);
        IOLog("NabuModem: rmtfs unknown msg=0x%x txn=%u len=%u from %u:%u -> ERR\n",
              m.message, m.transaction, length, node, fromPort);
        break;
    }
    }

    resp[0] = QCOM_QMI_RESPONSE;
    qmiPut16(resp + 1, m.transaction);
    qmiPut16(resp + 3, m.message);
    qmiPut16(resp + 5, static_cast<uint16_t>(p - resp - QCOM_QMI_HEADER));
    const int sendRc = qcom_qrtr_send_data(q, port, node, fromPort, resp, static_cast<uint32_t>(p - resp));
    if (sendRc != 0) {
        IOLog("NabuModem: rmtfs send_data failed msg=0x%x txn=%u rc=%d\n", m.message, m.transaction, sendRc);
    }
}

static void qrtrServiceHook(void *, QcomQrtr *, uint32_t svc, uint32_t inst, uint32_t node, uint32_t port, int added) {
    IOLog("NabuModem: QRTR %s svc=0x%x inst=0x%x node=%u port=%u\n",
          added ? "NEW_SERVER" : "DEL_SERVER", svc, inst, node, port);
    if (added && svc == kWlfwServiceId) {
        gModem->wlfwFound = true;
        gModem->wlfwNode = node;
        gModem->wlfwPort = port;
        gModem->wlfwInst = inst;
        IOLog("NabuModem: *** WLFW (svc=0x45) DISCOVERED! inst=0x%x node=%u port=%u — Stage 1 SUCCESS! ***\n",
              inst, node, port);
    }
}

static void qrtrLookupHook(void *, QcomQrtr *, uint32_t svc, uint32_t inst, uint32_t node, uint32_t port, int added) {
    IOLog("NabuModem: QRTR %s svc=0x%x inst=0x%x node=%u port=%u\n",
          added ? "NEW_LOOKUP" : "DEL_LOOKUP", svc, inst, node, port);
}

static void ipcrtrState(void *, QcomGlinkChannel *, int up) {
    IOLog("NabuModem: GLINK IPCRTR state=%s\n", up ? "UP" : "DOWN");
    if (up) {
        gModem->qrtr.hello_sent = 0;
        gModem->qrtr.hello_received = 0;
        gModem->qrtr.remote_count = 0;
        gModem->qrtr.remote_node = QCOM_QRTR_NODE_BROADCAST;
        qcom_qrtr_start(&gModem->qrtr);
        IOLog("NabuModem: QRTR HELLO queued\n");
    }
}

static void ipcrtrReceive(void *, QcomGlinkChannel *, const uint8_t *data, uint32_t length) {
    const uint8_t prevHello = gModem->qrtr.hello_received;
    const int rc = qcom_qrtr_receive(&gModem->qrtr, data, length);
    if (rc) {
        IOLog("NabuModem: QRTR bad packet len=%u (rx_bad=%u)\n", length, gModem->qrtr.rx_bad);
    } else if (!prevHello && gModem->qrtr.hello_received) {
        IOLog("NabuModem: QRTR remote HELLO received! remote_node=%u, announced %u local services\n",
              gModem->qrtr.remote_node, gModem->qrtr.local_count);
    }
}

// ---- SMP2P & GLINK servicing ----
static void serviceSmp2p() {
    if (!gModem->smp2p.in) {
        if (volatile uint8_t *in = findSmemItem(kItemSmp2pIn, nullptr)) {
            gModem->smp2p.in = reinterpret_cast<volatile uint32_t *>(in);
            IOLog("NabuModem: SMP2P inbound item %u appeared\n", kItemSmp2pIn);
        } else {
            return;
        }
    }
    uint32_t value = 0, changed = 0;
    if (qcom_smp2p_service(&gModem->smp2p, "slave-kernel", &value, &changed)) {
        kickSmp2p();
    }
    if (changed || value != gModem->slaveBits) {
        IOLog("NabuModem: SMP2P slave-kernel=0x%x (changed=0x%x, fatal=%u ready=%u handover=%u stop_ack=%u)\n",
              value, changed,
              (value & kSmp2pFatal) ? 1u : 0u,
              (value & kSmp2pReady) ? 1u : 0u,
              (value & kSmp2pHandover) ? 1u : 0u,
              (value & kSmp2pStopAck) ? 1u : 0u);
    }
    gModem->slaveBits = value;

    if ((value & kSmp2pFatal) && !gModem->fatalLogged) {
        gModem->fatalLogged = true;
        logCrashReason("SMP2P-FATAL");
    }
    if ((value & kSmp2pHandover) && !gModem->handedOver) {
        gModem->handedOver = true;
        dropMssOnly();
    }
}

static void serviceGlink() {
    if (!gModem->glinkStarted) return;
    if (!gModem->glink.rx.data) {
        uint32_t rxSize = 0;
        if (volatile uint8_t *rx = findSmemItem(kItemGlinkRx, &rxSize)) {
            qcom_glink_set_rx(&gModem->glink, rx, rxSize);
            IOLog("NabuModem: GLINK RX FIFO item %u discovered (%uB)\n", kItemGlinkRx, rxSize);
        }
    }
    const int rc = qcom_glink_poll(&gModem->glink);
    if (rc == QcomGlinkCorrupt) {
        IOLog("NabuModem: GLINK CORRUPT! rx_msgs=%u tx_msgs=%u\n",
              gModem->glink.rx_messages, gModem->glink.tx_messages);
    }
    pumpGlinkTx();
    if (gModem->glink.unknown_opens != gModem->loggedUnknownOpens) {
        gModem->loggedUnknownOpens = gModem->glink.unknown_opens;
        IOLog("NabuModem: GLINK unknown opens=%u names=\"%s\"\n",
              gModem->glink.unknown_opens, gModem->glink.unknown_names);
    }
}

static void handleWdog() {
    const uint32_t count = __atomic_load_n(&gModem->wdogIrqs, __ATOMIC_ACQUIRE);
    IOLog("NabuModem: *** WDOG IRQ FIRED (INTID %u, count=%u)! ***\n", kIntidWdog, count);
    logCrashReason("WDOG");
}

// ---- Firmware open with backoff (waits for mount-phase-2 + gpuaddon + GPU enableCx) ----
static int waitForModemFirmware(void **fwHandle, uint64_t *fwSize) {
    // First wait for gpuaddon install to finish (avoids early vnode_open before rootvnode is mounted).
    for (unsigned s = 0; s < 180; s += 2) {
        if (nabu_modem_addon_ready()) break;
        if (s == 0 || (s % 20) == 0) {
            IOLog("NabuModem: waiting for gpuaddon install (%us)...\n", s);
        }
        IOSleep(2000);
    }

    static const uint32_t kBackoffSec[] = {1, 2, 4, 8, 16, 30, 30, 30};
    int rc = 0;
    for (unsigned attempt = 0;; ++attempt) {
        rc = nabu_modem_fw_open(kModemFwPath, fwHandle, fwSize);
        if (rc == 0) {
            IOLog("NabuModem: opened %s (%llu bytes, attempt=%u)\n",
                  kModemFwPath, (unsigned long long)*fwSize, attempt + 1u);
            return 0;
        }
        if (attempt >= sizeof(kBackoffSec) / sizeof(kBackoffSec[0])) {
            IOLog("NabuModem: failed to open %s after backoff (rc=%d)\n", kModemFwPath, rc);
            return rc;
        }
        IOLog("NabuModem: %s not ready (rc=%d), retry in %us\n", kModemFwPath, rc, kBackoffSec[attempt]);
        IOSleep(kBackoffSec[attempt] * 1000u);
    }
}

static bool attachIrqs() {
    if (!&armcpu_spi_attach) {
        IOLog("NabuModem: armcpu_spi_attach symbol unavailable\n");
        return false;
    }
    int rc = 0;
    for (unsigned tries = 0; tries <= 240; ++tries) {
        rc = armcpu_spi_attach(kIntidSmp2p, true, smp2pIrq, nullptr, nullptr, nullptr);
        if (rc != kIOReturnNotReady) break;
        IOSleep(250);
    }
    if (rc != kIOReturnSuccess) {
        IOLog("NabuModem: armcpu_spi_attach(SMP2P %u) failed rc=0x%x\n", kIntidSmp2p, rc);
        return false;
    }
    rc = armcpu_spi_attach(kIntidGlink, true, glinkIrq, nullptr, nullptr, nullptr);
    if (rc != kIOReturnSuccess) {
        IOLog("NabuModem: armcpu_spi_attach(GLINK %u) failed rc=0x%x\n", kIntidGlink, rc);
        return false;
    }
    rc = armcpu_spi_attach(kIntidWdog, true, wdogIrq, nullptr, nullptr, nullptr);
    if (rc != kIOReturnSuccess) {
        IOLog("NabuModem: armcpu_spi_attach(WDOG %u) failed rc=0x%x\n", kIntidWdog, rc);
        return false;
    }
    IOLog("NabuModem: attached edge SPIs SMP2P=%u GLINK=%u WDOG=%u\n", kIntidSmp2p, kIntidGlink, kIntidWdog);
    return true;
}

static bool sendAossQmpMsg(const char *msg) {
    if (gModem->qmp.state != QcomQmpOpen) {
        qcom_qmp_init(&gModem->qmp, reinterpret_cast<volatile uint32_t *>(gModem->aossW.va),
                      kAossQmpBytes, kickAop, nullptr);
        const uint64_t openDeadline = nowMs() + 1000ULL;
        while (qcom_qmp_step(&gModem->qmp) > 0 && gModem->qmp.state != QcomQmpOpen && nowMs() < openDeadline) {
            IOSleep(1);
        }
        if (gModem->qmp.state != QcomQmpOpen) {
            IOLog("NabuModem: AOSS QMP open failed (state=%d)\n", gModem->qmp.state);
            return false;
        }
    }
    const int sr = qcom_qmp_send(&gModem->qmp, msg);
    if (sr != QcomQmpSending) {
        IOLog("NabuModem: AOSS QMP send failed (rc=%d, msg=\"%s\")\n", sr, msg);
        return false;
    }
    const uint64_t sendDeadline = nowMs() + 1000ULL;
    while (qcom_qmp_step(&gModem->qmp) != QcomQmpOpen && nowMs() < sendDeadline) {
        IOSleep(1);
    }
    if (gModem->qmp.state != QcomQmpOpen) {
        qcom_qmp_abandon(&gModem->qmp);
        IOLog("NabuModem: AOSS QMP \"%s\" timed out\n", msg);
        return false;
    }
    IOLog("NabuModem: AOSS QMP \"%s\" ACKED\n", msg);
    return true;
}

static bool sendAossLoadStateOn() {
    return sendAossQmpMsg("{class: image, res: load_state, name: modem, val: on}");
}

static int mdtReadCb(void *ctx, uint64_t off, void *to, size_t len) {
    return nabu_modem_fw_read(ctx, off, to, len);
}

static bool bootModemPas(void *fwHandle, uint64_t fwSize) {
    // 1. SM8150 TZ returns x0=0 x1=0 for PAS_IS_SUPPORTED(4); Linux qcom_q6v5_pas ignores it
    //    and proceeds directly to PAS_INIT_IMAGE(4) -> PAS_MEM_SETUP(4) -> PAS_AUTH_AND_RESET(4).
    IOLog("NabuModem: proceeding with PAS_INIT_IMAGE(%u) (qcom_q6v5_pas ignores PAS_IS_SUPPORTED)\n",
          kPasIdMpss);
    if (!gModem->hasPart) {
        IOLog("NabuModem: SMEM partition (0,1) missing, aborting PAS boot\n");
        return false;
    }

    // 2. Parse modem.mbn ELF / MDT headers
    const int prc = qcom_mdt_parse(&gModem->mdt, fwSize, mdtReadCb, fwHandle);
    if (prc != QcomMdtOk) {
        IOLog("NabuModem: qcom_mdt_parse failed rc=%d\n", prc);
        return false;
    }
    unsigned loadCount = 0;
    for (unsigned i = 0; i < gModem->mdt.count; ++i) {
        if (gModem->mdt.segment[i].load) loadCount++;
    }
    const uint64_t span = qcom_mdt_span(&gModem->mdt);
    const uint64_t metaRaw = qcom_mdt_metadata_size(&gModem->mdt);
    const uint64_t metaAligned = (metaRaw + 0xfffULL) & ~0xfffULL;
    IOLog("NabuModem: modem.mbn parsed phnum=%u load=%u reloc=%u lo=0x%llx hi=0x%llx span=0x%llx meta=0x%llx(aligned 0x%llx)\n",
          gModem->mdt.count, loadCount, gModem->mdt.relocatable,
          (unsigned long long)gModem->mdt.min_address, (unsigned long long)gModem->mdt.max_address,
          (unsigned long long)span, (unsigned long long)metaRaw, (unsigned long long)metaAligned);
    if (!span || span > kMpssMemMaxSize || (span & 0xfffULL)) {
        IOLog("NabuModem: unsafe mpss span=0x%llx (max=0x%llx)\n",
              (unsigned long long)span, (unsigned long long)kMpssMemMaxSize);
        return false;
    }

    // 3. Allocate & initialize outbound SMP2P item 428 before MPSS starts
    const int s2rc = allocSmemItem(kItemSmp2pOut, QCOM_SMP2P_ITEM_BYTES);
    volatile uint8_t *outItem = findSmemItem(kItemSmp2pOut, nullptr);
    if (s2rc != QcomSmemOk || !outItem) {
        IOLog("NabuModem: SMEM alloc item %u failed rc=%d\n", kItemSmp2pOut, s2rc);
        return false;
    }
    qcom_smp2p_init_out(&gModem->smp2p, reinterpret_cast<volatile uint32_t *>(outItem), 0, kRemotePid);
    gModem->stopEntry = qcom_smp2p_add_entry(&gModem->smp2p, "master-kernel");
    IOLog("NabuModem: SMP2P outbound item %u ready (stopEntry=%d)\n", kItemSmp2pOut, gModem->stopEntry);

    // 4. Attach GIC SPIs (SMP2P=483, GLINK=481, WDOG=298) before starting MPSS
    if (!attachIrqs()) return false;
    kickSmp2p();

    // 5. AOSS QMP load_state=on for modem
    if (!sendAossLoadStateOn()) return false;

    // 6. RPMh proxy votes on TCS 1 (mss.lvl=max, cx.lvl=max, xo.lvl=3)
    if (!gModem->haveCmdDbRes && !loadCmdDbResources()) {
        IOLog("NabuModem: cmd-db resources missing, aborting\n");
        return false;
    }
    if (!voteModemUp()) {
        IOLog("NabuModem: RPMh vote UP timed out (continuing cautiously? no, aborting)\n");
        dropMssOnly();
        return false;
    }

    // 7. Allocate 4K-aligned, physically contiguous, <40-bit metadata buffer
    IOBufferMemoryDescriptor *metaDesc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task,
        (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous,
        metaAligned,
        0x000000fffffff000ULL);
    if (!metaDesc || metaDesc->prepare() != kIOReturnSuccess) {
        IOLog("NabuModem: failed to allocate/prepare metadata buffer (%lluB)\n", (unsigned long long)metaAligned);
        if (metaDesc) metaDesc->release();
        dropMssOnly();
        return false;
    }
    uint8_t *metaVa = static_cast<uint8_t *>(metaDesc->getBytesNoCopy());
    bzero(metaVa, static_cast<size_t>(metaAligned));
    if (qcom_mdt_metadata(&gModem->mdt, mdtReadCb, fwHandle, metaVa, metaAligned) != QcomMdtOk) {
        IOLog("NabuModem: qcom_mdt_metadata read failed\n");
        metaDesc->complete();
        metaDesc->release();
        dropMssOnly();
        return false;
    }
    cleanToPoc(metaVa, static_cast<size_t>(metaAligned));
    IOByteCount segLen = 0;
    const uint64_t metaPa = metaDesc->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
    IOLog("NabuModem: metadata pa=0x%llx len=%llu (raw=%llu)\n",
          (unsigned long long)metaPa, (unsigned long long)segLen, (unsigned long long)metaRaw);
    if (!metaPa || (metaPa & 0xfffULL) || segLen < metaAligned || (metaPa >> 40)) {
        IOLog("NabuModem: metadata PA invalid (0x%llx)\n", (unsigned long long)metaPa);
        metaDesc->complete();
        metaDesc->release();
        dropMssOnly();
        return false;
    }

    // 8. PAS_INIT_IMAGE(4, metaPa)
    if (!scmOk(scmCall(QCOM_SCM_PAS_INIT_IMAGE, qcom_scm_args(2, QCOM_SCM_VAL, QCOM_SCM_RW, 0),
                       kPasIdMpss, metaPa, 0))) {
        IOLog("NabuModem: PAS_INIT_IMAGE(4) failed\n");
        metaDesc->complete();
        metaDesc->release();
        dropMssOnly();
        return false;
    }

    // 9. PAS_MEM_SETUP(4, 0x8e000000, span=0x3000000)
    if (!scmOk(scmCall(QCOM_SCM_PAS_MEM_SETUP, qcom_scm_args(3, QCOM_SCM_VAL, QCOM_SCM_VAL, QCOM_SCM_VAL),
                       kPasIdMpss, kMpssMemBase, span))) {
        IOLog("NabuModem: PAS_MEM_SETUP(4, 0x%llx, 0x%llx) failed\n",
              (unsigned long long)kMpssMemBase, (unsigned long long)span);
        metaDesc->complete();
        metaDesc->release();
        dropMssOnly();
        return false;
    }

    // 10. Map 0x8e000000 (span) with kIOMapWriteCombineCache, load/zero all 22 PT_LOAD segments,
    //     dsb sy, and UNMAP COMPLETELY before PAS_AUTH_AND_RESET(4)!
    Window mpssW = {};
    if (!mapWindow(mpssW, kMpssMemBase, span, kIOMapWriteCombineCache)) {
        IOLog("NabuModem: failed to WC-map mpss_mem 0x%llx (%lluB)\n",
              (unsigned long long)kMpssMemBase, (unsigned long long)span);
        metaDesc->complete();
        metaDesc->release();
        dropMssOnly();
        return false;
    }
    constexpr size_t kBounceBytes = 256u * 1024u;
    uint8_t *bounce = static_cast<uint8_t *>(IOMallocData(kBounceBytes));
    int loadRc = bounce ? 0 : -12;
    uint64_t totalCopied = 0, totalZeroed = 0;
    for (unsigned i = 0; !loadRc && i < gModem->mdt.count; ++i) {
        const QcomMdtSegment &seg = gModem->mdt.segment[i];
        if (!seg.load) continue;
        uint64_t at = 0;
        if (qcom_mdt_place(&gModem->mdt, i, kMpssMemBase, span, &at) != QcomMdtOk) {
            IOLog("NabuModem: segment[%u] outside carveout (addr=0x%llx mem=0x%llx)\n",
                  i, (unsigned long long)seg.address, (unsigned long long)seg.memory_size);
            loadRc = -7;
            break;
        }
        volatile uint8_t *dst = mpssW.va + at;
        for (uint64_t done = 0; !loadRc && done < seg.file_size;) {
            const size_t n = (seg.file_size - done < kBounceBytes)
                                 ? static_cast<size_t>(seg.file_size - done)
                                 : kBounceBytes;
            if (nabu_modem_fw_read(fwHandle, seg.file_offset + done, bounce, n) != 0) {
                loadRc = -5;
                break;
            }
            wcCopy(dst + done, bounce, n);
            done += n;
            totalCopied += n;
        }
        if (!loadRc && seg.memory_size > seg.file_size) {
            const size_t z = static_cast<size_t>(seg.memory_size - seg.file_size);
            wcZero(dst + seg.file_size, z);
            totalZeroed += z;
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
    if (bounce) IOFreeData(bounce, kBounceBytes);
    // CRITICAL 900E-Safety Rule #2: Unmap 0x8e000000 completely BEFORE PAS_AUTH_AND_RESET(4)!
    unmapWindow(mpssW);

    if (loadRc != 0) {
        IOLog("NabuModem: segment load failed rc=%d\n", loadRc);
        metaDesc->complete();
        metaDesc->release();
        dropMssOnly();
        return false;
    }
    IOLog("NabuModem: loaded %u segments (copied=%lluB zeroed=%lluB), 0x%llx UNMAPPED; assigning rmtfs_mem...\n",
          loadCount, (unsigned long long)totalCopied, (unsigned long long)totalZeroed,
          (unsigned long long)kMpssMemBase);

    // 10.5 Allocate a real XNU-owned 3 MiB contiguous < 4 GiB DMA buffer for rmtfs_mem
    //      and assign it to HLOS + MSS_MSA via 7-arg QCOM_SCM_MP_ASSIGN BEFORE PAS_AUTH_AND_RESET(4).
    //      Do NOT map it with kIOMapWriteCombineCache (avoid WC/WB cache aliasing on XNU RAM).
    if (!assignRmtfsMem()) {
        IOLog("NabuModem: assignRmtfsMem failed, aborting PAS_AUTH_AND_RESET(4)\n");
        metaDesc->complete();
        metaDesc->release();
        dropMssOnly();
        return false;
    }

    IOLog("NabuModem: calling PAS_AUTH_AND_RESET(4)...\n");

    // 11. PAS_AUTH_AND_RESET(4) — TZ locks mpss_mem XPU and releases MPSS out of reset
    const uint64_t authStartMs = nowMs();
    const ScmReply authRep = scmCall(QCOM_SCM_PAS_AUTH_AND_RESET, qcom_scm_args(1, QCOM_SCM_VAL, 0, 0),
                                     kPasIdMpss, 0, 0);
    // Metadata buffer may now be released after PAS_AUTH_AND_RESET returns.
    metaDesc->complete();
    metaDesc->release();

    if (!scmOk(authRep)) {
        IOLog("NabuModem: PAS_AUTH_AND_RESET(4) FAILED (x0=%lld x1=%lld)\n",
              (long long)authRep.transport, (long long)authRep.result);
        dropMssOnly();
        return false;
    }
    IOLog("NabuModem: PAS_AUTH_AND_RESET(4) SUCCEEDED in %llu ms! Waiting for MPSS SMP2P ready...\n",
          (unsigned long long)(nowMs() - authStartMs));

    // 12. Wait up to 10s for SMP2P ready (bit 1) or fatal (bit 0) or WDOG
    const uint64_t readyDeadline = nowMs() + 10000ULL;
    while (nowMs() < readyDeadline) {
        const uint32_t ev = waitEvents(50u);
        if (ev & kEvWdog) {
            handleWdog();
            break;
        }
        serviceSmp2p();
        if (gModem->slaveBits & (kSmp2pReady | kSmp2pFatal)) break;
    }

    const uint64_t bootMs = nowMs() - authStartMs;
    if ((gModem->slaveBits & kSmp2pFatal) || __atomic_load_n(&gModem->wdogIrqs, __ATOMIC_ACQUIRE) > 0) {
        IOLog("NabuModem: MPSS boot FATAL/WDOG after %llu ms (slave=0x%x, wdog=%u)\n",
              (unsigned long long)bootMs, gModem->slaveBits,
              __atomic_load_n(&gModem->wdogIrqs, __ATOMIC_ACQUIRE));
        logCrashReason("BOOT-FATAL");
        if (!gModem->handedOver) dropMssOnly();
        return false;
    }
    if (!(gModem->slaveBits & kSmp2pReady)) {
        IOLog("NabuModem: MPSS SMP2P ready TIMEOUT after %llu ms (slave=0x%x, smp2p_irqs=%u glink_irqs=%u)\n",
              (unsigned long long)bootMs, gModem->slaveBits,
              __atomic_load_n(&gModem->smp2pIrqs, __ATOMIC_ACQUIRE),
              __atomic_load_n(&gModem->glinkIrqs, __ATOMIC_ACQUIRE));
        logCrashReason("BOOT-TIMEOUT");
        if (!gModem->handedOver) dropMssOnly();
        return false;
    }

    IOLog("NabuModem: MPSS READY in %llu ms! (slave=0x%x handedOver=%u smp2p_irqs=%u)\n",
          (unsigned long long)bootMs, gModem->slaveBits, gModem->handedOver ? 1u : 0u,
          __atomic_load_n(&gModem->smp2pIrqs, __ATOMIC_ACQUIRE));
    return true;
}

static bool startGlinkAndQrtr() {
    // Allocate SMEM GLINK descriptor (478, 32B) and TX FIFO (479, 0x4000B) under TCSR Mutex 3
    int rc = allocSmemItem(kItemGlinkDesc, 32u);
    if (rc == QcomSmemOk) rc = allocSmemItem(kItemGlinkTx, kGlinkFifoBytes);
    uint32_t txSize = 0;
    volatile uint8_t *desc = findSmemItem(kItemGlinkDesc, nullptr);
    volatile uint8_t *txf  = findSmemItem(kItemGlinkTx, &txSize);
    if (rc != QcomSmemOk || !desc || !txf || txSize < kGlinkFifoBytes) {
        IOLog("NabuModem: GLINK SMEM alloc failed rc=%d desc=%p txf=%p sz=%u\n",
              rc, (const void *)desc, (const void *)txf, txSize);
        return false;
    }

    gModem->ipcrtrStorage = static_cast<uint8_t *>(IOMallocData(kIpcrtrIntentSize * kIpcrtrIntentCount));
    gModem->txQueue = static_cast<TxSlot *>(IOMallocData(sizeof(TxSlot) * kTxQueueDepth));
    if (!gModem->ipcrtrStorage || !gModem->txQueue) {
        IOLog("NabuModem: GLINK/QRTR buffer allocation failed\n");
        return false;
    }

    // Init QRTR + PD-Mapper (svc=0x40, inst=0x101, port=1) + TFTP (svc=0x1000, port=0x2000)
    qcom_qrtr_init(&gModem->qrtr, kQrtrLocalNode, qrtrSendCb, nullptr);
    qcom_qrtr_set_service_hook(&gModem->qrtr, qrtrServiceHook, nullptr);
    qcom_qrtr_set_lookup_hook(&gModem->qrtr, qrtrLookupHook, nullptr);
    qcom_qrtr_set_data_hook(&gModem->qrtr, tftpRx, nullptr);

    (void)qcom_qrtr_add_service(&gModem->qrtr, QCOM_SERVLOC_SERVICE, QCOM_SERVLOC_INSTANCE,
                                kServlocPort, servlocRx, nullptr);

    qcom_tftp_init(&gModem->tftp, &gModem->qrtr, tftpReadCb, tftpFreeCb, tftpLogCb, nullptr);
    // Register both raw inst=0 (port 0x2000) and version=1,inst=0 (0x0001, port 0x2001) for full compat.
    (void)qcom_qrtr_add_service(&gModem->qrtr, QCOM_TFTP_SVC_ID, 0u, QCOM_TFTP_LISTEN_PORT0, tftpRx, nullptr);
    (void)qcom_qrtr_add_service(&gModem->qrtr, QCOM_TFTP_SVC_ID, 1u, QCOM_TFTP_LISTEN_PORT0 + 1u, tftpRx, nullptr);

    // Register in-kernel RMTFS (svc=0x0e, inst=0x1, port=0x10)
    (void)qcom_qrtr_add_service(&gModem->qrtr, kRmtfsSvcId, kRmtfsInst, kRmtfsPort, rmtfsRx, nullptr);

    // Bind client-only QRTR port 0x20 (service=0: NOT announced) for WCN3990 WLFW Stage 2
    (void)qcom_qrtr_add_service(&gModem->qrtr, 0u, 0u, kNabuWlfwClientPort, nabu_wifi_wlfw_rx, nullptr);

    // Init GLINK SMEM transport: desc[0]=tx_tail, desc[1]=tx_head, desc[2]=rx_tail, desc[3]=rx_head
    volatile uint32_t *d = reinterpret_cast<volatile uint32_t *>(desc);
    const QcomGlinkFifo tx = {&d[1], &d[0], txf, txSize};
    const QcomGlinkFifo rx = {&d[3], &d[2], nullptr, 0u};
    qcom_glink_init(&gModem->glink, tx, rx, kickGlink, nullptr);

    static const QcomGlinkClient kIpcrtrClient = {ipcrtrState, ipcrtrReceive};
    gModem->ipcrtr = qcom_glink_channel(&gModem->glink, "IPCRTR",
                                        kIpcrtrIntentSize, kIpcrtrIntentCount,
                                        gModem->ipcrtrStorage, &kIpcrtrClient, nullptr, 0 /* open_now=0 */);
    if (!gModem->ipcrtr) {
        IOLog("NabuModem: failed to register GLINK IPCRTR channel\n");
        return false;
    }

    gModem->glinkStarted = true;
    IOLog("NabuModem: GLINK SMEM + QRTR + PD-Mapper(0x40) + TFTP(0x1000) + RMTFS(0x0e:0x1) started, polling VERSION...\n");
    serviceGlink();
    return true;
}

// ---- WLFW Stage 2 Host Ops Bridge ----
static bool wlfwHostPumpOnce(void *, uint32_t waitMs) {
    uint32_t ev = 0;
    if (waitMs > 0u) {
        ev = waitEvents(waitMs);
    } else {
        ev = __atomic_exchange_n(&gModem->pendingEvents, 0u, __ATOMIC_ACQ_REL);
    }
    if (ev & kEvWdog) {
        handleWdog();
        return false;
    }
    if ((ev & (kEvSmp2p | kEvGlink)) || !gModem->handedOver) {
        serviceSmp2p();
    }
    if ((gModem->slaveBits & kSmp2pFatal) || __atomic_load_n(&gModem->wdogIrqs, __ATOMIC_ACQUIRE) > 0u) {
        return false;
    }
    serviceGlink();
    return true;
}

static uint32_t wlfwHostTxPending(void *) {
    return gModem ? gModem->txCount : 0u;
}

static bool wlfwHostScmMpAssign(void *, uint64_t addr, uint64_t size,
                                const uint32_t *srcVmids, uint32_t srcCount,
                                const uint32_t *dstVmids, const uint32_t *dstPerms, uint32_t dstCount,
                                const char *label) {
    return scmMpAssignRegion(addr, size, srcVmids, srcCount, dstVmids, dstPerms, dstCount, label);
}

static bool wlfwHostRpmhSend(void *, const uint32_t *addrs, const uint32_t *vals,
                             unsigned count, const char *label) {
    return rpmhSendTcs1(addrs, vals, count, label);
}

static bool wlfwHostQmpSend(void *, const char *msg) {
    return sendAossQmpMsg(msg);
}

static void modemThread(void *arg, wait_result_t) {
    thread_set_thread_name(current_thread(), "nabu-modem");
    const uint32_t mode = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(arg));
    IOLog("NabuModem: SM8150 MPSS Stage 1 thread started (nabu-modem=%u)\n", mode);

    gModem = static_cast<ModemState *>(IOMallocData(sizeof(ModemState)));
    if (!gModem) {
        IOLog("NabuModem: failed to allocate ModemState (%luB)\n", sizeof(ModemState));
        return;
    }
    bzero(gModem, sizeof(ModemState));
    gModem->stopEntry = -1;

    if (mode == 1u) {
        // Brief pause so GPU enableCx finishes before read-only survey.
        IOSleep(5000);
    }

    // In mode 2, wait for /private/var/ngpu/fw/modem.mbn FIRST so mount-phase-2 + gpuaddon + GPU enableCx are done.
    void *fwHandle = nullptr;
    uint64_t fwSize = 0;
    if (mode >= 2u) {
        if (waitForModemFirmware(&fwHandle, &fwSize) != 0) {
            return;
        }
    }

    if (!mapWindow(gModem->smemW, kSmemBase, kSmemSize, kIOMapInhibitCache) ||
        !mapWindow(gModem->mutexW, kTcsrMutex3Base, 0x1000ULL, kIOMapInhibitCache) ||
        !mapWindow(gModem->apcsW, kApcsBase, 0x1000ULL, kIOMapInhibitCache) ||
        !mapWindow(gModem->aossW, kAossQmpBase, 0x1000ULL, kIOMapInhibitCache) ||
        !mapWindow(gModem->rscW, kRscDrv2Base, 0x10000ULL, kIOMapInhibitCache)) {
        IOLog("NabuModem: failed to map SM8150 MMIO/SMEM windows\n");
        if (fwHandle) nabu_modem_fw_close(fwHandle);
        return;
    }
    gModem->smem = {gModem->smemW.va, static_cast<uint32_t>(kSmemSize)};
    gModem->rscLayout = qcom_rsc_layout(rd32(gModem->rscW, 0));

    runSurvey();
    if (mode == 1u) {
        IOLog("NabuModem: read-only survey complete (nabu-modem=1), exiting cleanly\n");
        return;
    }

    if (!ensureScmBuf()) {
        nabu_modem_fw_close(fwHandle);
        return;
    }

    const bool booted = bootModemPas(fwHandle, fwSize);
    nabu_modem_fw_close(fwHandle);
    fwHandle = nullptr;
    if (!booted) {
        IOLog("NabuModem: PAS boot did not reach READY, stopping\n");
        return;
    }

    if (!startGlinkAndQrtr()) {
        return;
    }

    // Event-driven service loop for SMP2P, GLINK, QRTR, PD-Mapper, TFTP, RMTFS, WLFW Stage 2, and WDOG.
    unsigned wifiEnable = 1u;
    PE_parse_boot_argn("nabu-wifi", &wifiEnable, sizeof(wifiEnable));
    for (;;) {
        const bool fastPoll = (gModem->txCount > 0) || !gModem->glink.version_agreed ||
                              (gModem->ipcrtr && !gModem->ipcrtr->up) || !gModem->qrtr.hello_received;
        const uint32_t ev = waitEvents(fastPoll ? 100u : 2000u);
        if (ev & kEvWdog) {
            handleWdog();
        }
        if ((ev & (kEvSmp2p | kEvGlink)) || !gModem->handedOver) {
            serviceSmp2p();
        }
        serviceGlink();

        if (gModem->wlfwFound && !gModem->wlfwStage2Attempted && wifiEnable != 0u) {
            gModem->wlfwStage2Attempted = true;
            IOLog("NabuModem: delaying WCN3990 Stage 2 by 8s so GPU ECATS completes...\n");
            const uint64_t deadline = nowMs() + 8000ULL;
            bool settleOk = true;
            while (nowMs() < deadline) {
                if (!wlfwHostPumpOnce(nullptr, 50u)) {
                    IOLog("NabuModem: MPSS fatal/wdog during 8s settle, aborting Stage 2\n");
                    settleOk = false;
                    break;
                }
            }
            if (settleOk) {
                IOLog("NabuModem: 8s settle done, launching WCN3990 Stage 2\n");
                const NabuWlfwHostOps hostOps = {
                    nullptr,
                    &gModem->qrtr,
                    wlfwHostPumpOnce,
                    wlfwHostTxPending,
                    wlfwHostScmMpAssign,
                    wlfwHostRpmhSend,
                    wlfwHostQmpSend,
                };
                gModem->wlfwStage2Ok = nabu_wifi_wlfw_run(&hostOps, gModem->wlfwNode,
                                                          gModem->wlfwPort, gModem->wlfwInst);
                IOLog("NabuModem: WCN3990 Stage 2 finished ok=%u\n", gModem->wlfwStage2Ok ? 1u : 0u);
            }
        }
    }
}

}  // namespace

extern "C" void nabu_modem_probe(void) {
    unsigned mode = 0;
    if (!PE_parse_boot_argn("nabu-modem", &mode, sizeof(mode)) || mode == 0u) {
        return;
    }
    if (__atomic_exchange_n(&gStarted, 1u, __ATOMIC_ACQ_REL) != 0u) {
        return;
    }
    gScmLock = IOLockAlloc();
    gScmBufLock = IOLockAlloc();
    if (!gScmLock || !gScmBufLock) {
        IOLog("NabuModem: IOLockAlloc failed\n");
        return;
    }
    thread_t th = nullptr;
    const kern_return_t kr = kernel_thread_start(modemThread, reinterpret_cast<void *>(static_cast<uintptr_t>(mode)), &th);
    if (kr != KERN_SUCCESS) {
        IOLog("NabuModem: kernel_thread_start failed kr=0x%x\n", kr);
        return;
    }
    thread_deallocate(th);
}
