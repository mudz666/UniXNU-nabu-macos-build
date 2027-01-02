/* SPDX-License-Identifier: MIT */
// Adreno 640 (A6XX) Hardware A2D CP_BLIT 90°/270° Rotate Direct Scanout -> SM8150 DPU 5.0 3-Buffer Flip.
// All register offsets and bitfields verified against Mesa a6xx.xml & adreno_pm4.xml.

#include "AdrenoPM4.h"
#include "NabuPerf.h"
#include "NativeAdrenoGpuContext.h"
#include "NativeAdrenoMemory.h"
#include "NativeAdrenoRing.h"
#include "NativeAdrenoScheduler.h"
#include "NativeAdrenoSubmit.h"
#include "NativeAdrenoVm.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

extern "C" IOBufferMemoryDescriptor *nabu_dpu5_flip_get_desc(int bufIndex) __attribute__((weak_import));

IOReturn NativeAdrenoMemory::importDescriptor(IOMemoryDescriptor *memory, unsigned bits,
                                              bool force_uncached, bool read_only)
{
    if (backed() || storage_.spans || storage_.quarantined) {
        return kIOReturnBusy;
    }
    if (!memory || bits < 32 || bits > 48) {
        return kIOReturnBadArgument;
    }
    const size_t bytes = static_cast<size_t>(memory->getLength());
    if (!bytes || (bytes & 4095u) || bytes > (64u * 1024u * 1024u)) {
        return kIOReturnBadArgument;
    }
    NativeAdrenoCpuState cpu = {};
    IOReturn status = NativeAdrenoQueryCpu4K(&cpu);
    if (status != kIOReturnSuccess) {
        return status;
    }
    const uint64_t limit = UINT64_C(1) << bits;
    imported_ = memory;
    imported_->retain();
    status = imported_->prepare();
    if (status != kIOReturnSuccess) {
        imported_->release();
        imported_ = nullptr;
        return status;
    }
    storage_.prepared = true;
    storage_.bytes = bytes;
    storage_.output_bits = bits;
    storage_.diagnostic_source = NativeAdrenoMemorySource::Imported;
    storage_.diagnostic_cache_result = NativeAdrenoMemoryCacheResult::NotRequested;
    read_only_ = read_only;

    const size_t pageCount = bytes / 4096u;
    storage_.span_capacity = pageCount;
    storage_.spans = IONewData(NativeAdrenoPhysicalSpan, storage_.span_capacity);
    if (!storage_.spans) {
        (void)release(false);
        return kIOReturnNoMemory;
    }
    storage_.span_count = 0;

    for (size_t offset = 0; offset < bytes; offset += 4096u) {
        IOByteCount segLen = 0;
        const addr64_t physical = imported_->getPhysicalSegment(offset, &segLen, kIOMemoryMapperNone);
        if (!physical || (physical & 4095u) || segLen < 4096u || physical >= limit || 4096u > limit - physical) {
            (void)release(false);
            return kIOReturnUnsupported;
        }
        NativeAdrenoCpuCacheMode mode = NativeAdrenoCpuCacheMode::NormalUncached;
        if (!force_uncached) {
            mode = NativeAdrenoQueryPageCacheMode(physical);
            if (mode == NativeAdrenoCpuCacheMode::Unknown) {
                (void)release(false);
                return kIOReturnUnsupported;
            }
        }
        if (offset == 0u) {
            cpu_cache_mode_ = mode;
        } else if (cpu_cache_mode_ != mode) {
            cpu_cache_mode_ = NativeAdrenoCpuCacheMode::Mixed;
        }
        const unsigned writeback = (mode == NativeAdrenoCpuCacheMode::Cached) ? 1u : 0u;
        if (storage_.span_count > 0u &&
            storage_.spans[storage_.span_count - 1u].writeback == writeback &&
            physical == storage_.spans[storage_.span_count - 1u].physical +
                        storage_.spans[storage_.span_count - 1u].bytes) {
            storage_.spans[storage_.span_count - 1u].bytes += 4096u;
        } else {
            storage_.spans[storage_.span_count++] = {offset, physical, 4096u, writeback};
        }
    }
    return kIOReturnSuccess;
}

namespace {

// Fixed kernel-reserved GPU IOVA slots strictly below Metal client aperture (info_.va_start = 0x20000000)
// and above bootstrap/GMEM region (0x00000000..0x01000000).
constexpr uint32_t kDstBufCount    = 3u;
constexpr uint32_t kSrcCacheCount  = 8u;
constexpr uint64_t kSlotStride     = 0x02000000ULL; // 32 MiB per slot (> 16 MiB 2560x1600x4)
constexpr uint64_t kDstIovaBase    = 0x04000000ULL; // 0x04000000, 0x06000000, 0x08000000
constexpr uint64_t kSrcIovaBase    = 0x0C000000ULL; // 0x0C000000 .. 0x1A000000 (ends 0x1C000000 < 0x20000000)
constexpr uint64_t kCcuFlushTsIova      = GpuScratchIova + 0x200ULL;
constexpr uint64_t kCcuFlushDepthTsIova = GpuScratchIova + 0x208ULL;

// Verified A6XX (Adreno 640) A2D & CCU register offsets (a6xx.xml)
constexpr uint32_t REG_GRAS_A2D_BLT_CNTL               = 0x8400u; // ..0x8406 (BLT_CNTL, SRC_XMIN..YMAX, DEST_TL/BR)
constexpr uint32_t REG_GRAS_A2D_SCISSOR_TL             = 0x840au; // ..0x840b (SCISSOR_TL, SCISSOR_BR)

constexpr uint32_t REG_RB_A2D_BLT_CNTL                 = 0x8c00u; // ..0x8c01 (BLT_CNTL, PIXEL_CNTL)
constexpr uint32_t REG_RB_A2D_DEST_BUFFER_INFO         = 0x8c17u; // ..0x8c1a (INFO, BASE_LO, BASE_HI, PITCH)
constexpr uint32_t REG_RB_A2D_DEST_FLAG_BUFFER_BASE    = 0x8c20u; // ..0x8c22 (BASE_LO, BASE_HI, PITCH)
constexpr uint32_t REG_RB_CCU_CNTL                     = 0x8e07u; // A6XX CCU cache size & GMEM offset control

constexpr uint32_t REG_SP_A2D_OUTPUT_INFO              = 0xacc0u; // A6XX offset (A7XX is 0xa9bf)

constexpr uint32_t REG_TPL1_A2D_SRC_TEXTURE_INFO       = 0xb4c0u; // ..0xb4c4 (INFO, SIZE, BASE_LO, BASE_HI, PITCH)
constexpr uint32_t REG_TPL1_A2D_SRC_TEXTURE_FLAG_BASE  = 0xb4cau; // ..0xb4cc (BASE_LO, BASE_HI, PITCH)

// Verified A6XX PM4 opcodes & enums (adreno_pm4.xml, a6xx_enums.xml, a6xx.xml)
constexpr uint32_t PM4_CP_WAIT_FOR_IDLE                = 0x26u;
constexpr uint32_t PM4_CP_BLIT                         = 0x2cu;
constexpr uint32_t PM4_CP_SET_DRAW_STATE               = 0x43u;
constexpr uint32_t PM4_CP_EVENT_WRITE                  = 0x46u;
constexpr uint32_t PM4_CP_SET_MARKER                   = 0x65u;

constexpr uint32_t RM6_BLIT2DSCALE                     = 12u;
constexpr uint32_t BLIT_OP_SCALE                       = 3u;
constexpr uint32_t EV_PC_CCU_INVALIDATE_DEPTH          = 0x18u;
constexpr uint32_t EV_PC_CCU_INVALIDATE_COLOR          = 0x19u;
constexpr uint32_t EV_PC_CCU_FLUSH_DEPTH_TS            = 0x1cu;
constexpr uint32_t EV_PC_CCU_FLUSH_COLOR_TS            = 0x1du;
constexpr uint32_t EV_CACHE_INVALIDATE                 = 0x31u;

// A640 (1 MiB GMEM) SYSMEM/BYPASS CCU layout (a6xx.xml RB_CCU_CNTL):
// DEPTH_CACHE_SIZE[11:10]=0 (FULL), DEPTH_OFFSET[20:12]=0,
// COLOR_CACHE_SIZE[22:21]=0 (FULL), COLOR_OFFSET[31:23]=0x80 (0x80000 = 512 KiB).
constexpr uint32_t kRbCcuCntlSysmemA640                = (0x80u << 23);

constexpr uint32_t kBlitTimeoutUs                      = 250000u; // 250 ms safety ceiling (never abort heavy shader-compile frames)
constexpr uint32_t kBlitPollSliceUs                    = 1000u;   // 1 ms safety slice (HW IRQ wakes immediately)
constexpr uint32_t kSchedDrainTimeoutUs                = 50000u;  // 50 ms max drain for queued WindowServer Metal jobs
constexpr uint32_t kSchedDrainSliceUs                  = 1000u;   // 1 ms safety slice (HW IRQ wakes immediately)

constexpr uint32_t FMT6_8_8_8_8_UNORM                  = 0x30u;
constexpr uint32_t A6XX_ROTATE_90                      = 1u; // (x, y) -> (H - 1 - y, x) = 90 deg CW in memory
constexpr uint32_t A6XX_ROTATE_270                     = 3u; // (x, y) -> (y, W - 1 - x) = 270 deg CW in memory

struct DstSlot {
    IOBufferMemoryDescriptor *desc = nullptr;
    NativeAdrenoMemory        mem;
    uint64_t                  iova = 0;
    uint64_t                  handle = 0;
    bool                      mapped = false;
};

struct SrcSlot {
    IOMemoryDescriptor *desc = nullptr;
    uint64_t            firstPhys = 0;
    uint64_t            lastPhys = 0;
    size_t              bytes = 0;
    NativeAdrenoMemory  mem;
    uint64_t            iova = 0;
    uint64_t            handle = 0;
    uint64_t            lastUsed = 0;
    unsigned            shareability = 2;
    bool                mapped = false;
    bool                dead = false;
};

struct RotateBlitState {
    bool     busy = false;
    bool     dstInitDone = false;
    bool     loggedFirst = false;
    int8_t   rotCached = -1;
    uint64_t lruClock = 0;
    DstSlot  dst[kDstBufCount];
    SrcSlot  src[kSrcCacheCount];
    // If a wait ever times out while DMA may still be in flight, defer retiring handles
    // until the fence is actually observed complete.
    uint32_t pendingFence = 0;
    uint64_t pendingSrcHandle = 0;
    uint64_t pendingDstHandle = 0;
};

static RotateBlitState gBlit;

static uint32_t getGpuRotEnum()
{
    if (gBlit.rotCached < 0) {
        uint32_t arg = A6XX_ROTATE_90;
        PE_parse_boot_argn("gpu-rot", &arg, sizeof(arg));
        if (arg != A6XX_ROTATE_90 && arg != A6XX_ROTATE_270) {
            arg = A6XX_ROTATE_90;
        }
        gBlit.rotCached = static_cast<int8_t>(arg);
    }
    return static_cast<uint32_t>(gBlit.rotCached);
}

static bool emitType4(uint32_t *buf, size_t cap, size_t &n, uint32_t reg, const uint32_t *vals, uint32_t count)
{
    if (n + 1u + count > cap) return false;
    uint32_t hdr = 0;
    if (AdrenoPM4Type4(reg, count, &hdr) != AdrenoPM4Success) return false;
    buf[n++] = hdr;
    for (uint32_t i = 0; i < count; ++i) {
        buf[n++] = vals[i];
    }
    return true;
}

static bool emitType7(uint32_t *buf, size_t cap, size_t &n, uint32_t opcode, const uint32_t *vals, uint32_t count)
{
    if (n + 1u + count > cap) return false;
    uint32_t hdr = 0;
    if (AdrenoPM4Type7(opcode, count, &hdr) != AdrenoPM4Success) return false;
    buf[n++] = hdr;
    for (uint32_t i = 0; i < count; ++i) {
        buf[n++] = vals[i];
    }
    return true;
}

static IOReturn ensureDstMapped(NativeAdrenoVm *vm, uint32_t output_bits, int dstBufIdx)
{
    if (dstBufIdx < 0 || dstBufIdx >= static_cast<int>(kDstBufCount)) {
        return kIOReturnBadArgument;
    }
    if (!&nabu_dpu5_flip_get_desc) {
        return kIOReturnUnsupported;
    }
    if (!gBlit.dstInitDone) {
        bool anyMapped = false;
        for (uint32_t i = 0; i < kDstBufCount; ++i) {
            IOBufferMemoryDescriptor *desc = nabu_dpu5_flip_get_desc(static_cast<int>(i));
            if (!desc) {
                return kIOReturnNotReady;
            }
            const size_t bytes = static_cast<size_t>(desc->getLength());
            if (!bytes || bytes > kSlotStride || (bytes & 4095u)) {
                return kIOReturnBadArgument;
            }
            DstSlot &slot = gBlit.dst[i];
            if (!slot.mapped) {
                IOReturn st = slot.mem.importDescriptor(desc, output_bits, true /* force_uncached */, false /* read_only */);
                if (st != kIOReturnSuccess) {
                    return st;
                }
                const uint64_t iova = kDstIovaBase + uint64_t(i) * kSlotStride;
                uint64_t handle = 0;
                st = vm->map(&slot.mem, 0, iova, ArmSmmu4KRead | ArmSmmu4KWrite, 0 /* writeback */, 2 /* outer shareable */, &handle);
                if (st != kIOReturnSuccess) {
                    (void)slot.mem.release(false);
                    return st;
                }
                slot.desc = desc;
                slot.iova = iova;
                slot.handle = handle;
                slot.mapped = true;
                anyMapped = true;
            }
        }
        if (anyMapped) {
            (void)vm->invalidateTlb();
        }
        gBlit.dstInitDone = true;
    }
    DstSlot &target = gBlit.dst[dstBufIdx];
    IOBufferMemoryDescriptor *curDesc = nabu_dpu5_flip_get_desc(dstBufIdx);
    if (!target.mapped || !curDesc || curDesc != target.desc) {
        return kIOReturnNotReady;
    }
    return kIOReturnSuccess;
}

static IOReturn acquireSrcSlot(NativeAdrenoVm *vm, uint32_t output_bits,
                               IOMemoryDescriptor *srcMem, SrcSlot **outSlot)
{
    *outSlot = nullptr;
    if (!srcMem) return kIOReturnBadArgument;
    const size_t bytes = static_cast<size_t>(srcMem->getLength());
    if (!bytes || bytes > kSlotStride || (bytes & 4095u)) {
        return kIOReturnBadArgument;
    }
    IOByteCount segLen = 0;
    const uint64_t firstPhys = srcMem->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
    if (!firstPhys || (firstPhys & 4095u) || segLen < 4096u) {
        return kIOReturnUnsupported;
    }
    IOByteCount lastSegLen = 0;
    const uint64_t lastPhys = srcMem->getPhysicalSegment(bytes - 4096u, &lastSegLen, kIOMemoryMapperNone);
    if (!lastPhys || (lastPhys & 4095u) || lastSegLen < 4096u) {
        return kIOReturnUnsupported;
    }

    // 1. Check 8-entry LRU cache (verify desc, firstPhys, lastPhys, and bytes all match).
    for (uint32_t i = 0; i < kSrcCacheCount; ++i) {
        SrcSlot &s = gBlit.src[i];
        if (s.mapped && !s.dead && s.desc == srcMem && s.firstPhys == firstPhys &&
            s.lastPhys == lastPhys && s.bytes == bytes) {
            s.lastUsed = ++gBlit.lruClock;
            *outSlot = &s;
            return kIOReturnSuccess;
        }
    }

    // Skip busy checks on newer slots once an older reusable slot is known.
    if (NabuPerf::active()) __atomic_fetch_add(&NabuPerf::stats.cacheMiss, 1u, __ATOMIC_RELAXED);
    // 2. Find an empty slot, or evict the least-recently-used non-busy slot.
    int chosen = -1;
    uint64_t oldest = UINT64_MAX;
    for (uint32_t i = 0; i < kSrcCacheCount; ++i) {
        SrcSlot &s = gBlit.src[i];
        if (s.dead) continue;
        if (!s.mapped) {
            chosen = static_cast<int>(i);
            break;
        }
        if (s.lastUsed < oldest && !vm->resourceBusy(s.handle)) {
            oldest = s.lastUsed;
            chosen = static_cast<int>(i);
        }
    }
    if (chosen < 0) {
        return kIOReturnNoResources;
    }

    SrcSlot &slot = gBlit.src[chosen];
    if (slot.mapped) {
        const IOReturn unmapSt = vm->unmap(slot.handle);
        if (unmapSt != kIOReturnSuccess) {
            slot.dead = true;
            return unmapSt;
        }
        slot.mapped = false;
        slot.handle = 0;
        slot.desc = nullptr;
        slot.firstPhys = 0;
        slot.lastPhys = 0;
        slot.bytes = 0;
        const IOReturn relSt = slot.mem.release(false);
        if (relSt != kIOReturnSuccess) {
            slot.dead = true;
            return relSt;
        }
    }

    IOReturn st = slot.mem.importDescriptor(srcMem, output_bits, false /* force_uncached */, true /* read_only */);
    if (st != kIOReturnSuccess) {
        return st;
    }
    const uint64_t iova = kSrcIovaBase + uint64_t(chosen) * kSlotStride;
    const unsigned wb = slot.mem.cpuCacheCoherent() ? 1u : 0u;
    uint64_t handle = 0;
    unsigned usedSh = 2u;
    // Match WindowServer's existing Metal mapping shareability/cacheability to avoid
    // NativeAdrenoVm::preflight alias conflict.
    // With nabu-fb-coherent=0, imported IOSurfaces use SH=2; if mapped coherent (SH=3), retry with SH=3.
    st = vm->map(&slot.mem, 0, iova, ArmSmmu4KRead, wb, 2u, &handle);
    if (st == kIOReturnBadArgument && slot.mem.cpuCacheCoherent() && vm->cachedCoherentImports()) {
        usedSh = 3u;
        st = vm->map(&slot.mem, 0, iova, ArmSmmu4KRead, wb, 3u, &handle);
    }
    if (st == kIOReturnBadArgument && wb != 0u) {
        // If another mapping holds these physical pages as NormalUncached (wb=0, sh=2),
        // re-import with force_uncached=true so SMMU attributes match exactly.
        (void)slot.mem.release(false);
        st = slot.mem.importDescriptor(srcMem, output_bits, true /* force_uncached */, true /* read_only */);
        if (st == kIOReturnSuccess) {
            usedSh = 2u;
            st = vm->map(&slot.mem, 0, iova, ArmSmmu4KRead, 0u, 2u, &handle);
        }
    }
    if (st != kIOReturnSuccess) {
        static uint32_t sMapFailLog;
        const uint32_t fn = __atomic_fetch_add(&sMapFailLog, 1u, __ATOMIC_RELAXED);
        if (fn < 8u) {
            IOLog("NabuGPU: rotate-blit src map fail #%u st=0x%x bytes=%zu wb=%u mode=%u cohImp=%u\n",
                  fn + 1u, static_cast<unsigned>(st), bytes, wb,
                  static_cast<unsigned>(slot.mem.cpuCacheMode()),
                  vm->cachedCoherentImports() ? 1u : 0u);
        }
        (void)slot.mem.release(false);
        return st;
    }
    (void)vm->invalidateTlb();

    slot.desc = srcMem;
    slot.firstPhys = firstPhys;
    slot.lastPhys = lastPhys;
    slot.bytes = bytes;
    slot.iova = iova;
    slot.handle = handle;
    slot.shareability = usedSh;
    slot.lastUsed = ++gBlit.lruClock;
    slot.mapped = true;
    *outSlot = &slot;
    return kIOReturnSuccess;
}

static size_t buildA640RotateBlitPackets(uint32_t *words, size_t cap,
                                         uint64_t srcIova, uint32_t srcStride, uint32_t srcW, uint32_t srcH,
                                         uint64_t dstIova, uint32_t dstStride, uint32_t rotEnum)
{
    const uint32_t dstW = srcH;
    const uint32_t dstH = srcW;
    size_t n = 0;

    // 1. Wait for prior 3D Metal work on the ring, flush any dirty CCU color/depth tiles
    //    to DRAM BEFORE invalidating CCU (preventing dropped/black icon tiles), invalidate
    //    CCU + UCHE/TPL1, and switch RB_CCU_CNTL from GMEM mode to SYSMEM/BYPASS mode.
    if (!emitType7(words, cap, n, PM4_CP_WAIT_FOR_IDLE, nullptr, 0u)) return 0;
    const uint32_t preCcuColorFlush[4] = {
        EV_PC_CCU_FLUSH_COLOR_TS,
        static_cast<uint32_t>(kCcuFlushTsIova & 0xffffffffULL),
        static_cast<uint32_t>((kCcuFlushTsIova >> 32) & 0xffffffffULL),
        0u,
    };
    if (!emitType7(words, cap, n, PM4_CP_EVENT_WRITE, preCcuColorFlush, 4u)) return 0;
    const uint32_t preCcuDepthFlush[4] = {
        EV_PC_CCU_FLUSH_DEPTH_TS,
        static_cast<uint32_t>(kCcuFlushDepthTsIova & 0xffffffffULL),
        static_cast<uint32_t>((kCcuFlushDepthTsIova >> 32) & 0xffffffffULL),
        0u,
    };
    if (!emitType7(words, cap, n, PM4_CP_EVENT_WRITE, preCcuDepthFlush, 4u)) return 0;
    if (!emitType7(words, cap, n, PM4_CP_WAIT_FOR_IDLE, nullptr, 0u)) return 0;

    const uint32_t evCcuInvColor = EV_PC_CCU_INVALIDATE_COLOR;
    if (!emitType7(words, cap, n, PM4_CP_EVENT_WRITE, &evCcuInvColor, 1u)) return 0;
    const uint32_t evCcuInvDepth = EV_PC_CCU_INVALIDATE_DEPTH;
    if (!emitType7(words, cap, n, PM4_CP_EVENT_WRITE, &evCcuInvDepth, 1u)) return 0;
    const uint32_t evInv = EV_CACHE_INVALIDATE;
    if (!emitType7(words, cap, n, PM4_CP_EVENT_WRITE, &evInv, 1u)) return 0;
    if (!emitType7(words, cap, n, PM4_CP_WAIT_FOR_IDLE, nullptr, 0u)) return 0;

    const uint32_t ccuCntl = kRbCcuCntlSysmemA640;
    if (!emitType4(words, cap, n, REG_RB_CCU_CNTL, &ccuCntl, 1u)) return 0;
    if (!emitType7(words, cap, n, PM4_CP_WAIT_FOR_IDLE, nullptr, 0u)) return 0;

    // 2. Disable all Turnip 3D draw-state groups before entering A2D blit mode.
    const uint32_t disableDrawStates[3] = {1u << 18 /* DISABLE_ALL_GROUPS */, 0u, 0u};
    if (!emitType7(words, cap, n, PM4_CP_SET_DRAW_STATE, disableDrawStates, 3u)) return 0;
    const uint32_t marker = RM6_BLIT2DSCALE;
    if (!emitType7(words, cap, n, PM4_CP_SET_MARKER, &marker, 1u)) return 0;

    // 3. RB_A2D_BLT_CNTL (0x8c00) & RB_A2D_PIXEL_CNTL (0x8c01)
    // ROTATE[2:0] | COLOR_FORMAT[15:8]=0x30 | SCISSOR[16]=1 | MASK[23:20]=0xf | IFMT[26:24]=0 (R2D_UNORM8) | RASTER_MODE[29]=0 (TYPE_TILED)
    const uint32_t bltCntl = (rotEnum & 7u) | (FMT6_8_8_8_8_UNORM << 8) | (1u << 16) | (0xfu << 20);
    const uint32_t rbCntl[2] = {bltCntl, 0u /* PIXEL_OP_DISABLED */};
    if (!emitType4(words, cap, n, REG_RB_A2D_BLT_CNTL, rbCntl, 2u)) return 0;

    // 4. GRAS_A2D_BLT_CNTL (0x8400), SRC_XMIN..YMAX (0x8401..0x8404), DEST_TL/BR (0x8405..0x8406)
    const uint32_t grasRegs[7] = {
        bltCntl,
        0u,
        (srcW - 1u) << 8,
        0u,
        (srcH - 1u) << 8,
        0u,
        ((dstW - 1u) & 0x3fffu) | (((dstH - 1u) & 0x3fffu) << 16),
    };
    if (!emitType4(words, cap, n, REG_GRAS_A2D_BLT_CNTL, grasRegs, 7u)) return 0;

    // 5. GRAS_A2D_SCISSOR_TL/BR (0x840a..0x840b)
    const uint32_t scissor[2] = {
        0u,
        ((dstW - 1u) & 0x3fffu) | (((dstH - 1u) & 0x3fffu) << 16),
    };
    if (!emitType4(words, cap, n, REG_GRAS_A2D_SCISSOR_TL, scissor, 2u)) return 0;

    // 6. SP_A2D_OUTPUT_INFO (0xacc0 on A6XX)
    // HALF_PRECISION[0]=0 | IFMT_TYPE[2:1]=0 (FLOAT) | COLOR_FORMAT[10:3]=0x30 | SRGB[11]=0 | MASK[15:12]=0xf
    const uint32_t spOutInfo = (FMT6_8_8_8_8_UNORM << 3) | (0xfu << 12);
    if (!emitType4(words, cap, n, REG_SP_A2D_OUTPUT_INFO, &spOutInfo, 1u)) return 0;

    // 7. TPL1_A2D_SRC_TEXTURE_INFO..PITCH (0xb4c0..0xb4c4 on A6XX)
    // INFO: COLOR_FORMAT=0x30 | TILE6_LINEAR=0 | WZYX=0 | UNK20=1 | UNK22=1
    // SIZE: WIDTH[14:0]=srcW | HEIGHT[29:15]=srcH
    // PITCH (A6XX): PITCH[23:9] shr=6 -> ((srcStride >> 6) << 9)
    const uint32_t srcRegs[5] = {
        FMT6_8_8_8_8_UNORM | (1u << 20) | (1u << 22),
        (srcW & 0x7fffu) | ((srcH & 0x7fffu) << 15),
        static_cast<uint32_t>(srcIova & 0xffffffffULL),
        static_cast<uint32_t>((srcIova >> 32) & 0xffffffffULL),
        ((srcStride >> 6) & 0x7fffu) << 9,
    };
    if (!emitType4(words, cap, n, REG_TPL1_A2D_SRC_TEXTURE_INFO, srcRegs, 5u)) return 0;

    // 8. TPL1_A2D_SRC_TEXTURE_FLAG_BASE..PITCH (0xb4ca..0xb4cc) = 0 (no UBWC)
    const uint32_t zeroFlags[3] = {0u, 0u, 0u};
    if (!emitType4(words, cap, n, REG_TPL1_A2D_SRC_TEXTURE_FLAG_BASE, zeroFlags, 3u)) return 0;

    // 9. RB_A2D_DEST_BUFFER_INFO..PITCH (0x8c17..0x8c1a)
    // INFO: COLOR_FORMAT=0x30 | TILE6_LINEAR=0 | WZYX=0 | FLAGS=0 | SRGB=0 | MSAA_ONE=0
    // PITCH: [15:0] shr=6 -> (dstStride >> 6)
    const uint32_t dstRegs[4] = {
        FMT6_8_8_8_8_UNORM,
        static_cast<uint32_t>(dstIova & 0xffffffffULL),
        static_cast<uint32_t>((dstIova >> 32) & 0xffffffffULL),
        (dstStride >> 6) & 0xffffu,
    };
    if (!emitType4(words, cap, n, REG_RB_A2D_DEST_BUFFER_INFO, dstRegs, 4u)) return 0;

    // 10. RB_A2D_DEST_FLAG_BUFFER_BASE..PITCH (0x8c20..0x8c22) = 0 (no UBWC)
    if (!emitType4(words, cap, n, REG_RB_A2D_DEST_FLAG_BUFFER_BASE, zeroFlags, 3u)) return 0;

    // 11. Trigger A2D CP_BLIT (BLIT_OP_SCALE = 3)
    const uint32_t blitOp = BLIT_OP_SCALE;
    if (!emitType7(words, cap, n, PM4_CP_BLIT, &blitOp, 1u)) return 0;

    // 12. Flush CCU color cache to DRAM BEFORE emitFramedFence invalidates CCU, then wait for idle.
    const uint32_t ccuFlush[4] = {
        EV_PC_CCU_FLUSH_COLOR_TS,
        static_cast<uint32_t>(kCcuFlushTsIova & 0xffffffffULL),
        static_cast<uint32_t>((kCcuFlushTsIova >> 32) & 0xffffffffULL),
        0u,
    };
    if (!emitType7(words, cap, n, PM4_CP_EVENT_WRITE, ccuFlush, 4u)) return 0;
    if (!emitType7(words, cap, n, PM4_CP_WAIT_FOR_IDLE, nullptr, 0u)) return 0;

    return n;
}

// Ensure all runnable Metal jobs already queued in NativeAdrenoScheduler are issued onto
// the hardware ring BEFORE we call ring->submitFramed(), so CP_BLIT never cuts ahead of
// WindowServer's multi-pass Launchpad/blur jobs.
static IOReturn drainSchedulerQueuedLocked(NativeAdrenoSubmit *submit, IOLock *lock, uint32_t *completionEvent)
{
    NativeAdrenoScheduler *sched = submit ? submit->scheduler() : nullptr;
    if (!sched) {
        return kIOReturnSuccess;
    }
    IOReturn adv = sched->advance();
    if (adv != kIOReturnSuccess) {
        return adv;
    }
    if (!sched->hasUnissuedJobs() || submit->outstanding() == 0u) {
        return kIOReturnSuccess;
    }

    uint64_t deadline = 0;
    clock_interval_to_deadline(kSchedDrainTimeoutUs, kMicrosecondScale, &deadline);
    for (;;) {
        adv = sched->advance();
        if (adv != kIOReturnSuccess) {
            return adv;
        }
        if (!sched->hasUnissuedJobs() || submit->outstanding() == 0u) {
            return kIOReturnSuccess;
        }
        if (mach_absolute_time() >= deadline) {
            NabuPerf::error(NabuPerf::stats.drainTimeout);
            return kIOReturnSuccess;
        }
        uint64_t slice = 0;
        clock_interval_to_deadline(kSchedDrainSliceUs, kMicrosecondScale, &slice);
        if (slice > deadline) {
            slice = deadline;
        }
        const int awakened = IOLockSleepDeadline(lock, completionEvent, slice, THREAD_ABORTSAFE);
        if (awakened != THREAD_AWAKENED && awakened != THREAD_TIMED_OUT) {
            return kIOReturnAborted;
        }
    }
}

} // namespace

extern "C" IOReturn nabu_gpu_rotate_blit_locked(
    NativeAdrenoVm *vm, NativeAdrenoRing *ring, NativeAdrenoSubmit *submit,
    IOLock *lock, uint32_t *completionEvent, uint32_t output_bits,
    IOReturn (*pollLocked)(uint32_t fence),
    IOMemoryDescriptor *srcMem, uint32_t srcStride, uint32_t srcW, uint32_t srcH,
    int dstBufIdx, uint32_t dstStride, uint64_t *outBlitUs)
{
    if (outBlitUs) *outBlitUs = 0;
    if (!vm || !ring || !submit || !lock || !completionEvent || !pollLocked || !srcMem) {
        return kIOReturnBadArgument;
    }
    if (gBlit.busy) {
        return kIOReturnBusy;
    }
    // Validate geometry & 64-byte pitch alignment required by A6XX A2D linear surfaces.
    if (!srcW || !srcH || srcW > 16384u || srcH > 16384u ||
        (srcStride & 63u) != 0u || (dstStride & 63u) != 0u ||
        srcStride < srcW * 4u || dstStride < srcH * 4u ||
        uint64_t(srcStride) * srcH > srcMem->getLength()) {
        static uint32_t sGeomFailLog;
        const uint32_t fn = __atomic_fetch_add(&sGeomFailLog, 1u, __ATOMIC_RELAXED);
        if (fn < 8u) {
            IOLog("NabuGPU: rotate-blit async geom fail #%u %ux%u srcStride=%u dstStride=%u memLen=%llu\n",
                  fn + 1u, srcW, srcH, srcStride, dstStride, (unsigned long long)srcMem->getLength());
        }
        return kIOReturnBadArgument;
    }

    // Drain any previously timed-out blit before issuing a new one.
    if (gBlit.pendingFence != 0u) {
        const IOReturn pendSt = pollLocked(gBlit.pendingFence);
        if (pendSt != kIOReturnSuccess) {
            return pendSt;
        }
        if (gBlit.pendingSrcHandle) {
            (void)vm->retireJobAfterCompletion(gBlit.pendingSrcHandle);
            gBlit.pendingSrcHandle = 0;
        }
        if (gBlit.pendingDstHandle) {
            (void)vm->retireJobAfterCompletion(gBlit.pendingDstHandle);
            gBlit.pendingDstHandle = 0;
        }
        gBlit.pendingFence = 0;
    }

    // Drain all queued scheduler jobs onto the hardware ring so CP_BLIT never cuts ahead of
    // WindowServer's multi-pass Metal rendering (e.g. Launchpad blur / Dynamic Island).
    const uint64_t drainStart = NabuPerf::active() ? mach_absolute_time() : 0;
    const IOReturn drainSt = drainSchedulerQueuedLocked(submit, lock, completionEvent);
    if (drainStart) NabuPerf::elapsed(NabuPerf::Drain, drainStart, mach_absolute_time());
    if (drainSt != kIOReturnSuccess) {
        return drainSt;
    }

    const uint64_t t0 = mach_absolute_time();

    IOReturn st = ensureDstMapped(vm, output_bits, dstBufIdx);
    if (st != kIOReturnSuccess) {
        return st;
    }
    const DstSlot &dstSlot = gBlit.dst[dstBufIdx];
    if (uint64_t(dstStride) * srcW > dstSlot.mem.bytes()) {
        return kIOReturnBadArgument;
    }

    SrcSlot *srcSlot = nullptr;
    const uint64_t mapStart = NabuPerf::active() ? mach_absolute_time() : 0;
    st = acquireSrcSlot(vm, output_bits, srcMem, &srcSlot);
    if (mapStart) NabuPerf::elapsed(NabuPerf::Source, mapStart, mach_absolute_time());
    if (st != kIOReturnSuccess || !srcSlot) {
        return st ? st : kIOReturnNoResources;
    }

    const uint32_t rotEnum = getGpuRotEnum();
    uint32_t words[128] = {};
    const size_t wordCount = buildA640RotateBlitPackets(
        words, sizeof(words) / sizeof(words[0]),
        srcSlot->iova, srcStride, srcW, srcH,
        dstSlot.iova, dstStride, rotEnum);
    if (!wordCount) {
        return kIOReturnBadArgument;
    }

    const uint64_t srcHandle = srcSlot->handle;
    const uint64_t dstHandle = dstSlot.handle;

    st = vm->holdJob(srcHandle);
    if (st != kIOReturnSuccess) {
        return st;
    }
    st = vm->holdJob(dstHandle);
    if (st != kIOReturnSuccess) {
        (void)vm->retireJobAfterCompletion(srcHandle);
        return st;
    }

    uint32_t fence = 0;
    st = ring->submitFramed(words, wordCount, &fence);
    if (st != kIOReturnSuccess || fence == 0u) {
        if (!ring->poisoned() && fence == 0u) {
            (void)vm->retireJobAfterCompletion(dstHandle);
            (void)vm->retireJobAfterCompletion(srcHandle);
        }
        return st ? st : kIOReturnIOError;
    }

    // Wait up to 100 ms in 2 ms safety slices (woken immediately by Adreno 640 HW IRQ).
    gBlit.busy = true;
    uint64_t deadline = 0;
    clock_interval_to_deadline(kBlitTimeoutUs, kMicrosecondScale, &deadline);
    IOReturn waitSt = kIOReturnTimeout;
    for (;;) {
        waitSt = pollLocked(fence);
        if (waitSt != kIOReturnTimeout) {
            break;
        }
        if (mach_absolute_time() >= deadline) {
            waitSt = kIOReturnTimeout;
            break;
        }
        uint64_t slice = 0;
        clock_interval_to_deadline(kBlitPollSliceUs, kMicrosecondScale, &slice);
        if (slice > deadline) {
            slice = deadline;
        }
        const int awakened = IOLockSleepDeadline(lock, completionEvent, slice, THREAD_ABORTSAFE);
        if (awakened == THREAD_TIMED_OUT) {
            if (mach_absolute_time() >= deadline) {
                waitSt = pollLocked(fence);
                break;
            }
            continue;
        }
        if (awakened != THREAD_AWAKENED) {
            waitSt = pollLocked(fence);
            if (waitSt == kIOReturnTimeout) {
                waitSt = kIOReturnAborted;
            }
            break;
        }
    }
    gBlit.busy = false;

    if (waitSt != kIOReturnSuccess) {
        NabuPerf::error(NabuPerf::stats.rotateError);
        // Keep job handles held until the fence is actually observed complete.
        gBlit.pendingFence = fence;
        gBlit.pendingSrcHandle = srcHandle;
        gBlit.pendingDstHandle = dstHandle;
        return waitSt;
    }

    (void)vm->retireJobAfterCompletion(dstHandle);
    (void)vm->retireJobAfterCompletion(srcHandle);

    uint64_t dtNs = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - t0, &dtNs);
    const uint64_t dtUs = dtNs / 1000ULL;
    if (NabuPerf::active()) NabuPerf::record(NabuPerf::Rotate, dtUs);
    if (outBlitUs) *outBlitUs = dtUs;

    if (!gBlit.loggedFirst) {
        gBlit.loggedFirst = true;
        IOLog("NabuGPU: A640 A2D HW rotate-blit ACTIVE %ux%u(stride=%u)->%ux%u(stride=%u) rot=%u src=0x%llx(sh=%u) dst[%d]=0x%llx us=%llu fence=%u\n",
              srcW, srcH, srcStride, srcH, srcW, dstStride, rotEnum,
              (unsigned long long)srcSlot->iova, srcSlot->shareability,
              dstBufIdx, (unsigned long long)dstSlot.iova,
              (unsigned long long)dtUs, fence);
    }
    return kIOReturnSuccess;
}

namespace {

using AsyncBlitDoneFn = void (*)(void *ctx, IOReturn status, int dstBufIdx, uint64_t blitUs);

struct AsyncBlitJob {
    NativeAdrenoVm *vm = nullptr;
    IOLock *gpuLock = nullptr;
    uint32_t *completionEvent = nullptr;
    IOReturn (*pollLocked)(uint32_t fence) = nullptr;
    IOMemoryDescriptor *srcMem = nullptr;
    uint64_t srcHandle = 0;
    uint64_t dstHandle = 0;
    uint64_t srcIova = 0;
    uint64_t dstIova = 0;
    uint64_t t0 = 0;
    uint32_t fence = 0;
    uint32_t srcW = 0;
    uint32_t srcH = 0;
    uint32_t srcStride = 0;
    uint32_t dstStride = 0;
    uint32_t rotEnum = 0;
    unsigned srcSh = 2;
    int dstBufIdx = -1;
    AsyncBlitDoneFn callback = nullptr;
    void *callbackCtx = nullptr;
};

struct AsyncBlitWorker {
    IOLock *lock = nullptr;
    uint32_t event = 0;
    bool started = false;
    bool pending = false;
    AsyncBlitJob job;
};

static AsyncBlitWorker gAsync;

static void asyncBlitWaitThread(void *, wait_result_t)
{
    for (;;) {
        IOLockLock(gAsync.lock);
        while (!gAsync.pending) {
            IOLockSleep(gAsync.lock, &gAsync.event, THREAD_UNINT);
        }
        AsyncBlitJob job = gAsync.job;
        gAsync.pending = false;
        IOLockUnlock(gAsync.lock);

        IOLockLock(job.gpuLock);
        uint64_t deadline = 0;
        clock_interval_to_deadline(kBlitTimeoutUs, kMicrosecondScale, &deadline);
        IOReturn waitSt = kIOReturnTimeout;
        for (;;) {
            waitSt = job.pollLocked(job.fence);
            if (waitSt != kIOReturnTimeout) {
                break;
            }
            if (mach_absolute_time() >= deadline) {
                waitSt = kIOReturnTimeout;
                break;
            }
            uint64_t slice = 0;
            clock_interval_to_deadline(kBlitPollSliceUs, kMicrosecondScale, &slice);
            if (slice > deadline) {
                slice = deadline;
            }
            const int awakened = IOLockSleepDeadline(job.gpuLock, job.completionEvent, slice, THREAD_ABORTSAFE);
            if (awakened == THREAD_TIMED_OUT) {
                if (mach_absolute_time() >= deadline) {
                    waitSt = job.pollLocked(job.fence);
                    break;
                }
                continue;
            }
            if (awakened != THREAD_AWAKENED) {
                waitSt = job.pollLocked(job.fence);
                if (waitSt == kIOReturnTimeout) {
                    waitSt = kIOReturnAborted;
                }
                break;
            }
        }

        uint64_t dtUs = 0;
        if (waitSt == kIOReturnSuccess) {
            (void)job.vm->retireJobAfterCompletion(job.dstHandle);
            (void)job.vm->retireJobAfterCompletion(job.srcHandle);
            uint64_t dtNs = 0;
            absolutetime_to_nanoseconds(mach_absolute_time() - job.t0, &dtNs);
            dtUs = dtNs / 1000ULL;
            if (NabuPerf::active()) NabuPerf::record(NabuPerf::Rotate, dtUs);
            if (!gBlit.loggedFirst) {
                gBlit.loggedFirst = true;
                IOLog("NabuGPU: A640 A2D HW rotate-blit ASYNC ACTIVE %ux%u(stride=%u)->%ux%u(stride=%u) rot=%u src=0x%llx(sh=%u) dst[%d]=0x%llx us=%llu fence=%u\n",
                      job.srcW, job.srcH, job.srcStride, job.srcH, job.srcW, job.dstStride, job.rotEnum,
                      (unsigned long long)job.srcIova, job.srcSh,
                      job.dstBufIdx, (unsigned long long)job.dstIova,
                      (unsigned long long)dtUs, job.fence);
            }
        } else {
            NabuPerf::error(NabuPerf::stats.rotateError);
            gBlit.pendingFence = job.fence;
            gBlit.pendingSrcHandle = job.srcHandle;
            gBlit.pendingDstHandle = job.dstHandle;
        }
        gBlit.busy = false;
        IOLockUnlock(job.gpuLock);

        if (job.srcMem) {
            job.srcMem->release();
        }
        if (job.callback) {
            job.callback(job.callbackCtx, waitSt, job.dstBufIdx, dtUs);
        }
    }
}

static bool ensureAsyncWorker()
{
    if (gAsync.started) {
        return true;
    }
    if (!gAsync.lock) {
        gAsync.lock = IOLockAlloc();
        if (!gAsync.lock) {
            return false;
        }
    }
    thread_t th = THREAD_NULL;
    if (kernel_thread_start(asyncBlitWaitThread, nullptr, &th) != KERN_SUCCESS || th == THREAD_NULL) {
        return false;
    }
    thread_deallocate(th);
    gAsync.started = true;
    return true;
}

} // namespace

extern "C" IOReturn nabu_gpu_rotate_blit_async_locked(
    NativeAdrenoVm *vm, NativeAdrenoRing *ring, NativeAdrenoSubmit *submit,
    IOLock *lock, uint32_t *completionEvent, uint32_t output_bits,
    IOReturn (*pollLocked)(uint32_t fence),
    IOMemoryDescriptor *srcMem, uint32_t srcStride, uint32_t srcW, uint32_t srcH,
    int dstBufIdx, uint32_t dstStride,
    void (*callback)(void *ctx, IOReturn status, int dstBufIdx, uint64_t blitUs),
    void *callbackCtx)
{
    if (!vm || !ring || !submit || !lock || !completionEvent || !pollLocked || !srcMem || !callback) {
        return kIOReturnBadArgument;
    }
    if (gBlit.busy) {
        return kIOReturnBusy;
    }
    if (!srcW || !srcH || srcW > 16384u || srcH > 16384u ||
        (srcStride & 63u) != 0u || (dstStride & 63u) != 0u ||
        srcStride < srcW * 4u || dstStride < srcH * 4u ||
        uint64_t(srcStride) * srcH > srcMem->getLength()) {
        static uint32_t sGeomFailLog;
        const uint32_t fn = __atomic_fetch_add(&sGeomFailLog, 1u, __ATOMIC_RELAXED);
        if (fn < 8u) {
            IOLog("NabuGPU: rotate-blit async geom fail #%u %ux%u srcStride=%u dstStride=%u memLen=%llu\n",
                  fn + 1u, srcW, srcH, srcStride, dstStride, (unsigned long long)srcMem->getLength());
        }
        return kIOReturnBadArgument;
    }
    if (!ensureAsyncWorker()) {
        return kIOReturnNoResources;
    }

    // Drain any previously timed-out blit before issuing a new one.
    if (gBlit.pendingFence != 0u) {
        const IOReturn pendSt = pollLocked(gBlit.pendingFence);
        if (pendSt != kIOReturnSuccess) {
            return pendSt;
        }
        if (gBlit.pendingSrcHandle) {
            (void)vm->retireJobAfterCompletion(gBlit.pendingSrcHandle);
            gBlit.pendingSrcHandle = 0;
        }
        if (gBlit.pendingDstHandle) {
            (void)vm->retireJobAfterCompletion(gBlit.pendingDstHandle);
            gBlit.pendingDstHandle = 0;
        }
        gBlit.pendingFence = 0;
    }

    // Drain all queued scheduler jobs onto the hardware ring before issuing CP_BLIT.
    const uint64_t drainStart = NabuPerf::active() ? mach_absolute_time() : 0;
    const IOReturn drainSt = drainSchedulerQueuedLocked(submit, lock, completionEvent);
    if (drainStart) NabuPerf::elapsed(NabuPerf::Drain, drainStart, mach_absolute_time());
    if (drainSt != kIOReturnSuccess) {
        return drainSt;
    }

    const uint64_t t0 = mach_absolute_time();

    IOReturn st = ensureDstMapped(vm, output_bits, dstBufIdx);
    if (st != kIOReturnSuccess) {
        return st;
    }
    const DstSlot &dstSlot = gBlit.dst[dstBufIdx];
    if (uint64_t(dstStride) * srcW > dstSlot.mem.bytes()) {
        return kIOReturnBadArgument;
    }

    SrcSlot *srcSlot = nullptr;
    const uint64_t mapStart = NabuPerf::active() ? mach_absolute_time() : 0;
    st = acquireSrcSlot(vm, output_bits, srcMem, &srcSlot);
    if (mapStart) NabuPerf::elapsed(NabuPerf::Source, mapStart, mach_absolute_time());
    if (st != kIOReturnSuccess || !srcSlot) {
        return st ? st : kIOReturnNoResources;
    }

    const uint32_t rotEnum = getGpuRotEnum();
    uint32_t words[128] = {};
    const size_t wordCount = buildA640RotateBlitPackets(
        words, sizeof(words) / sizeof(words[0]),
        srcSlot->iova, srcStride, srcW, srcH,
        dstSlot.iova, dstStride, rotEnum);
    if (!wordCount) {
        return kIOReturnBadArgument;
    }

    const uint64_t srcHandle = srcSlot->handle;
    const uint64_t dstHandle = dstSlot.handle;

    st = vm->holdJob(srcHandle);
    if (st != kIOReturnSuccess) {
        return st;
    }
    st = vm->holdJob(dstHandle);
    if (st != kIOReturnSuccess) {
        (void)vm->retireJobAfterCompletion(srcHandle);
        return st;
    }

    uint32_t fence = 0;
    st = ring->submitFramed(words, wordCount, &fence);
    if (st != kIOReturnSuccess || fence == 0u) {
        if (!ring->poisoned() && fence == 0u) {
            (void)vm->retireJobAfterCompletion(dstHandle);
            (void)vm->retireJobAfterCompletion(srcHandle);
        }
        return st ? st : kIOReturnIOError;
    }

    srcMem->retain();
    gBlit.busy = true;

    AsyncBlitJob job;
    job.vm = vm;
    job.gpuLock = lock;
    job.completionEvent = completionEvent;
    job.pollLocked = pollLocked;
    job.srcMem = srcMem;
    job.srcHandle = srcHandle;
    job.dstHandle = dstHandle;
    job.srcIova = srcSlot->iova;
    job.dstIova = dstSlot.iova;
    job.t0 = t0;
    job.fence = fence;
    job.srcW = srcW;
    job.srcH = srcH;
    job.srcStride = srcStride;
    job.dstStride = dstStride;
    job.rotEnum = rotEnum;
    job.srcSh = srcSlot->shareability;
    job.dstBufIdx = dstBufIdx;
    job.callback = callback;
    job.callbackCtx = callbackCtx;

    IOLockLock(gAsync.lock);
    gAsync.job = job;
    gAsync.pending = true;
    IOLockWakeup(gAsync.lock, &gAsync.event, true);
    IOLockUnlock(gAsync.lock);
    return kIOReturnSuccess;
}
