// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>

// NativeLegacyDisplay.cpp at GopFramebuffer 46de7847.
struct NativeAdrenoSurfaceFenceInfo {
    uint32_t global_submitted;
    uint32_t global_retired;
    uint32_t ring_done[2];
    uint32_t surf_target[2];
    uint32_t recovery_epoch;
    uint32_t detail_state;
    uint32_t flags;
};
static_assert(sizeof(NativeAdrenoSurfaceFenceInfo)==36,"GOP fence ABI");

extern "C" unsigned nabu_a640_display_snapshot(uint32_t *,uint32_t *,uint32_t *,uint32_t *,uint32_t *);

static inline bool nabuGopSnapshot(NativeAdrenoSurfaceFenceInfo &info,
    uint32_t &windowSubmits,uint32_t &windowFence)
{
    info={};
    info.detail_state=nabu_a640_display_snapshot(&info.global_submitted,&info.global_retired,
        &info.recovery_epoch,&windowSubmits,&windowFence);
    // This A640 has one ring and no per-surface producer index. Bit 0 forces
    // GOP to wait for its captured global target instead of empty surf_target[].
    info.flags=1;
    info.ring_done[0]=info.global_retired;
    return info.detail_state==0 || info.detail_state==2;
}

extern "C" bool native_adreno_surface_fence(uint64_t,uint64_t,uint64_t,NativeAdrenoSurfaceFenceInfo *info)
{
    uint32_t count,fence;
    return info && nabuGopSnapshot(*info,count,fence);
}

extern "C" bool native_adreno_fences_detail(uint32_t *submitted,uint32_t *retired,uint32_t *detail)
{
    NativeAdrenoSurfaceFenceInfo info;
    uint32_t count,fence;
    const bool known=nabuGopSnapshot(info,count,fence);
    if(submitted)*submitted=info.global_submitted;
    if(retired)*retired=info.global_retired;
    if(detail) {
        detail[0]=info.ring_done[0];
        detail[1]=info.ring_done[1];
        detail[2]=info.detail_state;
    }
    return known;
}

extern "C" bool native_adreno_fences(uint32_t *submitted,uint32_t *retired)
{
    return native_adreno_fences_detail(submitted,retired,nullptr);
}
