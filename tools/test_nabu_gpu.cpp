// SPDX-License-Identifier: MIT
#include <cassert>
#include "../package/NabuGopFence.h"
#include "../gpu/upstream/Adreno6xx/NabuGpuBackingCachePolicy.h"

static unsigned state;
extern "C" unsigned nabu_a640_display_snapshot(uint32_t *issued,uint32_t *retired,
    uint32_t *epoch,uint32_t *count,uint32_t *fence)
{
    *issued=state==2?42:0;
    *retired=state==2?40:0;
    *epoch=1;
    *count=7;
    *fence=42;
    return state;
}

int main()
{
    NativeAdrenoSurfaceFenceInfo info{};
    uint32_t issued, retired, detail[3];
    for(state=0; state<4; ++state) {
        const bool ok=state==0 || state==2;
        assert(native_adreno_surface_fence(0,0,0,&info)==ok);
        assert(native_adreno_fences_detail(&issued,&retired,detail)==ok);
        assert(native_adreno_fences(&issued,&retired)==ok);
        assert(detail[2]==state && info.flags==1 && info.detail_state==state);
        assert(info.global_submitted==issued && info.global_retired==retired);
        assert(state==2 ? issued==42 && retired==40 : issued==0 && retired==0);
    }
    assert(!native_adreno_surface_fence(0,0,0,nullptr));
    struct Entry { size_t bytes; uint64_t seq; bool valid; };
    const size_t large=NabuGpuBackingCacheLargeBytes;
    const Entry entries[]={{large,1,true},{4096,3,true},{4096,2,true},{4096,4,false}};
    auto valid=[](Entry e){return e.valid;};
    auto bytes=[](Entry e){return e.bytes;};
    auto seq=[](Entry e){return e.seq;};
    assert(NabuGpuSelectBackingEvict(entries,4,4096,valid,bytes,seq)==2);
    assert(NabuGpuSelectBackingEvict(entries,4,large,valid,bytes,seq)==2);
    assert(NabuGpuSelectBackingEvict(entries,1,4096,valid,bytes,seq)==1);
    assert(NabuGpuSelectBackingEvict(entries,1,large,valid,bytes,seq)==0);
    assert(NabuGpuSelectBackingReuse(entries,4,valid,seq)==1);
    assert(NabuGpuSelectBackingReuse(entries+3,1,valid,seq)==1);
    static_assert(1600*2560*8<=NabuGpuBackingCacheObjectBytes,"RGBA16F");
}
