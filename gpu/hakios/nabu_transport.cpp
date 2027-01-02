// SPDX-License-Identifier: MIT
// Adapted from buhuo666/xiaomi-pad5-nabu-ipad-os@15156c9d5699f5f5ba52dfc30bf9a310e10fea9d
// experiments/hakios (HakiOS authors). See LICENSE.
// Based on src/nabu_transport004.cpp. This port uses the macOS ABI v2
// fixed submit record and CPU map tokens, never the iPadOS async selectors.
#include "nabu_transport.hpp"
#include <iterator>
#include <limits>

using namespace hakios::metal;
namespace hackios {
static_assert(NativeAdrenoAbiVersion == 2, "review nabu user-client ABI");
NabuTransport::NabuTransport(std::unique_ptr<NativeApi> api) : api_(std::move(api)) {}

NabuTransport::~NabuTransport() {
    for (auto &entry : buffers_) {
        auto &bo = entry.second;
        if (bo.mapId && bo.cpu) api_->unmapToken(bo.mapId, bo.cpu);
        if (bo.surfaceOwner) api_->releaseSurface(bo.surfaceOwner);
    }
    // Closing the connection releases outstanding queues and BOs.
}

int NabuTransport::initialize(std::string* why) {
    if (!api_ || !why || ready_) return EINVAL;
    int error = api_->call(NativeAdrenoMethodQuery, nullptr, 0, &params_, sizeof(params_));
    if (error || params_.abi_version != NativeAdrenoAbiVersion ||
        !(params_.flags & NativeAdrenoParamsOwnedCoherent) || params_.max_bo_bytes < 4096) {
        *why = "Expected coherent macOS A640 ABI v2";
        return error ? error : ENOTSUP;
    }
    error = api_->call(NativeAdrenoMethodGetDeviceInfo, nullptr, 0, &info_, sizeof(info_));
    if (error || info_.chip_id != 0x06040001 || !(info_.flags & NativeAdrenoDeviceClientIova) ||
        !info_.va_start || !info_.va_size || ((info_.va_start | info_.va_size) & 4095) ||
        info_.va_size > UINT64_MAX - info_.va_start) {
        *why = "Invalid A640 device or client address window";
        return error ? error : ENOTSUP;
    }
    free_.emplace(info_.va_start,info_.va_size);
    ready_ = true;
    return 0;
}

uint64_t NabuTransport::reserve(uint64_t bytes) {
    for (auto it = free_.begin(); it != free_.end(); ++it) {
        if (it->second < bytes) continue;
        uint64_t at = it->first, left = it->second-bytes;
        free_.erase(it);
        if (left) free_.emplace(at+bytes,left);
        return at;
    }
    return 0;
}
void NabuTransport::release(uint64_t at,uint64_t bytes) {
    auto next = free_.lower_bound(at);
    if (next != free_.begin()) {
        auto prev = std::prev(next);
        if (prev->first+prev->second == at) { at=prev->first; bytes+=prev->second; free_.erase(prev); }
    }
    next=free_.lower_bound(at);
    if (next!=free_.end() && at+bytes==next->first) { bytes+=next->second;free_.erase(next); }
    free_.emplace(at,bytes);
}

int NabuTransport::wait(uint64_t fence,const MsmTimespec& deadline) {
    if (!fence) return 0;
    if (deadline.seconds < 0 || deadline.nanoseconds < 0 || deadline.nanoseconds >= 1000000000 ||
        uint64_t(deadline.seconds) > uint64_t(INT64_MAX-999999999)/1000000000) return EINVAL;
    int64_t at=deadline.seconds*1000000000+deadline.nanoseconds,now=api_->nowNs();
    NativeAdrenoAbiWaitFence w{fence,uint64_t(at>now ? at-now : 0)};
    int e=api_->call(NativeAdrenoMethodWaitFence,&w,sizeof(w),nullptr,0);
    if (!e) std::atomic_thread_fence(std::memory_order_acquire);
    return e;
}

int NabuTransport::call(uint32_t request,void* data,size_t size) {
    std::unique_lock<std::mutex> lock(mutex_);
    if (!ready_) return ENODEV;
    if (!data) return EINVAL;
#define RECORD(Type) if (size != sizeof(Type)) return EINVAL; auto& r=*static_cast<Type*>(data)
    switch(request) {
    case kGetParam: {
        RECORD(MsmParam);
        if (r.pipe!=kPipe3D) return EINVAL;
        switch(r.param) {
        case kParamChipId:r.value=info_.chip_id;return 0;
        case kParamGpuId:r.value=640;return 0;
        case kParamGmemSize:r.value=info_.gmem_bytes;return 0;
        case kParamGmemBase:r.value=info_.gmem_base;return 0;
        case kParamHighestBankBit:r.value=info_.highest_bank_bit;return 0;
        case kParamUbwcSwizzle:r.value=info_.ubwc_swizzle;return 0;
        case kParamMacrotileMode:r.value=info_.macrotile_mode;return 0;
        case kParamPriorities:r.value=1;return 0;
        case kParamPpPgtable:r.value=1;return 0;
        case kParamFaults:case kParamSuspends: {
            NativeAdrenoAbiStatus s{};
            int e=api_->call(NativeAdrenoMethodGetStatus,nullptr,0,&s,sizeof(s));
            if (!e) r.value=r.param==kParamFaults?s.faults:s.suspends;
            return e;
        }
        case kParamTimestamp: {
            NativeAdrenoAbiTimestamp t{};
            int e=api_->call(NativeAdrenoMethodGetTimestamp,nullptr,0,&t,sizeof(t));
            if (!e) r.value=t.ticks;
            return e;
        }
        default:return ENOTSUP;
        }
    }
    case kGemNew: {
        RECORD(MsmGemNew);
        if (!nextBuffer_ || nextBuffer_ == kHakiosDescribe) return EOVERFLOW;
        if (!r.size || r.size%4096 || r.size>params_.max_bo_bytes ||
            (r.flags & ~(kBoWriteCombined|kBoGpuReadOnly))) return EINVAL;
        uint64_t at=reserve(r.size);
        if (!at) return ENOMEM;
        NativeAdrenoAbiBoAlloc q{r.size,12,0}; // Backing/cache attributes are selected by the current kernel.
        NativeAdrenoAbiBoAllocReply out{};
        int e=api_->call(NativeAdrenoMethodBoAlloc,&q,sizeof(q),&out,sizeof(out));
        if (e) {release(at,r.size);return e;}
        NativeAdrenoAbiBoMap m{out.handle,at,3,0,2,0};
        NativeAdrenoAbiBoMapReply mapped{};
        e=api_->call(NativeAdrenoMethodBoMap,&m,sizeof(m),&mapped,sizeof(mapped));
        if (e || mapped.iova != at) {
            NativeAdrenoAbiBoFree f{out.handle};
            api_->call(NativeAdrenoMethodBoFree,&f,sizeof(f),nullptr,0);
            release(at,r.size);return e ? e : EIO;
        }
        r.handle=nextBuffer_++;
        buffers_.emplace(r.handle,Buffer{out.handle,r.size,at});
        return 0;
    }
    case kGemInfo: {
        RECORD(MsmGemInfo);
        auto it=buffers_.find(r.handle);
        if (it==buffers_.end()) return ENOENT;
        if (r.info!=kInfoGetIova) return ENOTSUP;
        r.value=it->second.iova;return 0;
    }
    case kGemClose: {
        RECORD(DrmGemClose);
        auto it=buffers_.find(r.handle);
        if (it==buffers_.end()) return ENOENT;
        if (it->second.mapId || (it->second.cpu && !it->second.surfaceOwner)) return EBUSY;
        NativeAdrenoAbiBoFree f{it->second.native};
        int e=api_->call(NativeAdrenoMethodBoFree,&f,sizeof(f),nullptr,0);
        if (!e) {
            if(it->second.surfaceOwner) api_->releaseSurface(it->second.surfaceOwner);
            release(it->second.iova,it->second.bytes);buffers_.erase(it);
        }
        return e;
    }
    case kSubmitQueueNew: {
        RECORD(MsmSubmitQueue);
        if (!nextQueue_) return EOVERFLOW;
        if (r.flags || r.prio) return ENOTSUP;
        NativeAdrenoAbiQueue q{0};NativeAdrenoAbiQueueReply out{};
        int e=api_->call(NativeAdrenoMethodCreateQueue,&q,sizeof(q),&out,sizeof(out));
        if (!e) {r.id=nextQueue_++;queues_.emplace(r.id,out.queue);}
        return e;
    }
    case kSubmitQueueClose: {
        RECORD(uint32_t);
        auto it=queues_.find(r);if(it==queues_.end())return ENOENT;
        NativeAdrenoAbiQueue q{it->second};
        int e=api_->call(NativeAdrenoMethodCloseQueue,&q,sizeof(q),nullptr,0);
        if(!e)queues_.erase(it);
        return e;
    }
    case kGemSubmit: {RECORD(MsmGemSubmit);return submit(r);}
    case kWaitFence: {
        RECORD(MsmWaitFence);
        if (r.flags || !r.fence || !queues_.count(r.queueid)) return EINVAL;
        auto fence = r.fence;
        auto timeout = r.timeout;
        lock.unlock();
        return wait(fence, timeout);
    }
    case kGemCpuPrep: {
        RECORD(MsmGemCpuPrep);
        auto it=buffers_.find(r.handle);if(it==buffers_.end())return ENOENT;
        auto f=it->second.lastFence;auto timeout=r.timeout;lock.unlock();return wait(f,timeout);
    }
    case kGemCpuFini: {
        RECORD(MsmGemCpuFini);
        if(!buffers_.count(r.handle))return ENOENT;
        std::atomic_thread_fence(std::memory_order_release);return 0;
    }
    case kHakiosSurface: {
        RECORD(HakiosSurface);
        if (!(params_.flags & NativeAdrenoParamsHostImport) || !r.surface) return ENOTSUP;
        NativeApi::Surface view{};
        int e=api_->surface(r.surface,&view);if(e)return e;
        uintptr_t base=reinterpret_cast<uintptr_t>(view.pixels)&~uintptr_t(4095);
        uint32_t offset=uint32_t(reinterpret_cast<uintptr_t>(view.pixels)-base);
        if (!base || !view.owner || !view.bytes || view.bytes > params_.max_bo_bytes ||
            view.bytes > UINT64_MAX-offset-4095) {
            api_->releaseSurface(view.owner);return EINVAL;
        }
        uint64_t bytes=(view.bytes+offset+4095)&~uint64_t(4095);
        if (bytes > params_.max_bo_bytes || base > UINT64_MAX - bytes ||
            !nextBuffer_ || nextBuffer_ == kHakiosDescribe) {
            api_->releaseSurface(view.owner);
            return EOVERFLOW;
        }
        r.size=bytes;r.offset=offset;r.rowBytes=view.rowBytes;r.width=view.width;r.height=view.height;r.pixelFormat=view.format;r.planes=view.planes;
        if(r.handle==kHakiosDescribe) {api_->releaseSurface(view.owner);return 0;}
        for(const auto& item:buffers_) if(item.second.surfaceId==r.surface) {
            r.handle=item.first;api_->releaseSurface(view.owner);return 0;
        }
        uint64_t at=reserve(bytes);
        if(!at) {api_->releaseSurface(view.owner);return ENOMEM;}
        NativeAdrenoAbiBoImport q{base,bytes};NativeAdrenoAbiBoAllocReply reply{};
        e=api_->call(NativeAdrenoMethodBoImport,&q,sizeof(q),&reply,sizeof(reply));
        if(e) {release(at,bytes);api_->releaseSurface(view.owner);return e;}
        NativeAdrenoAbiBoMap m{reply.handle,at,3,0,2,0};NativeAdrenoAbiBoMapReply mapped{};
        e=api_->call(NativeAdrenoMethodBoMap,&m,sizeof(m),&mapped,sizeof(mapped));
        if(e || mapped.iova != at) {
            NativeAdrenoAbiBoFree f{reply.handle};api_->call(NativeAdrenoMethodBoFree,&f,sizeof(f),nullptr,0);
            release(at,bytes);api_->releaseSurface(view.owner);return e ? e : EIO;
        }
        r.handle=nextBuffer_++;
        Buffer b{reply.handle,bytes,at};b.cpu=reinterpret_cast<void*>(base);b.surfaceOwner=view.owner;b.surfaceId=r.surface;b.surfaceOffset=offset;
        buffers_.emplace(r.handle,b);return 0;
    }
    default:return ENOTSUP;
    }
#undef RECORD
}

void* NabuTransport::map(uint32_t handle,uint64_t size) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it=buffers_.find(handle);if(it==buffers_.end() || it->second.bytes!=size)return nullptr;
    auto& b=it->second;if(b.cpu)return b.cpu;
    if (b.mapId) return nullptr;
    NativeAdrenoAbiBoCpuMap q{b.native};
    NativeAdrenoAbiBoCpuMapReply reply{};
    if (api_->call(NativeAdrenoMethodBoCpuMap, &q, sizeof(q), &reply, sizeof(reply))) return nullptr;
    b.mapId = reply.token;
    if (reply.bytes == size && reply.token) b.cpu = api_->mapToken(reply.token, size);
    if (!b.cpu) {
        NativeAdrenoAbiBoCpuUnmap drop{b.native, reply.token, 0};
        if (!api_->call(NativeAdrenoMethodBoCpuUnmap, &drop, sizeof(drop), nullptr, 0))
            b.mapId = 0;
    }
    return b.cpu;
}

void NabuTransport::unmap(uint32_t handle, void *address) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = buffers_.find(handle);
    if (it == buffers_.end()) return;
    auto &b = it->second;
    if (!address || b.cpu != address || b.surfaceOwner || !b.mapId) return;
    if (api_->unmapToken(b.mapId, address)) return;
    b.cpu = nullptr;
    NativeAdrenoAbiBoCpuUnmap drop{b.native, b.mapId, 0};
    if (!api_->call(NativeAdrenoMethodBoCpuUnmap, &drop, sizeof(drop), nullptr, 0))
        b.mapId = 0;
}

int NabuTransport::submit(MsmGemSubmit& r) {
    const auto queue = queues_.find(r.queueid);
    if (queue == queues_.end() || r.flags != kPipe3D || r.nr_in_syncobjs || r.nr_out_syncobjs ||
        !r.nr_bos || !r.nr_cmds || r.nr_bos > 4096 || r.nr_cmds > NativeAdrenoAbiMaxBuffers ||
        !r.bos || !r.cmds) return EINVAL;
    const auto *bos = reinterpret_cast<const MsmSubmitBo*>(uintptr_t(r.bos));
    const auto *cmds = reinterpret_cast<const MsmSubmitCmd*>(uintptr_t(r.cmds));
    for (uint32_t i = 0; i < r.nr_bos; ++i) {
        if (!buffers_.count(bos[i].handle) || !bos[i].flags ||
            (bos[i].flags & ~(kSubmitBoRead | kSubmitBoWrite))) return EINVAL;
    }
    // The unscoped ABI performs import maintenance for the entire client.
    NativeAdrenoAbiSubmit packet{};
    packet.queue = queue->second;
    packet.buffer_count = r.nr_cmds;
    for (uint32_t i = 0; i < r.nr_cmds; ++i) {
        const auto &cmd = cmds[i];
        if (cmd.type != kSubmitCmdBuf || cmd.submit_idx >= r.nr_bos || cmd.nr_relocs ||
            !cmd.size || ((cmd.submit_offset | cmd.size) & 3u)) return EINVAL;
        const auto &desc = bos[cmd.submit_idx];
        const auto &bo = buffers_.at(desc.handle);
        if (!(desc.flags & kSubmitBoRead) || bo.surfaceOwner || cmd.submit_offset > bo.bytes ||
            cmd.size > bo.bytes - cmd.submit_offset) return EINVAL;
        packet.buffers[i] = {bo.native, bo.iova + cmd.submit_offset, cmd.size};
    }
    std::atomic_thread_fence(std::memory_order_release);
    NativeAdrenoAbiSubmitReply reply{};
    int err = api_->call(NativeAdrenoMethodSubmit, &packet, sizeof(packet), &reply, sizeof(reply));
    // The local user client issues and accepts 32-bit CP timestamps.
    if (err || !reply.fence || reply.fence > UINT32_MAX) return err ? err : EIO;
    r.fence = static_cast<uint32_t>(reply.fence);
    r.fence_fd = -1;
    for (uint32_t i = 0; i < r.nr_bos; ++i) buffers_.at(bos[i].handle).lastFence = reply.fence;
    return 0;
}
} // namespace hackios
