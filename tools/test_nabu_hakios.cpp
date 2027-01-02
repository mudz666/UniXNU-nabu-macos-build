// SPDX-License-Identifier: MIT
#include "../gpu/hakios/nabu_transport.hpp"
#include <cassert>
#include <cstdio>

using namespace hakios::metal;
struct SimulatedA640 final : hackios::NativeApi {
    uint32_t version = 2;
    uint32_t chip = 0x06040001;
    int submitted = 0, leases = 0;
    bool failMap = false;
    uint8_t page[4096]{};
    int64_t nowNs() override { return 5; }
    void *mapToken(uint32_t token, uint64_t size) override {
        assert(token == 9 && size == sizeof page);
        return failMap ? nullptr : page;
    }
    int unmapToken(uint32_t token, void *addr) override {
        assert(token == 9 && addr == page);
        return 0;
    }
    int call(uint32_t method, const void *in, size_t n, void *out, size_t bytes) override {
        switch (method) {
        case NativeAdrenoMethodQuery:
            assert(bytes == sizeof(NativeAdrenoAbiParams));
            *static_cast<NativeAdrenoAbiParams*>(out) = {version, 36, 40, NativeAdrenoParamsOwnedCoherent, 4096};
            break;
        case NativeAdrenoMethodGetDeviceInfo: {
            auto *info = static_cast<NativeAdrenoAbiDeviceInfo*>(out);
            info->chip_id = chip;
            info->flags = NativeAdrenoDeviceClientIova;
            info->va_start = 0x10000;
            info->va_size = 0x10000;
            break;
        }
        case NativeAdrenoMethodCreateQueue:
            static_cast<NativeAdrenoAbiQueueReply*>(out)->queue = 7;
            break;
        case NativeAdrenoMethodBoAlloc:
            static_cast<NativeAdrenoAbiBoAllocReply*>(out)->handle = 12;
            break;
        case NativeAdrenoMethodBoMap:
            assert(static_cast<const NativeAdrenoAbiBoMap*>(in)->iova == 0x10000);
            static_cast<NativeAdrenoAbiBoMapReply*>(out)->iova = 0x10000;
            break;
        case NativeAdrenoMethodBoCpuMap:
            ++leases;
            *static_cast<NativeAdrenoAbiBoCpuMapReply*>(out) = {9, 0, 4096};
            break;
        case NativeAdrenoMethodBoCpuUnmap:
            assert(static_cast<const NativeAdrenoAbiBoCpuUnmap*>(in)->token == 9);
            --leases;
            break;
        case NativeAdrenoMethodSubmit: {
            assert(n == sizeof(NativeAdrenoAbiSubmit));
            auto &r = *static_cast<const NativeAdrenoAbiSubmit*>(in);
            assert(r.queue == 7 && r.buffer_count == 1 && r.buffers[0].handle == 12);
            assert(r.buffers[0].iova == 0x10004 && r.buffers[0].bytes == 4);
            static_cast<NativeAdrenoAbiSubmitReply*>(out)->fence = 123;
            ++submitted;
            break;
        }
        case NativeAdrenoMethodWaitFence: {
            auto &wait = *static_cast<const NativeAdrenoAbiWaitFence*>(in);
            assert(wait.fence == 123 && wait.timeout_ns == 95);
            break;
        }
        case NativeAdrenoMethodBoFree:
        case NativeAdrenoMethodCloseQueue:
            break;
        default: assert(false); return EINVAL;
        }
        return 0;
    }
};

int main() {
    auto api = std::make_unique<SimulatedA640>();
    auto *gpu = api.get();
    hackios::NabuTransport t(std::move(api));
    std::string error;
    gpu->version = 1;
    assert(t.initialize(&error) == ENOTSUP);
    gpu->version = 2;
    gpu->chip = 0;
    assert(t.initialize(&error) == ENOTSUP);
    gpu->chip = 0x06040001;
    assert(t.initialize(&error) == 0);
    MsmSubmitQueue q{};
    assert(!t.call(kSubmitQueueNew, &q, sizeof q));
    MsmGemNew bo{4096, 0, 0};
    assert(!t.call(kGemNew, &bo, sizeof bo));
    gpu->failMap = true;
    assert(!t.map(bo.handle, 4096) && !gpu->leases);
    gpu->failMap = false;
    auto cpu = t.map(bo.handle, 4096);
    assert(cpu == gpu->page && gpu->leases == 1);
    MsmSubmitBo ref{kSubmitBoRead, bo.handle, 0};
    MsmSubmitCmd cmd{kSubmitCmdBuf, 0, 4096, 4, 0, 0, 0};
    MsmGemSubmit job{};
    job.flags = kPipe3D;
    job.queueid = q.id;
    job.nr_bos = job.nr_cmds = 1;
    job.bos = reinterpret_cast<uintptr_t>(&ref);
    job.cmds = reinterpret_cast<uintptr_t>(&cmd);
    assert(t.call(kGemSubmit, &job, sizeof job) == EINVAL && !gpu->submitted);
    cmd.submit_offset = 4;
    assert(!t.call(kGemSubmit, &job, sizeof job) && gpu->submitted == 1 && job.fence == 123);
    MsmWaitFence wait{job.fence, 0, {0, 100}, q.id};
    assert(!t.call(kWaitFence, &wait, sizeof wait));
    DrmGemClose close{bo.handle, 0};
    assert(t.call(kGemClose, &close, sizeof close) == EBUSY);
    t.unmap(bo.handle, cpu);
    assert(!gpu->leases);
    assert(!t.call(kGemClose, &close, sizeof close));
    assert(!t.call(kSubmitQueueClose, &q.id, sizeof q.id));
    puts("PASS: HakiOS to macOS A640 ABI v2 simulated transport");
}
