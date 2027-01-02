// SPDX-License-Identifier: MIT
// Adapted from buhuo666/xiaomi-pad5-nabu-ipad-os@15156c9d5699f5f5ba52dfc30bf9a310e10fea9d
// experiments/hakios (HakiOS authors). See LICENSE.
#pragma once
#include "../upstream/Adreno6xx/NativeAdrenoABI.h"
#include <cerrno>
#include "hakios-metal/gpu.hpp"
#include <map>
#include <unordered_map>

namespace hackios {
class NativeApi {
public:
    struct Surface {
        uintptr_t owner=0;
        void* pixels=nullptr;
        uint64_t bytes=0;
        uint32_t rowBytes=0,width=0,height=0,format=0,planes=0;
    };
    virtual ~NativeApi() = default;
    virtual int call(uint32_t method, const void* input, size_t inputBytes,
                     void* output, size_t outputBytes) = 0;
    virtual void* mapToken(uint32_t token, uint64_t bytes) = 0;
    virtual int unmapToken(uint32_t token, void* address) = 0;
    virtual int64_t nowNs() = 0;
    virtual int surface(uint32_t,Surface*) { return ENOTSUP; }
    virtual void releaseSurface(uintptr_t) {}
};

class NabuTransport final : public hakios::metal::Transport {
public:
    explicit NabuTransport(std::unique_ptr<NativeApi> api);
    ~NabuTransport() override;
    int initialize(std::string* why);
    int call(uint32_t request, void* data, size_t size) override;
    void* map(uint32_t handle, uint64_t size) override;
    void unmap(uint32_t handle, void* address) override;
    int64_t nowNs() override { return api_->nowNs(); }
    const NativeAdrenoAbiDeviceInfo& info() const { return info_; }
private:
    struct Buffer {
        uint64_t native, bytes, iova, lastFence = 0;
        uint32_t mapId = 0;
        void* cpu = nullptr;
        uintptr_t surfaceOwner=0;
        uint32_t surfaceId=0,surfaceOffset=0;
    };
    std::unique_ptr<NativeApi> api_;
    NativeAdrenoAbiParams params_{};
    NativeAdrenoAbiDeviceInfo info_{};
    std::mutex mutex_;
    std::map<uint64_t,uint64_t> free_;
    std::unordered_map<uint32_t,Buffer> buffers_;
    std::unordered_map<uint32_t,uint64_t> queues_;
    uint32_t nextBuffer_ = 1, nextQueue_ = 1;
    bool ready_ = false;
    uint64_t reserve(uint64_t bytes);
    void release(uint64_t iova, uint64_t bytes);
    int submit(hakios::metal::MsmGemSubmit& request);
    int wait(uint64_t nativeFence, const hakios::metal::MsmTimespec& deadline);
};
std::unique_ptr<NativeApi> openNativeApi(std::string* why);
}
