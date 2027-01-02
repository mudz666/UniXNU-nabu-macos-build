// SPDX-License-Identifier: MIT
// Adapted from buhuo666/xiaomi-pad5-nabu-ipad-os@15156c9d5699f5f5ba52dfc30bf9a310e10fea9d
// experiments/hakios (HakiOS authors). See LICENSE.
#include "nabu_transport.hpp"
#include <IOKit/IOKitLib.h>
#include <mach/mach_time.h>
#include <cerrno>
#include <cstring>
#include <IOSurface/IOSurface.h>

namespace hackios {
namespace {
class IokitApi final : public NativeApi {
    io_connect_t connection_;
    mach_timebase_info_data_t timebase_{};
public:
    explicit IokitApi(io_connect_t c):connection_(c) {mach_timebase_info(&timebase_);}
    ~IokitApi() override {IOServiceClose(connection_);}
    int call(uint32_t method,const void* in,size_t n,void* out,size_t size) override {
        size_t actual=size;
        kern_return_t r=IOConnectCallStructMethod(connection_, method, in, n, out, size ? &actual : nullptr);
        switch(r) {
        case KERN_SUCCESS:return actual==size?0:EIO;
        case kIOReturnNoMemory:case kIOReturnNoResources:case kIOReturnNoSpace:return ENOMEM;
        case kIOReturnBadArgument:return EINVAL;
        case kIOReturnTimeout:return ETIMEDOUT;
        case kIOReturnBusy:return EBUSY;
        case kIOReturnNotFound:return ENOENT;
        case kIOReturnUnsupported:return ENOTSUP;
        case kIOReturnNotPermitted:return EACCES;
        default:return EIO;
        }
    }
    void *mapToken(uint32_t token, uint64_t bytes) override {
        mach_vm_address_t address = 0;
        mach_vm_size_t mapped = 0;
        if (IOConnectMapMemory64(connection_, token, mach_task_self(), &address, &mapped,
                                 kIOMapAnywhere) != KERN_SUCCESS) return nullptr;
        if (mapped != bytes || !address) {
            IOConnectUnmapMemory64(connection_, token, mach_task_self(), address);
            return nullptr;
        }
        return reinterpret_cast<void*>(address);
    }
    int unmapToken(uint32_t token, void *address) override {
        return IOConnectUnmapMemory64(connection_, token, mach_task_self(),
            reinterpret_cast<mach_vm_address_t>(address)) == KERN_SUCCESS ? 0 : EIO;
    }
    int64_t nowNs() override {
        uint64_t t=mach_continuous_time();
        return int64_t(t/timebase_.denom*timebase_.numer+(t%timebase_.denom)*timebase_.numer/timebase_.denom);
    }
    int surface(uint32_t sid,Surface* out) override {
        IOSurfaceRef s=IOSurfaceLookup(sid);
        if(!s)return ENOENT;
        void* base=IOSurfaceGetBaseAddress(s);
        if(!base) {CFRelease(s);return EINVAL;}
        out->owner=reinterpret_cast<uintptr_t>(s);out->pixels=base;out->bytes=IOSurfaceGetAllocSize(s);
        out->rowBytes=IOSurfaceGetBytesPerRow(s);out->width=IOSurfaceGetWidth(s);out->height=IOSurfaceGetHeight(s);
        out->format=IOSurfaceGetPixelFormat(s);out->planes=IOSurfaceGetPlaneCount(s);
        return 0;
    }
    void releaseSurface(uintptr_t owner) override {CFRelease(reinterpret_cast<CFTypeRef>(owner));}
};
}
std::unique_ptr<NativeApi> openNativeApi(std::string* why) {
    if (!why) return nullptr;
    io_service_t service=IOServiceGetMatchingService(MACH_PORT_NULL,IOServiceMatching("AGXAccelerator"));
    if(!service) {*why="Native AGXAccelerator is not available";return nullptr;}
    io_connect_t connection=0;
    // NativeAdrenoPublish.cpp serves only NativeAdrenoPluginOpenType.
    auto r=IOServiceOpen(service,mach_task_self(),0x4147,&connection);
    IOObjectRelease(service);
    if(r!=KERN_SUCCESS) {*why="Native AGXAccelerator user client open failed: "+std::to_string(r);return nullptr;}
    return std::make_unique<IokitApi>(connection);
}
}

namespace hakios::metal {
std::unique_ptr<Transport> openKernelGpu(std::string* why) {
    auto api=hackios::openNativeApi(why);
    if(!api)return nullptr;
    auto t=std::make_unique<hackios::NabuTransport>(std::move(api));
    if(t->initialize(why))return nullptr;
    return t;
}
}
