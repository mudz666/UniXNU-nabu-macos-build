// SPDX-License-Identifier: MIT
// AGXAccelerator exposes the running Adreno service through the original
// IOAcceleratorES ancestry. Metal reads its plugin properties and constructs
// NativeAdrenoMetalDevice; GPU connections retain the existing BO and submit ABI.
#include "OriginalAcceleratorABI.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOUserClient.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>

extern "C" IOReturn native_adreno_new_user_client(IOService *,task_t,void *,UInt32,OSDictionary *,IOUserClient **,unsigned);
extern "C" boolean_t PE_parse_boot_argn(const char *,void *,int);
extern "C" void native_adreno_note_property_read(const char *);
extern "C" kern_return_t OSKextLoadKextWithIdentifier(const char *);
extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void native_adreno_accelerator_static_init(void)
    __asm__("__GLOBAL__sub_I_NativeAdrenoAccelerator.cpp");

class AGXAccelerator : public NATIVE_ACCELERATOR_BASE {
    OSDeclareDefaultStructors(AGXAccelerator)
public:
    using IORegistryEntry::copyProperty;

    IOReturn newUserClient(task_t owningTask,void *securityID,UInt32 type,OSDictionary *properties,
        IOUserClient **handler) APPLE_KEXT_OVERRIDE;
    OSObject *copyProperty(const OSSymbol *key) const APPLE_KEXT_OVERRIDE;
    OSObject *copyProperty(const OSString *key) const APPLE_KEXT_OVERRIDE;
    OSObject *copyProperty(const char *key) const APPLE_KEXT_OVERRIDE;
};
OSDefineMetaClassAndStructors(AGXAccelerator,NATIVE_ACCELERATOR_BASE)

IOReturn AGXAccelerator::newUserClient(task_t owningTask,void *securityID,UInt32 type,OSDictionary *properties,
    IOUserClient **handler)
{
#if XNU_TARGET_OS_OSX
    unsigned limit=0;   /* gpu-metal-opens: 0 = unlimited on macOS */
    PE_parse_boot_argn("gpu-metal-opens",&limit,sizeof(limit));
    PE_parse_boot_argn("native-adreno-metal-opens",&limit,sizeof(limit));
#else
    unsigned limit=40;
    PE_parse_boot_argn("native-adreno-metal-opens",&limit,sizeof(limit));
#endif
    return native_adreno_new_user_client(this,owningTask,securityID,type,properties,handler,limit);
}
OSObject *AGXAccelerator::copyProperty(const OSSymbol *key) const
{
    native_adreno_note_property_read(key?key->getCStringNoCopy():nullptr);
    return IORegistryEntry::copyProperty(key);
}
OSObject *AGXAccelerator::copyProperty(const OSString *key) const
{
    native_adreno_note_property_read(key?key->getCStringNoCopy():nullptr);
    return IORegistryEntry::copyProperty(key);
}
OSObject *AGXAccelerator::copyProperty(const char *key) const
{
    native_adreno_note_property_read(key);
    return IORegistryEntry::copyProperty(key);
}

/* The accelerator is retained for the lifetime of its running GPU provider.
 * Its class initializer runs only after the original parent has registered. */
extern "C" IOReturn native_adreno_accelerator_publish(IOService *provider,uint32_t chipId)
{
    static AGXAccelerator *accelerator=nullptr;
    static bool initialized=false;
    if(!provider || accelerator) {
        return kIOReturnBadArgument;
    }

    if(!initialized) {
#if XNU_TARGET_OS_OSX
        static const char *const kParentBundle="com.apple.iokit.IOGraphicsFamily";
        static const char *const kParentClass="IOAccelerator";
#else
        static const char *const kParentBundle="com.apple.iokit.IOGPUFamily";
        static const char *const kParentClass="IOAcceleratorES";
#endif
        const kern_return_t load=OSKextLoadKextWithIdentifier(kParentBundle);
        if(load!=KERN_SUCCESS) {
            IOLog("NativeAdrenoA6xx: original %s load failed %08x\n",kParentBundle,load);
            return kIOReturnNotReady;
        }

        const OSSymbol *name=OSSymbol::withCString(kParentClass);
        const OSMetaClass *meta=name?OSMetaClass::getMetaClassWithName(name):nullptr;
        const bool compatible=meta && meta->getClassSize()==sizeof(NATIVE_ACCELERATOR_BASE);
        OSSafeReleaseNULL(name);
        if(!compatible) {
            IOLog("NativeAdrenoA6xx: %s metaclass incompatible meta=%p\n",kParentClass,meta);
            return kIOReturnUnsupported;
        }

        void *handle=OSMetaClass::preModLoad(g_kernel_kmod_info.name);
        if(!handle) {
            return kIOReturnNoResources;
        }
        native_adreno_accelerator_static_init();
        const OSReturn status=OSMetaClass::postModLoad(handle);
        if(status!=kOSReturnSuccess) {
            return status;
        }
        initialized=true;
    }

    AGXAccelerator *service=new AGXAccelerator;
    if(!service || !service->init()) {
        OSSafeReleaseNULL(service);
        return kIOReturnNoMemory;
    }
    service->setName("AGXAccelerator");
#if XNU_TARGET_OS_OSX
    static const char *const kGrantProcesses="*";
#else
    static const char *const kGrantProcesses="backboardd,iconservicesagent";
#endif
    if(!service->setProperty("MetalPluginName","NativeAdrenoMetal") ||
       !service->setProperty("MetalPluginClassName","NativeAdrenoMetalDevice") ||
       !service->setProperty("NativeSandboxGrantProcess",kGrantProcesses) ||
       !service->setProperty("NativeSandboxGrantEntitlement","com.apple.security.ts.opengl-or-metal") ||
       !service->setProperty("NativeSandboxGrantConnectType",0x4147,32) ||
       !service->setProperty("ChipId",chipId,32)
#if XNU_TARGET_OS_OSX
       /* Intentionally omit IOGLBundleName="AppleMetalOpenGLRenderer": AppleMetalOpenGLRenderer
        * asserts "Unknown GPU!!" on vendor "Qualcomm" without MTLGPUFamilyApple5/7 during
        * WebCore::collectScreenPropertiesExceptForHDRState() -> CGLQueryRendererInfo().
        * Omitting IOGLBundleName lets legacy CGL probes fall back cleanly to GLRendererFloat
        * while keeping full NativeAdrenoMetal HW acceleration for all Metal clients. */
       || !service->setProperty("model","Adreno 640")
       || !service->setProperty("gpu-core-count",1,32)
#endif
       ) {
        service->release();
        return kIOReturnNoMemory;
    }

    if(!service->attach(provider)) {
        service->release();
        return kIOReturnNoResources;
    }
    if(!service->start(provider)) {
        service->detach(provider);
        service->release();
        return kIOReturnNotReady;
    }

    accelerator=service;
    service->registerService();
    IOLog("NativeAdrenoA6xx: Metal accelerator published chip=%08x plugin=NativeAdrenoMetal\n",chipId);
    return kIOReturnSuccess;
}
