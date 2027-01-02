/* SPDX-License-Identifier: MIT */
/* Board facts: this unit's Android FDT, read 2026-10-29. Absolute, namespaced
 * ADT ranges deliberately avoid /arm-io's address translation. */
#include "NativeAdrenoA6xxService.h"
#include "NativeAdrenoSha256.h"
#include "NabuGpuBuild.h"
#if !(defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX) && !defined(NABU_MACOS27_EMBEDDED_FW)
#include "NabuLogCore.h"
#endif
#include <IOKit/IOLib.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <string.h>

extern "C" IOReturn armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *),
                                      void *context, uint32_t *readback, uint64_t *router) __attribute__((weak_import));
extern "C" IOReturn armcpu_spi_mask(uint32_t intid, bool masked) __attribute__((weak_import));
extern "C" volatile uint64_t nabu_gpu_hw_irq_count = 0;
extern "C" volatile uint32_t nabu_gpu_hw_irq_mode = 0;

#if (defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX) || defined(NABU_MACOS27_EMBEDDED_FW)
extern "C" {
extern const uint8_t nabu_a640_gmu_fw[];
extern const size_t nabu_a640_gmu_fw_size;
extern const uint8_t nabu_a630_sqe_fw[];
extern const size_t nabu_a630_sqe_fw_size;
extern const uint8_t nabu_a640_zap_mdt[];
extern const size_t nabu_a640_zap_mdt_size;
extern const uint8_t nabu_a640_zap_b02[];
extern const size_t nabu_a640_zap_b02_size;
}
#else
extern "C" volatile unsigned nabu_log_writer_state,nabu_log_writer_failures;
extern "C" uint64_t nabu_log_committed_end;
#endif

namespace {
struct PollSource {uint32_t number;void (*callback)(void *);void *context;volatile bool enabled;bool hwAttached;};
PollSource sources[4]{};
unsigned sourceCount=0;

static void nabuGpuSpiHandler(void *ctx)
{
    PollSource *s=static_cast<PollSource *>(ctx);
    if(!s || !__atomic_load_n(&s->enabled,__ATOMIC_ACQUIRE) || !s->callback) {
        if(s && &armcpu_spi_mask)armcpu_spi_mask(s->number,true);
        return;
    }
    __atomic_fetch_add(&nabu_gpu_hw_irq_count,1ull,__ATOMIC_RELAXED);
    s->callback(s->context);
}

#if !(defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX) && !defined(NABU_MACOS27_EMBEDDED_FW)
IORegistryEntry *firmwareNode=nullptr;

OSData *property(IORegistryEntry *node,const char *name)
{
    return OSDynamicCast(OSData,node->getProperty(name));
}
bool scalar(IORegistryEntry *node,const char *name,uint32_t *out)
{
    OSData *data=property(node,name);
    if(!data || data->getLength()!=4)return false;
    memcpy(out,data->getBytesNoCopy(),4);
    return true;
}
bool named(IORegistryEntry *node,const char *namesKey,const char *valuesKey,
    const char *name,void *out,size_t bytes)
{
    OSData *names=property(node,namesKey),*values=property(node,valuesKey);
    if(!names || !values || !bytes || values->getLength()%bytes)return false;
    const char *text=static_cast<const char *>(names->getBytesNoCopy());
    const size_t size=names->getLength(),count=values->getLength()/bytes;
    size_t at=0,matched=0;
    for(size_t index=0;index<count;++index) {
        if(at>=size)return false;
        const char *end=static_cast<const char *>(memchr(text+at,0,size-at));
        if(!end || end==text+at)return false;
        if(!strcmp(text+at,name)) {
            memcpy(out,static_cast<const uint8_t *>(values->getBytesNoCopy())+index*bytes,bytes);
            ++matched;
        }
        at=size_t(end-text)+1;
    }
    return at==size && matched==1;
}
bool window(IORegistryEntry *node,const char *name,uint64_t pa,uint64_t size,
    NativeAdrenoA6xxWindow *out)
{
    return named(node,"nabu-reg-names","nabu-reg",name,out,sizeof(*out)) &&
        out->physical==pa && out->bytes==size;
}
bool irq(IORegistryEntry *node,const char *name,uint32_t expected,uint32_t *out)
{
    return named(node,"nabu-interrupt-names","nabu-interrupts",name,out,4) && *out==expected;
}
bool firmware(IORegistryEntry *node,const char *key,const char *digest,size_t size,
    const uint8_t **out,size_t *bytes)
{
    OSData *blob=property(node,key);
    if(!blob || blob->getLength()!=size)return false;
    uint8_t hash[32];
    NativeAdrenoSha256::hash(static_cast<const uint8_t *>(blob->getBytesNoCopy()),size,hash);
    const char hex[]="0123456789abcdef";
    for(unsigned i=0;i<32;++i)
        if(digest[2*i]!=hex[hash[i]>>4] || digest[2*i+1]!=hex[hash[i]&15])return false;
    *out=static_cast<const uint8_t *>(blob->getBytesNoCopy());*bytes=size;
    IOLog("NabuGPU: firmware=%s bytes=%lu sha256=%s\n",key,size,digest);
    return true;
}
#endif
}

#if (defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX) || defined(NABU_MACOS27_EMBEDDED_FW)
static bool logEmbeddedFirmware(const char *key,const uint8_t *blob,size_t size,
    const uint8_t **out,size_t *bytes)
{
    if(!blob || !size)return false;
    uint8_t hash[32];
    NativeAdrenoSha256::hash(blob,size,hash);
    const char hex[]="0123456789abcdef";
    char digest[65];
    for(unsigned i=0;i<32;++i) {
        digest[2*i]=hex[hash[i]>>4];
        digest[2*i+1]=hex[hash[i]&15];
    }
    digest[64]=0;
    *out=blob;
    *bytes=size;
    IOLog("NabuGPU: firmware=%s bytes=%lu sha256=%s\n",key,size,digest);
    return true;
}

extern "C" int native_adreno_a6xx_resources(NativeAdrenoA6xxResources *out)
{
    static bool initialized=false;
    if(!out || initialized)return 1;
    *out={};
    NativeAdrenoA6xxResources r{};
    r.gpu={0x02c00000,0x40000};
    r.gmu={0x02c6a000,0x30000};
    r.rscc={0x02c8d000,0x2000};
    r.smmu={0x02ca0000,0x10000};
    r.smmuTcu={0x02cc2000,0x20};
    r.smmuTbu[0]={0x02cc5000,0x1000};
    r.smmuTbu[1]={0x02cc9000,0x1000};
    r.smmuTbuStatus[0]={0x02cc2200,8};
    r.smmuTbuStatus[1]={0x02cc2208,8};
    r.gpucc={0x02c90000,0x9000};
    r.gcc={0x00100000,0x1f0000};
    r.pdc={0x0b290000,0x10000};
    r.pdcSeq={0x0b490000,0x10000};
    r.commandDb={0x85f20000,0x20000};
    r.rpmh={0x18220000,0x10000};
    r.aop={0x0c300000,0x400};
    r.aopDoorbell={0x17c00000,0x1000};
    r.zap={0x98f15000,0x2000};
    r.chipId=0x06040001;
    r.gmemBytes=0x100000;
    r.frequencyHz=675000000;
    r.highestBankBit=15;
    r.minAccessLength=32;
    r.ubwcMode=3;
    r.gpuBank=0;
    r.gpuAsid=1;
    r.gpuSlot=0;
    r.gpuSid=0;
    r.gpuSidMask=0x401;
    r.gmuBank=1;
    r.gmuAsid=2;
    r.gmuSlot=4;
    r.gmuSid=5;
    r.gmuSidMask=0x400;
    r.aopDoorbellOffset=0xc;
    r.aopDoorbellValue=1;
    r.zapPasId=13;
    r.gpuInterrupt=332;
    r.smmuGlobalInterrupt=706;
    for(unsigned i=0;i<8;++i)r.smmuContextInterrupts[i]=713+i;
    r.smmuContextInterruptCount=8;
    r.smmuTbuSidStart[0]=0;r.smmuTbuSidCount[0]=0x400;
    r.smmuTbuSidStart[1]=0x400;r.smmuTbuSidCount[1]=0x400;
    bool ok=true;
    ok=logEmbeddedFirmware("gmu-firmware",nabu_a640_gmu_fw,nabu_a640_gmu_fw_size,
        &r.gmuFirmware,&r.gmuFirmwareBytes) && ok;
    ok=logEmbeddedFirmware("sqe-firmware",nabu_a630_sqe_fw,nabu_a630_sqe_fw_size,
        &r.sqeFirmware,&r.sqeFirmwareBytes) && ok;
    ok=logEmbeddedFirmware("zap-metadata",nabu_a640_zap_mdt,nabu_a640_zap_mdt_size,
        &r.zapMetadata,&r.zapMetadataBytes) && ok;
    ok=logEmbeddedFirmware("zap-shader",nabu_a640_zap_b02,nabu_a640_zap_b02_size,
        &r.zapShader,&r.zapShaderBytes) && ok;
    if(!ok) {
        IOLog("NabuGPU: embedded firmware validation failed; MMIO not started\n");
        return 1;
    }
    initialized=true;
    *out=r;
    unsigned gpuIrqArg=1;
    PE_parse_boot_argn("nabu-gpu-irq",&gpuIrqArg,sizeof(gpuIrqArg));
    IOLog("NabuGPU: source=%s profile=nabu_macos_4k_defconfig mode=macos27-metal firmware=embedded irq=%s\n",
        NABU_GPU_SOURCE_ID,(gpuIrqArg && &armcpu_spi_attach && &armcpu_spi_mask)?"gic-spi300":"poll");
    return 0;
}
#else
extern "C" int native_adreno_a6xx_resources(NativeAdrenoA6xxResources *out)
{
    if(!out || firmwareNode)return 1;
    *out={};
    IORegistryEntry *node=IORegistryEntry::fromPath("/nabu-adreno",gIODTPlane);
    if(!node)return 1;
    NativeAdrenoA6xxResources r{};
    bool ok=true;
    const struct {const char *name;uint64_t pa,size;NativeAdrenoA6xxWindow *target;} windows[]={
        {"gpu",0x02c00000,0x40000,&r.gpu},{"gmu",0x02c6a000,0x30000,&r.gmu},
        {"rscc",0x02c8d000,0x2000,&r.rscc},{"smmu",0x02ca0000,0x10000,&r.smmu},
        {"smmu-tcu",0x02cc2000,0x20,&r.smmuTcu},
        {"smmu-tbu-0",0x02cc5000,0x1000,&r.smmuTbu[0]},
        {"smmu-tbu-1",0x02cc9000,0x1000,&r.smmuTbu[1]},
        {"smmu-tbu-status-0",0x02cc2200,8,&r.smmuTbuStatus[0]},
        {"smmu-tbu-status-1",0x02cc2208,8,&r.smmuTbuStatus[1]},
        {"gpucc",0x02c90000,0x9000,&r.gpucc},{"gcc",0x00100000,0x1f0000,&r.gcc},
        {"pdc",0x0b290000,0x10000,&r.pdc},{"pdc-seq",0x0b490000,0x10000,&r.pdcSeq},
        {"command-db",0x85f20000,0x20000,&r.commandDb},{"rpmh",0x18220000,0x10000,&r.rpmh},
        {"aop",0x0c300000,0x400,&r.aop},{"aop-doorbell",0x17c00000,0x1000,&r.aopDoorbell},
        {"zap",0x98f15000,0x2000,&r.zap}
    };
    for(const auto &w:windows)ok=window(node,w.name,w.pa,w.size,w.target) && ok;
    const struct {const char *key;uint32_t expected,*target;} scalars[]={
        {"chip-id",0x06040001,&r.chipId},{"gmem-bytes",0x100000,&r.gmemBytes},
        {"frequency-hz",675000000,&r.frequencyHz},{"highest-bank-bit",15,&r.highestBankBit},
        {"min-access-length",32,&r.minAccessLength},{"ubwc-mode",3,&r.ubwcMode},
        {"gpu-bank",0,&r.gpuBank},{"gpu-asid",1,&r.gpuAsid},{"gpu-slot",0,&r.gpuSlot},
        {"gpu-sid",0,&r.gpuSid},{"gpu-sid-mask",0x401,&r.gpuSidMask},
        {"gmu-bank",1,&r.gmuBank},{"gmu-asid",2,&r.gmuAsid},{"gmu-slot",4,&r.gmuSlot},
        {"gmu-sid",5,&r.gmuSid},{"gmu-sid-mask",0x400,&r.gmuSidMask},
        {"aop-doorbell-offset",0xc,&r.aopDoorbellOffset},{"aop-doorbell-value",1,&r.aopDoorbellValue},
        {"zap-pas-id",13,&r.zapPasId}
    };
    for(const auto &s:scalars)ok=(scalar(node,s.key,s.target) && *s.target==s.expected) && ok;
    ok=irq(node,"gpu",332,&r.gpuInterrupt) && ok;
    ok=irq(node,"smmu-global",706,&r.smmuGlobalInterrupt) && ok;
    for(unsigned i=0;i<8;++i) {
        char key[24];snprintf(key,sizeof(key),"smmu-context-%u",i);
        ok=irq(node,key,713+i,&r.smmuContextInterrupts[i]) && ok;
    }
    r.smmuContextInterruptCount=8;
    r.smmuTbuSidStart[0]=0;r.smmuTbuSidCount[0]=0x400;
    r.smmuTbuSidStart[1]=0x400;r.smmuTbuSidCount[1]=0x400;
    ok=firmware(node,"gmu-firmware","3ff0c02708bbe78641db887fa62f3a7f9337934d0c2ce0b961ef7c43172591d2",37680,
        &r.gmuFirmware,&r.gmuFirmwareBytes) && ok;
    ok=firmware(node,"sqe-firmware","36298bd53ea3666413d288a3a3f5266f67fcb6db038a0a481af5869d1c17859c",32136,
        &r.sqeFirmware,&r.sqeFirmwareBytes) && ok;
    ok=firmware(node,"zap-metadata","5c5a956febabc8c8f3fc7b2cc48ae22bcab9ae25a9853c7cd0baadc9ec406882",6860,
        &r.zapMetadata,&r.zapMetadataBytes) && ok;
    ok=firmware(node,"zap-shader","e24a4f483b71ea19715910f01e1abf94280756df731cad05df48fd7714e34198",1968,
        &r.zapShader,&r.zapShaderBytes) && ok;
    if(!ok) {node->release();IOLog("NabuGPU: ADT/firmware validation failed; MMIO not started\n");return 1;}
    firmwareNode=node;*out=r;
    IOLog("NabuGPU: source=%s profile=nabu_ufs_gpu_defconfig mode=cp-proof firmware=adt irq=poll\n",NABU_GPU_SOURCE_ID);
    return 0;
}
#endif

extern "C" IOReturn native_adreno_smmu_register_irq(uint32_t number,void (*callback)(void *),void *context)
{
    if(!callback || !context || sourceCount>=4 ||
        (number!=332 && number!=706 && (number<713 || number>720)))return kIOReturnBadArgument;
    for(unsigned i=0;i<sourceCount;++i)if(sources[i].number==number)return kIOReturnBusy;
    const unsigned idx=sourceCount++;
    sources[idx]={number,callback,context,false,false};
    if(number==332) {
        unsigned gpuIrqArg=1;
        PE_parse_boot_argn("nabu-gpu-irq",&gpuIrqArg,sizeof(gpuIrqArg));
        if(gpuIrqArg && &armcpu_spi_attach && &armcpu_spi_mask) {
            uint32_t rb=0;
            uint64_t router=0;
            const IOReturn rc=armcpu_spi_attach(number,false,nabuGpuSpiHandler,&sources[idx],&rb,&router);
            if(rc==kIOReturnSuccess) {
                armcpu_spi_mask(number,true);
                sources[idx].hwAttached=true;
                __atomic_store_n(&nabu_gpu_hw_irq_mode,1u,__ATOMIC_RELEASE);
                IOLog("NabuGPU: HW IRQ attached INTID=%u (SPI 300) spiRb=0x%x router=0x%llx\n",
                    number,rb,(unsigned long long)router);
            } else {
                IOLog("NabuGPU: armcpu_spi_attach(INTID %u) failed rc=0x%x, using poll fallback\n",
                    number,uint32_t(rc));
            }
        }
    }
    return kIOReturnSuccess;
}
extern "C" IOReturn native_adreno_smmu_enable_irq(uint32_t number)
{
    for(auto &s:sources)if(s.number==number && s.callback) {
        __atomic_store_n(&s.enabled,true,__ATOMIC_RELEASE);
        if(s.hwAttached && &armcpu_spi_mask)armcpu_spi_mask(s.number,false);
        return kIOReturnSuccess;
    }
    return kIOReturnNotFound;
}
extern "C" IOReturn native_adreno_smmu_disable_irq(uint32_t number)
{
    for(auto &s:sources)if(s.number==number && s.callback) {
        __atomic_store_n(&s.enabled,false,__ATOMIC_RELEASE);
        if(s.hwAttached && &armcpu_spi_mask)armcpu_spi_mask(s.number,true);
        return kIOReturnSuccess;
    }
    return kIOReturnNotFound;
}
extern "C" void native_adreno_poll_irqs(void)
{
    /* Only the hardware worker calls this; ECATS temporarily disables its bank's
     * source on that same worker. Skip HW-attached sources so GIC ISR never races. */
    for(auto &s:sources) {
        if(!s.hwAttached && __atomic_load_n(&s.enabled,__ATOMIC_ACQUIRE) && s.callback) {
            s.callback(s.context);
        }
    }
}
extern "C" int native_adreno_checkpoint(const char *phase)
{
    IOLog("NabuGPU: checkpoint=%s\n",phase);
#if (defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX) || defined(NABU_MACOS27_EMBEDDED_FW)
    return 0;
#else
    nb_log_snapshot snapshot{};
    bool captured=false;
    for(unsigned attempt=0;attempt<20 && !captured;++attempt) {
        captured=nabu_capture_snapshot(&snapshot)!=0;
        if(!captured)IOSleep(1);
    }
    if(!captured)return 1;
    const unsigned failures=nabu_log_writer_failures;
    for(unsigned elapsed=0;elapsed<5000;elapsed+=20) {
        if(__atomic_load_n(&nabu_log_committed_end,__ATOMIC_ACQUIRE)>=snapshot.end)return 0;
        if(nabu_log_writer_state==3 || nabu_log_writer_failures!=failures)break;
        IOSleep(20);
    }
    IOLog("NabuGPU: checkpoint=%s persistence-timeout; hardware step blocked\n",phase);
    return 1;
#endif
}
