/* SPDX-License-Identifier: MIT */
/* IOKit surface for an already-running GPU context. The board code (kits/sheng) brings the GPU up, then hands this file
 * the live VM, submit object, ring, clock and optional timer; one IOService is published and each IOServiceOpen creates a
 * connection that mounts its own NativeAdrenoUserClient core. Up to NativeAdrenoMaxClients connections (one per Metal process) share
 * the VM, the submit object and the ring: each core has its own handles, its own queue range on the ring and its own window of the
 * one GPU address space (the render server the large one), and closing a connection waits for its own jobs only, then unmaps and
 * frees everything it created. Not yet done: per-process GPU page tables (the windows are enforced by the driver, not by the SMMU)
 * and a reset path. This is not the Metal or Turnip ABI; it carries NativeAdrenoABI.h unchanged.
 * Controlled BO CPU mappings share the allocation's persistent WC descriptor.
 * Legacy CPU tokens retain their physical-range views and cache-attribute repair.
 * AGXDeviceUserClient serves the Metal plugin's connections. The accelerator's
 * NativeSandboxGrantProcess property supplies the process authorization used by
 * the kernel's IOServiceOpen path; the client class name alone is insufficient. */
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOBSD.h>
#include <string.h>
#include <kern/thread.h>
#include <kern/task.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include "NativeAdrenoUserClient.h"
#include "NativeAdrenoIntegration.h"
#include "NativeAdrenoA6xxService.h"
#include "NativeAdrenoDisplay.h"
#include "NativeAdrenoScheduler.h"
#include "NabuGpuProblemLog.h"

static NativeAdrenoIntegration integration = {};
extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void native_adreno_publish_static_init(void)
    __asm__("__GLOBAL__sub_I_NativeAdrenoPublish.cpp");
extern "C" IOReturn native_adreno_accelerator_publish(IOService *,uint32_t);

extern "C" void native_adreno_set_integration(const NativeAdrenoIntegration *callbacks)
{
    integration = callbacks ? *callbacks : NativeAdrenoIntegration{};
}

extern "C" void proc_selfname(char *, int);
/* The plugin's telemetry table (rows of text the Metal bridge keeps), sent as markers: 0xC000|row starts a row, 0x8000|(a<<7)|b appends two characters. */
extern "C" {char native_adreno_metal_rows[48][96];volatile uint32_t native_adreno_metal_rows_seq;}

extern "C" {
/* What the processes that reached this driver did, for the boot diagnostic page. Plain counters and short strings. */
struct NativeAdrenoMetalDiag {
    uint32_t opens, busy, bad, closes, reports, property_reads, foreign_opens, foreign_type, name_reads, calls, last_selector, last_status, ext_entries, ext_selector, ext_status, ext_in, ext_out, tunnel_calls, probes, sel_bits[8], mb_maps, mb_calls, marks_total, marks[16], chk_macf, chk_res, chk_type, type_pass_lo, type_pass_hi, attach_status, inflight, inflight_since_calls, forced_unmaps;
    char opener[3][17];      /* process names of the latest connections, newest first */
    char reader[3][17];      /* process names that read a registry property of the accelerator, newest first */
    char name_reader[17];    /* latest process that read MetalPluginName specifically */
    char starter[3][17];     /* processes that sent plugin marker 1 (the plugin's initWithAcceleratorPort: started), newest first */
    char report[64];         /* the plugin's own result line (SetMetadata text), latest */
    char report2[64];        /* the plugin's Turnip-phase line (text starting "T " or "W "), latest */
    uint32_t grants;         /* open requests covered by the accelerator's process or entitlement grant after a sandbox refusal */
} native_adreno_metal_diag;
/* BO CPU views (clientMemoryForType for a BO token): [0] calls, [1] new descriptors, [2] served from the view cache, [3] refused (not a BO / out of
 * resources), [4] last refusal's IOReturn, [5] threads inside now. int-115 showed a backboardd thread in IOConnectMapMemory64 ~650 times a second. */
extern "C" void native_adreno_profile_lock_wait(uint32_t method,uint64_t us);
extern "C" void native_adreno_profile_set_client(const char *name);
extern "C" void native_adreno_profile_dump(void);
extern "C" void native_adreno_profile_set_continuous_clock(uint64_t (*)(void));
extern "C" {volatile uint32_t native_adreno_view_diag[6],native_adreno_view_kept;}   /* kept: BoCpuUnmap calls that left the view for another lease */
}

/* The open type the Adreno plugin passes to IOServiceOpen ('AG'); it lets the driver tell the plugin from the original IOGPU library
 * (type 1 plus an API value) and from any other client of the accelerator. */
enum : UInt32 {NativeAdrenoPluginOpenType=0x4147,NativeAdrenoTunnelMagic=0x4e544e4c /* 'NTNL' */};
/* The display hand-off (boot-arg sheng-fb-gpu=1, drivers/GopFramebuffer) reaches the plugin through this already admitted connection: the
 * original sandbox profiles admit this class but not the presenter's own service. Methods 0x7000 + the presenter's NGP_METHOD numbers (mode,
 * wait for a frame, complete it) are forwarded unchanged, without the GPU lock (a wait sleeps); memory type NativeAdrenoScanoutType is the
 * writable scanout. Nothing here touches the GPU. */
enum : UInt32 {NativeAdrenoHandoffBase=0x7000,NativeAdrenoHandoffLast=0x7003,NativeAdrenoScanoutType=0x5343,
               NativeAdrenoHandoffOpenType=0x4148};
/* Open type 0x4148 is a connection that serves only the hand-off: it does not mount a GPU core, so it does not need (or take) a
 * GPU connection slot (the Vulkan driver holds one for as long as the Metal device lives). Same class, so the same sandbox admission. */
/* Export (int-147): method NativeAdrenoExportMethod hands one in-order piece of a blob to the board's UFS log (kits/sheng/BootLog.c), which writes
 * the newest complete blob to its export area. The render server sends its pipeline caches this way, so a later image can be built with them.
 * Input: {generation, total, offset, bytes} then the bytes. No GPU state is touched; any connection of the render server may send it. */
enum : UInt32 {NativeAdrenoExportMethod=0x7100,NativeAdrenoExportMaxPiece=3968};
extern "C" {volatile uint32_t native_adreno_export_stats[4];}   /* [0] pieces taken, [1] refused, [2] last generation, [3] its total bytes */

/* Mailbox: a last-resort command channel for a sandbox that admits no external-method selector at all. It is one shared page (memory
 * type NativeAdrenoMailboxType through IOConnectMapMemory64, which the selector filter does not cover) and a kernel poller that runs
 * whatever the live connection writes into it. Layout (little endian dwords): +0 magic, +4 request seq, +8 response seq, +12 method,
 * +16 status, +20 input bytes, +24 output bytes, input at +0x40 (max 0x700), output at +0x800 (max 0x700). */
enum : UInt32 {NativeAdrenoMailboxType=0xC0DE,NativeAdrenoMailboxMagic=0x4d41494c /* 'MAIL' */};
namespace {
IOBufferMemoryDescriptor *gMailbox=nullptr;
volatile uint32_t *gMailboxWords=nullptr;
/* M4.9 R2-1: Single 4 KiB read-only shared fence/status page mapped into userspace via
 * IOConnectMapMemory64(NativeAdrenoStatusPageType). Updated ONLY under g.lock via seqlock. */
IOBufferMemoryDescriptor *gStatusPage=nullptr;
NativeAdrenoSharedStatus *gStatusLine=nullptr;
bool gStatusPageEnabled=false;
volatile bool gPollerStarted=false;
}
class AGXDeviceUserClient;
/* The render server's connection serves the mailbox; it is retained while set (under g.lock), so the poller never runs on a freed object. */
static AGXDeviceUserClient *gMailboxOwner=nullptr;
void nativeAdrenoMailboxPoller(void *,wait_result_t);
static IOReturn runCore(AGXDeviceUserClient *,uint32_t method,const void *input,size_t input_size,void *output,size_t output_size);
static uint32_t activeCoreCalls[NativeAdrenoMethodSubmitManifestFlex+1]{};
extern "C" {extern volatile uint32_t native_adreno_method_stats[22][4];volatile uint32_t native_adreno_pass_count,native_adreno_pipe_count;}

/* The two sandbox gates IOServiceOpen applies after newUserClient (XNU IOUserClient.cpp is_io_service_open_extended): the MACF open check on
 * the client object and the sandbox's filter resolver. They are run here for the caller too, only to record which one refuses it. */
extern "C" int mac_iokit_check_open(void *cred,void *client,unsigned type);
extern "C" void *kauth_cred_get(void);
extern const struct io_filter_callbacks *gIOUCFilterCallbacks;

extern "C" volatile uint32_t native_adreno_trace_stage;
extern "C" {
/* One entry per IOServiceOpen of the accelerator (not markers): who, which type, what the two sandbox gates said. */
struct NativeAdrenoOpenRecord {char name[20]; uint32_t type, macf, res, attach, foreign;};
struct NativeAdrenoOpenRecord native_adreno_open_log[8];
volatile uint32_t native_adreno_open_log_count;
/* One row per process name that opened the plugin type (first eight names): opens granted, refused (sandbox, cap or no free slot),
 * closes, the slot of its live connection (0xff none), the highest GPU address its mappings reached (MiB) and its last refusal. */
struct NativeAdrenoClientRecord {char name[20]; uint32_t opens, refused, closes, slot, peak_mib, last_refusal;};
struct NativeAdrenoClientRecord native_adreno_client_log[8];
/* The last text line (the plugin's failure reason) each process other than the render server streamed: process name and a 64-byte line. */
struct NativeAdrenoClientText {char name[20]; char text[64];};
struct NativeAdrenoClientText native_adreno_client_text[4];
/* Why the latest mount of a connection failed: [0] 1 no free slot, 2 the core's open, 3 the window scope; [1] its IOReturn; [2] the slot; [3] failures so far. */
volatile uint32_t native_adreno_mount_fail[4];
/* Processes that read MetalPluginName (the Metal discovery), first twelve names, with counts. */
struct NativeAdrenoAskerRecord {char name[20]; uint32_t reads;};
struct NativeAdrenoAskerRecord native_adreno_metal_askers[12];
}
/* GPU address windows inside the board's VA range (GpuPowerProbe gDeviceInfo: 0x20000000..0x80000000 of the 2 GiB aperture). Slot 0 is the
 * render server's (it held the whole 1.5 GiB alone before int-155 and used at most a few hundred MiB); slots 1 and 2 are for other Metal
 * processes. A kernel connection (the board's self-test) maps where it likes and is never scoped. */
/* Tiered 32-bit SMMU client VA windows (total 0x20000000..0xFE000000 <= 4 GiB, all 2 MiB-aligned):
 *   slot  0: WindowServer / render server     ( 896 MiB)
 *   slot  1: com.apple.WebKit(.GPU)           ( 768 MiB) — retina LayerBacking tiles on heavy sites (Bing/etc.)
 *   slot  2: Safari                           ( 128 MiB)
 *   slot  3: iconservicesagen(t)              ( 160 MiB) — exceeded 128 MiB in int-198
 *   slots 4..5: Electron/Chromium/GPU heavy   ( 256 MiB each: Helper, GPU, Electron, Chrome, Chromium, Code, DeepSeek)
 *   slots 6..9: core desktop UI               (  96 MiB each: ControlCenter, SystemUIServer, System Settings, Finder, Dock)
 *   slots 10..31: regular clients             (  32 MiB each) */
#if XNU_TARGET_OS_OSX
static constexpr char kRenderServer[]="WindowServer";
#else
static constexpr char kRenderServer[]="backboardd";
#endif
enum : unsigned {NativeAdrenoMaxClients=32};
static constexpr struct {uint64_t start,bytes;} kClientWindows[NativeAdrenoMaxClients]={
    {0x20000000ull,0x38000000ull}, /* slot  0:  896 MiB (WindowServer) */
    {0x58000000ull,0x30000000ull}, /* slot  1:  768 MiB (com.apple.WebKit) */
    {0x88000000ull,0x08000000ull}, /* slot  2:  128 MiB (Safari) */
    {0x90000000ull,0x0A000000ull}, /* slot  3:  160 MiB (iconservicesagen) */
    {0x9A000000ull,0x10000000ull}, /* slot  4:  256 MiB (Electron/Chromium/GPU heavy #1) */
    {0xAA000000ull,0x10000000ull}, /* slot  5:  256 MiB (Electron/Chromium/GPU heavy #2) */
    {0xBA000000ull,0x06000000ull}, /* slot  6:   96 MiB (core desktop UI #1) */
    {0xC0000000ull,0x06000000ull}, /* slot  7:   96 MiB (core desktop UI #2) */
    {0xC6000000ull,0x06000000ull}, /* slot  8:   96 MiB (core desktop UI #3) */
    {0xCC000000ull,0x06000000ull}, /* slot  9:   96 MiB (core desktop UI #4) */
    {0xD2000000ull,0x02000000ull}, /* slot 10:   32 MiB */
    {0xD4000000ull,0x02000000ull}, /* slot 11:   32 MiB */
    {0xD6000000ull,0x02000000ull}, /* slot 12:   32 MiB */
    {0xD8000000ull,0x02000000ull}, /* slot 13:   32 MiB */
    {0xDA000000ull,0x02000000ull}, /* slot 14:   32 MiB */
    {0xDC000000ull,0x02000000ull}, /* slot 15:   32 MiB */
    {0xDE000000ull,0x02000000ull}, /* slot 16:   32 MiB */
    {0xE0000000ull,0x02000000ull}, /* slot 17:   32 MiB */
    {0xE2000000ull,0x02000000ull}, /* slot 18:   32 MiB */
    {0xE4000000ull,0x02000000ull}, /* slot 19:   32 MiB */
    {0xE6000000ull,0x02000000ull}, /* slot 20:   32 MiB */
    {0xE8000000ull,0x02000000ull}, /* slot 21:   32 MiB */
    {0xEA000000ull,0x02000000ull}, /* slot 22:   32 MiB */
    {0xEC000000ull,0x02000000ull}, /* slot 23:   32 MiB */
    {0xEE000000ull,0x02000000ull}, /* slot 24:   32 MiB */
    {0xF0000000ull,0x02000000ull}, /* slot 25:   32 MiB */
    {0xF2000000ull,0x02000000ull}, /* slot 26:   32 MiB */
    {0xF4000000ull,0x02000000ull}, /* slot 27:   32 MiB */
    {0xF6000000ull,0x02000000ull}, /* slot 28:   32 MiB */
    {0xF8000000ull,0x02000000ull}, /* slot 29:   32 MiB */
    {0xFA000000ull,0x02000000ull}, /* slot 30:   32 MiB */
    {0xFC000000ull,0x02000000ull}, /* slot 31:   32 MiB (ends 0xFE000000 <= 0x100000000) */
};
static_assert(unsigned(NativeAdrenoMaxClients) * unsigned(NativeAdrenoAbiMaxQueues) <= 256,
              "Client queue ranges must fit within NativeAdrenoScheduler's 256-queue table");
static_assert(kClientWindows[NativeAdrenoMaxClients - 1].start +
                  kClientWindows[NativeAdrenoMaxClients - 1].bytes <= (1ull << 32),
              "Client GPU VA windows must fit within the 32-bit SMMU input_bits aperture");
/* Each queued client owns a retain until its GPU and scanout references retire (167adcd747). */
static AGXDeviceUserClient *closingClients[NativeAdrenoMaxClients + 1]{};
static void retryClosingClients();

namespace {
void shiftName(char names[3][17]) {
    memcpy(names[2], names[1], 17);
    memcpy(names[1], names[0], 17);
    proc_selfname(names[0], 17);
}
struct Published {
    bool published=false;
    bool failed=false;
    NativeAdrenoStatus status;
    NativeAdrenoVm *vm=nullptr;
    NativeAdrenoSubmit *submit=nullptr;
    NativeAdrenoRing *ring=nullptr;
    NativeAdrenoRingClock clock{};
    const NativeAdrenoTimer *timer=nullptr;
    const NativeAdrenoAbiDeviceInfo *info=nullptr;
    IOLock *lock=nullptr;
    IOLock *export_lock=nullptr; /* Serializes optional persistent-log fragment writes. */
    thread_call_t completionCall=nullptr;
    thread_call_t streamFlushCall=nullptr;
    uint32_t completionEvent=0;
    uint32_t interruptFailure=0;
    IOService *service=nullptr;
    bool slots[NativeAdrenoMaxClients]{};
    char slot_names[NativeAdrenoMaxClients][20]{}; /* Owners of occupied slots, including failed teardown. */
    bool kernel_client=false;
    uint32_t input_bits=0,output_bits=0;
    uint32_t opened=0,closed=0;
} g;

/* M4.9 R2-1: Publish software-retired fence & status snapshot to the global RO status page.
 * MUST be called under g.lock strictly AFTER retireCompleted()/release(*job). */
static void publishSharedStatus()
{
    NativeAdrenoSharedStatus *p=gStatusLine;
    if(!p || !gStatusPageEnabled || !g.submit)return;
    uint32_t issued=0,g_ret=0,r_ret[2]={0,0};
    const bool ok=g.submit->softwareFenceStatus(&issued,&g_ret,r_ret);
    const bool poisoned=g.failed || !ok || g.submit->poisoned();
    uint32_t flags=poisoned?NativeAdrenoStatusPoisoned:NativeAdrenoStatusIrqRetire;
    const uint32_t s=__atomic_load_n(&p->seq,__ATOMIC_RELAXED);
    __atomic_store_n(&p->seq,s+1u,__ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&p->flags,flags,__ATOMIC_RELAXED);
    __atomic_store_n(&p->submitted,issued,__ATOMIC_RELAXED);
    __atomic_store_n(&p->global_retired,g_ret,__ATOMIC_RELAXED);
    __atomic_store_n(&p->ring_retired[0],r_ret[0],__ATOMIC_RELAXED);
    __atomic_store_n(&p->ring_retired[1],r_ret[1],__ATOMIC_RELAXED);
    __atomic_store_n(&p->fault_epoch,(uint32_t)g.status.counts().faults,__ATOMIC_RELAXED);
    __atomic_store_n(&p->suspends,(uint32_t)g.status.counts().suspends,__ATOMIC_RELAXED);
    __atomic_store_n(&p->recovery_epoch,g.submit->recoveryEpoch(),__ATOMIC_RELAXED);
    __atomic_store_n(&p->seq,s+2u,__ATOMIC_RELEASE);
}

void completionWorker(thread_call_param_t,thread_call_param_t)
{
    IOLockLock(g.lock);
    if(__atomic_exchange_n(&g.interruptFailure,0,__ATOMIC_ACQ_REL)) {
        g.failed=true;
        g.status.noteFault();
        g.ring->recordFault();
        g.submit->scheduler()->fault(kIOReturnIOError,false);
    } else if(!g.failed) {
        const IOReturn status=g.submit->scheduler()->advance();
        if(status) {
            g.failed=true;
            g.status.noteFault();
            g.ring->recordFault();
            g.submit->scheduler()->fault(status,false);
        }
    }
    publishSharedStatus();
    ++g.completionEvent;
    IOLockWakeup(g.lock,&g.completionEvent,false);
    for(;;) {
        NativeAdrenoSurfaceRead *read=g.submit->scheduler()->takeCallback();
        if(!read) {
            break;
        }
        IOLockUnlock(g.lock);
        NativeAdrenoScheduler::invokeCallback(read);
        IOLockLock(g.lock);
        g.submit->scheduler()->finishCallback(read);
        IOLockWakeup(g.lock,read,false);
    }
    IOLockUnlock(g.lock);
    retryClosingClients();
}

NativeAdrenoMemoryDiagnostics kernelBoProfileSnapshot;
uint64_t kernelBoProfileSequence=0;
uint32_t boProfileDumpBusy=0;

/* Bounded ramoops/serial telemetry counters for ABI v2 bring-up. */
uint32_t gLogOpens=0,gLogRefusals=0,gLogMarks=0,gLogStreams=0;
uint32_t gLogQueries=0,gLogDevInfos=0,gLogTimestamps=0,gLogSubmits=0,gLogImports=0,gLogErrors=0;
#if XNU_TARGET_OS_OSX
uint32_t windowSubmits=0,windowFence=0;
#endif

/* Debounced 0x7fff / 0x7ffe streamed text buffer for IOLog visibility (256 B so full refusal/contract lines never truncate). */
IOLock *gStreamLock=nullptr;
char gStreamWho[20]{};
char gStreamText[256]{};
uint32_t gStreamKind=0;
uint32_t gStreamLen=0;
bool gStreamDirty=false;

void flushStreamLogNow()
{
    if(!gStreamLock) {
        return;
    }
    char who[20]{},text[256]{};
    uint32_t kind=0;
    bool emit=false;
    IOLockLock(gStreamLock);
    if(gStreamDirty && gStreamLen) {
        memcpy(who,gStreamWho,sizeof(who));
        memcpy(text,gStreamText,sizeof(text));
        kind=gStreamKind;
        gStreamDirty=false;
        if(gLogStreams<32) {
            ++gLogStreams;
            emit=true;
        }
    }
    IOLockUnlock(gStreamLock);
    if(emit) {
        who[sizeof(who)-1]=0;
        text[sizeof(text)-1]=0;
        IOLog("NativeAdrenoMetal: stream process=%s kind=%04x text=%s\n",who,kind,text);
    }
}

void streamFlushWorker(thread_call_param_t,thread_call_param_t)
{
    flushStreamLogNow();
}

void sanitizeProfileName(char *name,size_t length)
{
    if(!length) {
        return;
    }
    for(size_t index=0;index+1<length && name[index];++index) {
        const unsigned char character=static_cast<unsigned char>(name[index]);
        if(character<32 || character>126 || character=='"' || character=='\\') {
            name[index]='_';
        }
    }
    name[length-1]=0;
}

void printKernelBoProfile(uint64_t sequence,uint64_t sampled_us)
{
    const NativeAdrenoMemoryDiagnostics &records=kernelBoProfileSnapshot;
    IOLog("NativeAdrenoBO: kernel sequence=%llu sampled_us=%llu insert_attempts=%llu insertions=%llu\n",
        sequence,sampled_us,records.insert_attempts,records.insertions);
    IOLog("NativeAdrenoBO: kernel_objects sequence=%llu cached_objects=%llu peak_objects=%llu\n",
        sequence,records.cached_objects,records.peak_objects);
    IOLog("NativeAdrenoBO: kernel_bytes sequence=%llu cached_bytes=%llu peak_bytes=%llu\n",
        sequence,records.cached_bytes,records.peak_bytes);
    IOLog("NativeAdrenoBO: kernel_events sequence=%llu slow_total=%llu slow_count=%u\n",
        sequence,records.slow_total,records.slow_count);
    for(unsigned index=0;index<NativeAdrenoMemorySizeBucketCount;++index) {
        const NativeAdrenoMemoryBucketStats &bin=records.buckets[index];
        if(!bin.requests && !bin.lookups && !bin.bypassed) {
            continue;
        }
        IOLog("NativeAdrenoBO: kernel_bin_bytes sequence=%llu index=%u upper_bytes=%llu requested_bytes=%llu\n",
            sequence,index,bin.upper_bound_bytes,bin.bytes);
        IOLog("NativeAdrenoBO: kernel_bin_counts sequence=%llu index=%u requests=%llu lookups=%llu hits=%llu\n",
            sequence,index,bin.requests,bin.lookups,bin.hits);
        IOLog("NativeAdrenoBO: kernel_bin_misses sequence=%llu index=%u misses=%llu bypassed=%llu\n",
            sequence,index,bin.misses,bin.bypassed);
        IOLog("NativeAdrenoBO: kernel_bin_shape sequence=%llu index=%u miss_empty=%llu miss_size=%llu\n",
            sequence,index,bin.miss_reason[0],bin.miss_reason[1]);
        IOLog("NativeAdrenoBO: kernel_bin_attributes sequence=%llu index=%u miss_attributes=%llu miss_quarantined=%llu\n",
            sequence,index,bin.miss_reason[2],bin.miss_reason[3]);
    }
    static const char *rejectNames[]={"not_owned","not_prepared","not_wc","quarantined",
        "no_spans","zero_size","oversized","no_evictable_entry","no_slot","imported",
        "pooled","memory_pressure","busy"};
    for(unsigned index=0;index<NativeAdrenoBackingRejectReasonCount;++index) {
        if(records.insert_reject[index]) {
            IOLog("NativeAdrenoBO: kernel_reject sequence=%llu reason=%s count=%llu\n",
                sequence,rejectNames[index],records.insert_reject[index]);
        }
    }
    static const char *evictionNames[]={"object_limit","byte_limit","client_close",
        "memory_pressure","allocation_retry"};
    for(unsigned index=0;index<NativeAdrenoBackingEvictReasonCount;++index) {
        if(records.eviction_attempts[index] || records.evictions[index] || records.eviction_failures[index]) {
            IOLog("NativeAdrenoBO: kernel_evict_counts sequence=%llu reason=%s attempts=%llu failures=%llu\n",
                sequence,evictionNames[index],records.eviction_attempts[index],records.eviction_failures[index]);
            IOLog("NativeAdrenoBO: kernel_evict_size sequence=%llu reason=%s objects=%llu bytes=%llu\n",
                sequence,evictionNames[index],records.evictions[index],records.evicted_bytes[index]);
        }
    }
    static const char *operationNames[]={"allocation","owned_descriptor_release",
        "imported_descriptor_release","import"};
    static const char *sourceNames[]={"unknown","kernel_owned","user_owned","imported"};
    static const char *cacheNames[]={"not_requested","hit","miss"};
    for(unsigned index=0;index<records.slow_count && index<NativeAdrenoMemorySlowEventCount;++index) {
        const NativeAdrenoMemorySlowEvent &event=records.slow[index];
        const unsigned operation=static_cast<unsigned>(event.operation);
        const unsigned source=static_cast<unsigned>(event.source);
        const unsigned cache=static_cast<unsigned>(event.cache_result);
        char process[sizeof(event.process)];
        memcpy(process,event.process,sizeof(process));
        sanitizeProfileName(process,sizeof(process));
        IOLog("NativeAdrenoBO: kernel_slow process=\"%.*s\" sequence=%llu sampled_us=%llu operation=%s source=%s cache=%s\n",
            int(sizeof(process)-1),process,event.sequence,event.sampled_us,
            operation<4?operationNames[operation]:"unknown",source<4?sourceNames[source]:"unknown",
            cache<3?cacheNames[cache]:"unknown");
        IOLog("NativeAdrenoBO: kernel_slow_object sequence=%llu elapsed_us=%llu bytes=%llu spans=%llu output_bits=%u flags=%x\n",
            event.sequence,event.elapsed_us,event.bytes,event.spans,event.output_bits,event.flags);
        IOLog("NativeAdrenoBO: kernel_slow_cache sequence=%llu cached_objects=%u cached_bytes=%llu available_pages=%llu\n",
            event.sequence,event.cached_objects,event.cached_bytes,event.available_pages);
    }
}

void dumpBoProfiles()
{
    if(!g.published || !g.lock) {
        return;
    }
    if(__atomic_exchange_n(&boProfileDumpBusy,1,__ATOMIC_ACQUIRE)) {
        IOLog("NativeAdrenoBO: sample=dump_busy\n");
        return;
    }

    if(IOLockTryLock(g.lock)) {
        NativeAdrenoMemory::copyDiagnostics(&kernelBoProfileSnapshot);
        const uint64_t sampled_us=g.clock.now_us?g.clock.now_us(g.clock.cookie):0;
        const uint64_t sequence=++kernelBoProfileSequence;
        IOLockUnlock(g.lock);
        printKernelBoProfile(sequence,sampled_us);
    } else {
        IOLog("NativeAdrenoBO: kernel_sample=lock_busy\n");
    }
    __atomic_store_n(&boProfileDumpBusy,0,__ATOMIC_RELEASE);
}
}

class NativeAdrenoGpuPublished : public IOService {
    OSDeclareDefaultStructors(NativeAdrenoGpuPublished)
public:
    IOReturn newUserClient(task_t owningTask,void *securityID,UInt32 type,
        OSDictionary *properties,IOUserClient **handler) APPLE_KEXT_OVERRIDE;
};
OSDefineMetaClassAndStructors(NativeAdrenoGpuPublished,IOService)

class AGXDeviceUserClient : public IOUserClient {
    OSDeclareDefaultStructors(AGXDeviceUserClient)
    bool live_=false;
    bool closing_=false;
    bool closeDeferred_=false;
    IOReturn viewTeardownStatus_=kIOReturnSuccess;
    bool handoffOnly_=false;
    bool kernel_=false;
    NativeAdrenoUserClient *core_=nullptr;   /* own core; deleted in free(), so a call that raced the close sees live_ false, never freed memory */
    unsigned slot_=NativeAdrenoMaxClients;
    uint64_t connectionGeneration_=0;
    char name_[20]{};
    IOLock *legacyCpuLock_=nullptr; /* Serializes legacy lease changes and cached-view teardown. */
    /* One user-view descriptor per BO token, reused by every clientMemoryForType call. IOConnectUnmapMemory64 asks clientMemoryForType for
     * the descriptor again and unmaps only a mapping that belongs to THAT descriptor (kIOMapReference); a fresh descriptor per call made the
     * unmap a silent no-op, the user PTEs outlived BoCpuUnmap, and BoFree handed pages with a live user mapping to the VM:
     * pmap_assert_free panicked the freeing core and the panic screen parked it (the "BoFree hang", dead touch). */
    struct View {uint32_t token;IOMemoryDescriptor *descriptor;};
    /* One view per live BO token. The cache must hold every BO the client can have (NativeAdrenoClientMaxObjects). */
    enum {MaxViews=NativeAdrenoClientMaxObjects};
    View *views_=nullptr;   /* on the heap: 4096 entries would make the client object too big for the kernel allocator's fixed-size classes */
    IOReturn dropViews(uint32_t token);
    IOReturn finishCloseLocked();
    IOReturn legacyMemoryForType(UInt32,IOOptionBits *,IOMemoryDescriptor **);
    IOReturn runLegacyCpuMapping(uint32_t,const void *,size_t,void *,size_t);
    static IOReturn action(OSObject *target,void *reference,IOExternalMethodArguments *arguments);
    IOReturn run(uint32_t method,const void *input,size_t input_size,void *output,size_t output_size);
public:
    bool initializeMethodLocks();
    void setHandoffOnly() {handoffOnly_=true;}
    unsigned slot() const {return slot_;}
    IOReturn mount(bool kernel,unsigned connection_limit);
    friend IOReturn runCore(AGXDeviceUserClient *,uint32_t,const void *,size_t,void *,size_t);
    friend void nativeAdrenoMailboxPoller(void *,wait_result_t);
    IOReturn clientClose() APPLE_KEXT_OVERRIDE;
    void retryClose();
    void free() APPLE_KEXT_OVERRIDE;
    IOReturn clientMemoryForType(UInt32 type,IOOptionBits *options,IOMemoryDescriptor **memory) APPLE_KEXT_OVERRIDE;
    IOReturn externalMethod(uint32_t selector,IOExternalMethodArguments *arguments,
        IOExternalMethodDispatch *dispatch,OSObject *target,void *reference) APPLE_KEXT_OVERRIDE;
};
OSDefineMetaClassAndStructors(AGXDeviceUserClient,IOUserClient)

/* NativeAdrenoControl accepts the administrator's first hardware start
 * request after userspace has connected USB. Its properties report progress;
 * NativeAdrenoGpuPublished appears after the CP has completed GPU work. */
class NativeAdrenoControl : public IOService {
    OSDeclareDefaultStructors(NativeAdrenoControl)
public:
    IOReturn setProperties(OSObject *properties) APPLE_KEXT_OVERRIDE;
};
OSDefineMetaClassAndStructors(NativeAdrenoControl,IOService)

static NativeAdrenoControl *controlService=nullptr;

IOReturn NativeAdrenoControl::setProperties(OSObject *properties)
{
    const IOReturn privilege=IOUserClient::clientHasPrivilege(current_task(),kIOClientPrivilegeAdministrator);
    if(privilege) {
        return privilege;
    }
    OSDictionary *dictionary=OSDynamicCast(OSDictionary,properties);
    if(!dictionary || dictionary->getCount()!=1 || dictionary->getObject("Start")!=kOSBooleanTrue) {
        return kIOReturnBadArgument;
    }
    return native_adreno_a6xx_request_start();
}

extern "C" void native_adreno_control_update(uint32_t step,uint32_t status,const char *state)
{
    NativeAdrenoControl *control=controlService;
    if(!control) {
        return;
    }
    control->setProperty("Step",step,32);
    control->setProperty("Status",status,32);
    control->setProperty("State",state);
    control->setProperty("Attempted",state && strcmp(state,"waiting")?kOSBooleanTrue:kOSBooleanFalse);
}

extern "C" IOReturn native_adreno_control_publish(void)
{
    if(controlService) {
        return kIOReturnBusy;
    }
    NativeAdrenoControl *control=new NativeAdrenoControl;
    if(!control || !control->init() || !control->attach(IOService::getPlatform())) {
        OSSafeReleaseNULL(control);
        return kIOReturnNoResources;
    }
    controlService=control;
    control->setName("NativeAdrenoControl");
    control->setProperty("NativeSandboxGrant",kOSBooleanTrue);
    control->setProperty("ChipId",0x06030500u,32);
    native_adreno_control_update(0,0,"waiting");
    control->registerService();
    return kIOReturnSuccess;
}

extern "C" IOReturn native_adreno_initialize_classes(void)
{
    static bool initialized=false;
    if(initialized) {
        return kIOReturnBusy;
    }
    void *handle=OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if(!handle) {
        return kIOReturnNoResources;
    }
    native_adreno_publish_static_init();
    const OSReturn status=OSMetaClass::postModLoad(handle);
    if(status!=kOSReturnSuccess) {
        return status;
    }
    initialized=true;
    return kIOReturnSuccess;
}

void nativeAdrenoMailboxPoller(void *,wait_result_t)
{
    thread_set_thread_name(current_thread(),"sheng-gpu-mailbox");
    uint32_t last=0;
    uint64_t lastGeneration=0;
    for(;;) {
        IOSleep(1);
        uint8_t input[0x700],output[0x700];
        IOLockLock(g.lock);
        AGXDeviceUserClient *owner=gMailboxOwner;
        if(!owner || !gMailboxWords) {
            IOLockUnlock(g.lock);
            continue;
        }
        const uint64_t generation=owner->connectionGeneration_;
        const uint32_t request=gMailboxWords[1];
        if((generation==lastGeneration && request==last) || request==gMailboxWords[2]) {
            IOLockUnlock(g.lock);
            continue;
        }
        last=request;
        lastGeneration=generation;
        const uint32_t method=gMailboxWords[3],in_size=gMailboxWords[5],out_size=gMailboxWords[6];
        const bool validSizes=in_size<=sizeof(input) && out_size<=sizeof(output);
        if(validSizes) {
            memcpy(input,const_cast<uint32_t *>(gMailboxWords)+0x10,in_size);
        }
        owner->retain();
        IOLockUnlock(g.lock);

        IOReturn status=kIOReturnBadArgument;
        if(validSizes) {
            if(method>=NativeAdrenoMethodQuery && method<=NativeAdrenoMethodGetDeviceInfo) {
                /* The native dispatcher holds the same IPC read lock as a
                 * userspace call. Task-bound import and V2 map are unavailable
                 * to this kernel-thread transport. */
                IOExternalMethodArguments arguments{};
                arguments.selector=method;
                arguments.structureInput=input;
                arguments.structureInputSize=in_size;
                arguments.structureOutput=output;
                arguments.structureOutputSize=out_size;
                status=owner->callExternalMethod(method,&arguments);
            } else {
                status=kIOReturnUnsupported;
            }
        }

        IOLockLock(g.lock);
        if(gMailboxOwner==owner && owner->connectionGeneration_==generation && gMailboxWords[1]==request) {
            if(!status) {
                memcpy(const_cast<uint32_t *>(gMailboxWords)+0x200,output,out_size);
            }
            ++native_adreno_metal_diag.mb_calls;
            gMailboxWords[4]=uint32_t(status);
            __asm__ volatile("dmb sy" ::: "memory");
            gMailboxWords[2]=request;
            __asm__ volatile("dmb sy" ::: "memory");
        }
        IOLockUnlock(g.lock);
        owner->release();
    }
}

/* The client log row of name (created for the first eight names); null when the table is full. Under g.lock. */
static NativeAdrenoClientRecord *clientRecord(const char *name)
{
    for(auto &record:native_adreno_client_log) {
        if(!record.name[0]) {strlcpy(record.name,name,sizeof record.name);record.slot=0xff;return &record;}
        if(!strncmp(record.name,name,sizeof record.name))return &record;
    }
    return nullptr;
}
static bool containsTag(const char *s, const char *needle)
{
    if (!s || !needle || !*needle) return false;
    for (; *s; ++s) {
        const char *a = s, *b = needle;
        while (*b && *a == *b) { ++a; ++b; }
        if (!*b) return true;
    }
    return false;
}
IOReturn AGXDeviceUserClient::mount(bool kernel,unsigned connection_limit)
{
    proc_selfname(name_,sizeof name_);
    NativeAdrenoUserClient *core=new NativeAdrenoUserClient;
    if(!core) {
        return kIOReturnNoMemory;
    }
    IOLockLock(g.lock);
    bool ok=false;
    NativeAdrenoClientRecord *record=kernel?nullptr:clientRecord(name_);
    unsigned active=0;
    for(unsigned index=0;index<NativeAdrenoMaxClients;++index) {
        if(g.slots[index] && !strncmp(g.slot_names[index],name_,sizeof(name_))) {
            ++active;
        }
    }
    const bool capped=!kernel && connection_limit && active>=connection_limit;
    /* Slot 0: render server (896 MiB).
     * Slots 1..3: reserved large windows (WebKit 768 MiB, Safari 128 MiB, iconservicesagen 160 MiB).
     * Slots 4..5: Electron/Chromium/GPU heavy apps (256 MiB each).
     * Slots 6..9: core desktop UI (96 MiB each: ControlCenter, SystemUIServer, System Settings, Finder, Dock).
     * Slots 10..31: regular clients (32 MiB each), falling back to free reserved slots only when full. */
    unsigned slot=NativeAdrenoMaxClients;
    if(kernel)slot=g.kernel_client?NativeAdrenoMaxClients:0;
    else {
        if(!strncmp(name_,kRenderServer,sizeof name_) && !g.slots[0])slot=0;
        else if(!strncmp(name_,"com.apple.WebKit",16) && !g.slots[1])slot=1;
        else if(!strncmp(name_,"Safari",6) && !g.slots[2])slot=2;
        else if(!strncmp(name_,"iconservicesagen",16) && !g.slots[3])slot=3;
        else if(containsTag(name_,"Helper") || containsTag(name_,"GPU") || containsTag(name_,"Electron") ||
                containsTag(name_,"Chrome") || containsTag(name_,"Chromium") || containsTag(name_,"Code") ||
                containsTag(name_,"DeepSeek")) {
            for(unsigned i=4;slot==NativeAdrenoMaxClients && i<=5;++i)if(!g.slots[i])slot=i;
        }
        else if(!strncmp(name_,"ControlCenter",13) || !strncmp(name_,"SystemUIServer",14) ||
                !strncmp(name_,"System Settings",15) || !strncmp(name_,"Finder",6) || !strncmp(name_,"Dock",4)) {
            for(unsigned i=6;slot==NativeAdrenoMaxClients && i<=9;++i)if(!g.slots[i])slot=i;
        }
        for(unsigned i=10;slot==NativeAdrenoMaxClients && i<NativeAdrenoMaxClients;++i)if(!g.slots[i])slot=i;
        for(unsigned i=1;slot==NativeAdrenoMaxClients && i<=9;++i)if(!g.slots[i])slot=i;
    }
    const IOReturn opened=g.failed?kIOReturnNotReady:capped?kIOReturnBusy:
        slot<NativeAdrenoMaxClients?core->open(NativeAdrenoAbiVersion,g.vm,g.submit,g.ring,g.input_bits,g.output_bits):kIOReturnNoSpace;
    IOReturn result=opened;
    if(opened!=kIOReturnSuccess) {native_adreno_mount_fail[0]=slot<NativeAdrenoMaxClients?2:1;native_adreno_mount_fail[1]=uint32_t(opened);native_adreno_mount_fail[2]=slot;native_adreno_mount_fail[3]=native_adreno_mount_fail[3]+1;}
    if(opened==kIOReturnSuccess) {
        if(g.timer)core->attachTimer(g.timer);
        if(g.info)core->attachDeviceInfo(g.info);
        core->attachStatus(&g.status);
        /* Queue ranges: the kernel client keeps range 0 alone (no user slot is live while the board's self-test runs); users get their slot's. */
        const IOReturn scoped=kernel?core->setScope(0,0,0):core->setScope(slot*NativeAdrenoAbiMaxQueues,kClientWindows[slot].start,kClientWindows[slot].bytes);
        result=scoped;
        if(scoped==kIOReturnSuccess) {
            core_=core;core=nullptr;slot_=slot;kernel_=kernel;live_=true;ok=true;
            if(kernel) {
                g.kernel_client=true;
            } else {
                g.slots[slot]=true;
                strlcpy(g.slot_names[slot],name_,sizeof(g.slot_names[slot]));
            }
            if(!kernel) {
                static uint64_t nextGeneration=0;
                connectionGeneration_=++nextGeneration;
            }
            ++g.opened;
            if(record) {
                ++record->opens;
                record->slot=slot;
            }
        } else {
            native_adreno_mount_fail[0]=3;native_adreno_mount_fail[1]=uint32_t(scoped);native_adreno_mount_fail[2]=slot;native_adreno_mount_fail[3]=native_adreno_mount_fail[3]+1;
            core->releaseAll(&g.clock,0);
        }
    }
    /* The mailbox page and its poller serve the render server's connection only. */
    if(ok && !kernel && slot==0 && !strncmp(name_,kRenderServer,sizeof name_)) {
        if(!gMailbox) {
            gMailbox=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,kIODirectionInOut,4096,4096);
            if(gMailbox) {gMailboxWords=static_cast<volatile uint32_t *>(gMailbox->getBytesNoCopy());memset(const_cast<uint32_t *>(gMailboxWords),0,4096);}
        }
        if(gMailboxWords) {
            memset(const_cast<uint32_t *>(gMailboxWords),0,4096);
            gMailboxWords[0]=NativeAdrenoMailboxMagic;
            if(!gPollerStarted) {
                thread_t thread=nullptr;
                if(kernel_thread_start(nativeAdrenoMailboxPoller,nullptr,&thread)==KERN_SUCCESS) {thread_deallocate(thread);gPollerStarted=true;}
            }
        }
        if(gMailboxOwner)gMailboxOwner->release();
        retain();gMailboxOwner=this;
    }
    IOLockUnlock(g.lock);
    if(core)delete core;
    return result;
}
bool AGXDeviceUserClient::initializeMethodLocks()
{
    legacyCpuLock_=IOLockAlloc();
    return legacyCpuLock_!=nullptr;
}
/* Removes the cached view(s) of token (0 = all) and tears down every user mapping of them, so the BO's pages are never freed while a user
 * PTE still points at them. The caller holds legacyCpuLock_ through teardown
 * and the corresponding lease decrement, or has exclusive final ownership. */
IOReturn AGXDeviceUserClient::dropViews(uint32_t token)
{
    for(;;) {
        IOMemoryDescriptor *view=nullptr;
        size_t index=MaxViews;
        IOLockLock(g.lock);
        const IOReturn previous=viewTeardownStatus_;
        if(!previous && views_) {
            for(size_t i=0;i<MaxViews;++i) {
                if(views_[i].descriptor && (!token || views_[i].token==token)) {
                    view=views_[i].descriptor;
                    index=i;
                    break;
                }
            }
        }
        IOLockUnlock(g.lock);
        if(previous || !view) {
            return previous;
        }

        /* removeMappingForDescriptor transfers a retained map out of the client's
         * mapping set. Its user PTEs must be removed before the BO can release pages. */
        while(IOMemoryMap *map=removeMappingForDescriptor(view)) {
            const IOReturn status=map->unmap();
            map->release();
            if(status) {
                IOLockLock(g.lock);
                viewTeardownStatus_=status;
                IOLockUnlock(g.lock);
                return status;
            }
            __atomic_fetch_add(&native_adreno_metal_diag.forced_unmaps,1,__ATOMIC_RELAXED);
        }

        IOLockLock(g.lock);
        views_[index].descriptor=nullptr;
        views_[index].token=0;
        IOLockUnlock(g.lock);
        view->release();
    }
}

IOReturn AGXDeviceUserClient::finishCloseLocked()
{
    if(!live_)return kIOReturnSuccess;
    const uint64_t peak=core_->windowPeak();
    const IOReturn status=core_->releaseAll(&g.clock,0);
    if(!status) {
        live_=false;
        if(kernel_) {
            g.kernel_client=false;
        } else if(slot_<NativeAdrenoMaxClients) {
            g.slots[slot_]=false;
            memset(g.slot_names[slot_],0,sizeof(g.slot_names[slot_]));
        }
        ++g.closed;native_adreno_metal_diag.closes=native_adreno_metal_diag.closes+1;
        if(NativeAdrenoClientRecord *record=kernel_?nullptr:clientRecord(name_)) {
            record->closes=record->closes+1;record->slot=0xff;
            if(peak>>20>record->peak_mib)record->peak_mib=uint32_t(peak>>20);
        }
        publishSharedStatus();
    }
    return status;
}

static void queueClosingClientLocked(AGXDeviceUserClient *client)
{
    for(auto &slot:closingClients) {
        if(slot==client)return;
    }
    for(auto &slot:closingClients) {
        if(!slot) {
            client->retain();
            slot=client;
            return;
        }
    }
}

static void retryClosingClients()
{
    AGXDeviceUserClient *pending[NativeAdrenoMaxClients + 1]{};
    size_t count=0;
    IOLockLock(g.lock);
    for(auto &slot:closingClients) {
        if(slot) {
            pending[count++]=slot;
            slot=nullptr;
        }
    }
    IOLockUnlock(g.lock);
    for(size_t i=0;i<count;++i) {
        pending[i]->retryClose();
        pending[i]->release();
    }
}

void AGXDeviceUserClient::retryClose()
{
    IOLockLock(g.lock);
    if(!closeDeferred_ || !live_) {
        closeDeferred_=false;
        IOLockUnlock(g.lock);
        return;
    }
    const IOReturn status=finishCloseLocked();
    if(status==kIOReturnTimeout || status==kIOReturnBusy) {
        if(!g.failed) {
            queueClosingClientLocked(this);
        } else {
            closeDeferred_=false;
        }
        IOLockUnlock(g.lock);
        return;
    }
    closeDeferred_=false;
    IOLockUnlock(g.lock);
    if(!status)terminate();
}

IOReturn AGXDeviceUserClient::clientClose()
{
    IOLockLock(g.lock);
    closing_=true;
    if(live_) {
        core_->beginClose();
        thread_call_enter(g.completionCall);
    }
    IOLockWakeup(g.lock,&g.completionEvent,false);
    AGXDeviceUserClient *mailbox=nullptr;
    if(gMailboxOwner==this) {mailbox=gMailboxOwner;gMailboxOwner=nullptr;}
    IOLockUnlock(g.lock);
    if(handoffOnly_ && integration.displayClose)integration.displayClose(this);

    IOLockLock(legacyCpuLock_);
    IOReturn status=dropViews(0);
    IOLockUnlock(legacyCpuLock_);
    IOLockLock(g.lock);
    if(!status && live_) {
        uint64_t deadline=0;
        clock_interval_to_deadline(2000,kMillisecondScale,&deadline);
        for(;;) {
            status=finishCloseLocked();
            if((status!=kIOReturnTimeout && status!=kIOReturnBusy) || g.failed) {
                break;
            }
            if(IOLockSleepDeadline(g.lock,&g.completionEvent,deadline,THREAD_ABORTSAFE)!=THREAD_AWAKENED) {
                status=finishCloseLocked();
                break;
            }
        }
        /* If a BO is still busy after the bounded wait, defer close cleanup to completionWorker
         * instead of permanently leaking the client slot (b0b8218608). */
        if((status==kIOReturnTimeout || status==kIOReturnBusy) && live_ && !g.failed) {
            closeDeferred_=true;
            queueClosingClientLocked(this);
            thread_call_enter(g.completionCall);
        }
    }
    IOLockUnlock(g.lock);
    if(mailbox)mailbox->release();
    if(!status)terminate();
    return status;
}
void AGXDeviceUserClient::free()
{
    const IOReturn status=dropViews(0);
    if(!status && views_) {IODelete(views_,View,MaxViews);views_=nullptr;}
    /* Still live only when a teardown failed: its objects stay referenced by the VM and the ring, so the core is kept, not freed. */
    if(core_ && !live_) {delete core_;core_=nullptr;}
    if(legacyCpuLock_) {
        IOLockFree(legacyCpuLock_);
        legacyCpuLock_=nullptr;
    }
    if(handoffOnly_ && integration.displayClose)integration.displayClose(this);
    IOUserClient::free();
}
IOReturn AGXDeviceUserClient::clientMemoryForType(UInt32 type,IOOptionBits *options,IOMemoryDescriptor **memory)
{
    if(memory)*memory=nullptr;
    if(!memory || !options)return kIOReturnBadArgument;
    IOLockLock(g.lock);
    const bool ready=!closing_ && !viewTeardownStatus_;
    const bool scanoutReady=ready && handoffOnly_;
    IOLockUnlock(g.lock);
    if(!ready)return kIOReturnNotReady;
    if(type==NativeAdrenoScanoutType) {
        if(!scanoutReady)return kIOReturnNotReady;
        IOMemoryDescriptor *scanout=integration.displayMemory?integration.displayMemory(current_task(),this):nullptr;
        if(!scanout)return kIOReturnNotReady;
        *memory=scanout;                        /* already retained for the caller */
        *options=kIOMapAnywhere|kIOMapInhibitCache;   /* firmware framebuffer: device memory, never cached by the CPU */
        return kIOReturnSuccess;
    }
    if(type==NativeAdrenoStatusPageType) {
        IOLockLock(g.lock);
        if(live_ && gStatusPageEnabled && gStatusPage) {
            gStatusPage->retain();
            *memory=gStatusPage;
            *options=kIOMapAnywhere|kIOMapReadOnly;
            IOLockUnlock(g.lock);
            return kIOReturnSuccess;
        }
        IOLockUnlock(g.lock);
        return kIOReturnNotReady;
    }
    if(type==NativeAdrenoMailboxType) {
        IOLockLock(g.lock);
        if(live_ && gMailbox && gMailboxOwner==this) {
            gMailbox->retain();
            *memory=gMailbox;
            *options=kIOMapAnywhere;   /* ordinary cached memory: both sides are CPUs, so it is coherent */
            native_adreno_metal_diag.mb_maps=native_adreno_metal_diag.mb_maps+1;
            IOLockUnlock(g.lock);
            return kIOReturnSuccess;
        }
        IOLockUnlock(g.lock);
        return kIOReturnNotReady;
    }
    if(!legacyCpuLock_)return kIOReturnNotReady;
    IOLockLock(legacyCpuLock_);
    const IOReturn status=legacyMemoryForType(type,options,memory);
    IOLockUnlock(legacyCpuLock_);
    return status;
}

IOReturn AGXDeviceUserClient::legacyMemoryForType(UInt32 type,IOOptionBits *options,IOMemoryDescriptor **memory)
{
    IOReturn status=kIOReturnNotFound;
    native_adreno_view_diag[0]=native_adreno_view_diag[0]+1;
    /* [5]: threads inside this function right now (a thread stuck here, on the gate or in a mapping, shows as a non-zero count that stays). */
    struct Inside {Inside() {__atomic_fetch_add(&native_adreno_view_diag[5],1,__ATOMIC_RELAXED);} ~Inside() {__atomic_fetch_sub(&native_adreno_view_diag[5],1,__ATOMIC_RELAXED);}} inside;
    IOLockLock(g.lock);
    if(!live_ || closing_ || viewTeardownStatus_) {
        IOLockUnlock(g.lock);
        return kIOReturnNotReady;
    }
    if(!views_)views_=IONewZero(View,MaxViews);
    if(!views_) {IOLockUnlock(g.lock);return kIOReturnNoMemory;}
    for(size_t i=0;i<MaxViews;++i)if(views_[i].descriptor && views_[i].token==type) {
        NativeAdrenoMemory *cachedBacking=live_?core_->memoryForToken(type):nullptr;
        views_[i].descriptor->retain();*memory=views_[i].descriptor;
        *options=kIOMapAnywhere|((cachedBacking && cachedBacking->writeCombined())?kIOMapWriteCombineCache:kIOMapCopybackCache);
        native_adreno_view_diag[2]=native_adreno_view_diag[2]+1;
        IOLockUnlock(g.lock);
        return kIOReturnSuccess;
    }
    NativeAdrenoMemory *backing=live_?core_->memoryForToken(type):nullptr;
    if(backing) {
        /* The descriptor describes the BO's physical spans. The caller requests
         * the allocation's cache mode; dropViews removes each mapping before
         * the BO releases its pages. */
        /* A BO's pages can come scattered, one span per page (a 64 MiB BO is 16384 of them): the descriptor takes them all, as many as the GPU's
         * own table accepts. A fixed 64-entry array made every scattered BO above 256 KiB fail to map (VK_ERROR_MEMORY_MAP_FAILED, int-084),
         * only when memory happened to be fragmented. The descriptor copies the ranges. */
        enum {MaxSpans=65536};
        const size_t count=backing->spanCount();
        if(!count || count>MaxSpans)status=kIOReturnNoResources;
        else {
            IOAddressRange *ranges=IONewData(IOAddressRange,count);
            if(!ranges)status=kIOReturnNoMemory;
            else {
                for(size_t i=0;i<count;++i)ranges[i]={backing->spans()[i].physical,backing->spans()[i].bytes};
                IOMemoryDescriptor *descriptor=IOMemoryDescriptor::withAddressRanges(ranges,(UInt32)count,
                    static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryTypePhysical64),nullptr);
                IODeleteData(ranges,IOAddressRange,count);
                if(!descriptor)status=kIOReturnNoMemory;
                else {
                    bool cached=false;
                    for(size_t i=0;i<MaxViews;++i)if(!views_[i].descriptor) {views_[i].token=type;views_[i].descriptor=descriptor;descriptor->retain();cached=true;break;}
                    if(!cached) {
                        /* Never hand out a view that cannot be torn down again. */
                        descriptor->release();
                        status=kIOReturnNoResources;
                    } else {
                        *memory=descriptor;
                        *options=kIOMapAnywhere|(backing->writeCombined()?kIOMapWriteCombineCache:kIOMapCopybackCache);
                        native_adreno_view_diag[1]=native_adreno_view_diag[1]+1;
                        status=kIOReturnSuccess;
                    }
                }
            }
        }
    }
    IOLockUnlock(g.lock);
    if(status){native_adreno_view_diag[3]=native_adreno_view_diag[3]+1;native_adreno_view_diag[4]=(uint32_t)status;}
    return status;
}
/* Fence waits as the callers see them (int-147; method 6's own statistics count every poll): [0] waits, [1] us waited in total, [2] pauses
 * taken outside the connection lock, [3] the longest wait in us. */
extern "C" {volatile uint64_t native_adreno_wait_outer[4];}
static IOReturn runCore(AGXDeviceUserClient *connection,uint32_t method,const void *input,size_t input_size,void *output,size_t output_size)
{
    const uint64_t entered=g.clock.now_us?g.clock.now_us(g.clock.cookie):0;
    IOLockLock(g.lock);
    const uint64_t entryLockWait=entered?g.clock.now_us(g.clock.cookie)-entered:0;
    if(method==NativeAdrenoMethodSetMetadata && input && input_size==sizeof(NativeAdrenoAbiMetadata)) {
        const NativeAdrenoAbiMetadata *meta=static_cast<const NativeAdrenoAbiMetadata *>(input);
        /* The raw test's line and the Turnip phase's line ("T ..." result or "W ..." watchdog sample) are kept apart, so neither hides the other. */
        const bool turnip=meta->bytes>=2 && (meta->text[0]=='T' || meta->text[0]=='W') && meta->text[1]==' ';
        char *line=turnip?native_adreno_metal_diag.report2:native_adreno_metal_diag.report;
        uint32_t n=meta->bytes<sizeof(native_adreno_metal_diag.report)-1?meta->bytes:uint32_t(sizeof(native_adreno_metal_diag.report)-1);
        memset(line,0,sizeof(native_adreno_metal_diag.report));
        memcpy(line,meta->text,n);
        native_adreno_metal_diag.reports=native_adreno_metal_diag.reports+1;
    }
    /* Concurrent core calls retain one active count per method. The diagnostic
     * marker names a method that is still inside the driver. */
    if(method<=NativeAdrenoMethodSubmitManifestFlex) {
        ++activeCoreCalls[method];
    }
    native_adreno_metal_diag.inflight=method+1;
    native_adreno_metal_diag.inflight_since_calls=native_adreno_metal_diag.calls;
    IOLockUnlock(g.lock);
    IOReturn status;
    uint64_t timeoutNs=0;
    bool sleepingWait=false;
    bool sampleWindow=false;
    NativeAdrenoAbiWaitFence legacyPoll{};
    const void *waitInput=input;
    if(method==NativeAdrenoMethodWaitFence && input && input_size==sizeof(legacyPoll)) {
        memcpy(&legacyPoll,input,sizeof(legacyPoll));
        timeoutNs=legacyPoll.timeout_ns;
        legacyPoll.timeout_ns=0;
        waitInput=&legacyPoll;
        sleepingWait=true;
    }
    if(sleepingWait) {
        uint64_t interval=0,deadline=0,pauses=0;
        if(timeoutNs!=UINT64_MAX) {
            nanoseconds_to_absolutetime(timeoutNs,&interval);
            clock_absolutetime_interval_to_deadline(interval,&deadline);
        }
        IOLockLock(g.lock);
        for(;;) {
            status=connection->live_ && !connection->closing_ && !connection->viewTeardownStatus_ && !g.failed?
                connection->core_->dispatch(method,waitInput,input_size,output,output_size,&g.clock):kIOReturnNotReady;
            if(status==kIOReturnSuccess) {
                publishSharedStatus();
            }
            if(status!=kIOReturnTimeout || !timeoutNs) {
                break;
            }
            ++pauses;
            uint64_t stepDeadline=deadline;
            if(timeoutNs==UINT64_MAX) {
                clock_interval_to_deadline(500,kMillisecondScale,&stepDeadline);
            }
            const int awakened=IOLockSleepDeadline(g.lock,&g.completionEvent,stepDeadline,THREAD_ABORTSAFE);
            if(awakened==THREAD_TIMED_OUT && timeoutNs==UINT64_MAX) {
                continue;
            }
            if(awakened!=THREAD_AWAKENED) {
                status=kIOReturnAborted;
                /* The deadline passed without a completion wakeup: poll once more so a
                 * finished fence is not reported as a timeout when the interrupt is missing. */
                if(awakened==THREAD_TIMED_OUT) {
                    status=connection->live_ && !connection->closing_ && !connection->viewTeardownStatus_ && !g.failed?
                        connection->core_->dispatch(method,waitInput,input_size,output,output_size,&g.clock):kIOReturnNotReady;
                    if(status==kIOReturnSuccess) {
                        publishSharedStatus();
                    }
                }
                break;
            }
        }
        const uint64_t waited=g.clock.now_us(g.clock.cookie)-entered;
        native_adreno_wait_outer[0]=native_adreno_wait_outer[0]+1;
        native_adreno_wait_outer[1]=native_adreno_wait_outer[1]+waited;
        native_adreno_wait_outer[2]=native_adreno_wait_outer[2]+pauses;
        if(waited>native_adreno_wait_outer[3]) {
            native_adreno_wait_outer[3]=waited;
        }
        IOLockUnlock(g.lock);
    } else {
        const uint64_t lockBegan=g.clock.now_us?g.clock.now_us(g.clock.cookie):0;
        IOLockLock(g.lock);
        if(lockBegan && g.clock.now_us) {
            native_adreno_profile_lock_wait(method,entryLockWait+g.clock.now_us(g.clock.cookie)-lockBegan);
        }
        if(method==NativeAdrenoMethodSubmit || method==NativeAdrenoMethodSubmitManifest ||
            method==NativeAdrenoMethodSubmitManifestFlex) {
            native_adreno_profile_set_client(connection->name_);
        }
        status=connection->live_ && !connection->closing_ && !connection->viewTeardownStatus_ && (!g.failed || method==NativeAdrenoMethodGetStatus)?
            connection->core_->dispatch(method,input,input_size,output,output_size,&g.clock):kIOReturnNotReady;
        if(!g.failed && (g.vm->poisoned() || g.submit->poisoned() || g.ring->poisoned())) {
            g.failed=true;
            g.status.noteFault();
            g.submit->scheduler()->fault(kIOReturnIOError,false);
            publishSharedStatus();
            IOLockWakeup(g.lock,&g.completionEvent,false);
            thread_call_enter(g.completionCall);
        } else if(method==NativeAdrenoMethodSubmit || method==NativeAdrenoMethodSubmitManifest ||
            method==NativeAdrenoMethodSubmitManifestFlex) {
#if XNU_TARGET_OS_OSX
            if(!status && !connection->kernel_ && !strncmp(connection->name_,kRenderServer,sizeof connection->name_) &&
               output && output_size==sizeof(NativeAdrenoAbiSubmitReply)) {
                windowFence=uint32_t(static_cast<const NativeAdrenoAbiSubmitReply *>(output)->fence);
                const uint32_t n=++windowSubmits;
                sampleWindow=n<=4 || !(n&(n-1));
            }
#endif
            publishSharedStatus();
        } else if(method==NativeAdrenoMethodBoMap || method==NativeAdrenoMethodBoFree) {
            publishSharedStatus();
        }
        if(method==NativeAdrenoMethodBoMap && !status && connection->live_ && !connection->kernel_)
            if(NativeAdrenoClientRecord *record=clientRecord(connection->name_))
                if(connection->core_->windowPeak()>>20>record->peak_mib)record->peak_mib=uint32_t(connection->core_->windowPeak()>>20);
        IOLockUnlock(g.lock);
    }
    IOLockLock(g.lock);
    if(method<=NativeAdrenoMethodSubmitManifestFlex) {
        --activeCoreCalls[method];
    }
    native_adreno_metal_diag.inflight=0;
    for(unsigned active=0;active<=NativeAdrenoMethodSubmitManifestFlex;++active) {
        if(activeCoreCalls[active]) {
            native_adreno_metal_diag.inflight=active+1;
            break;
        }
    }
    native_adreno_metal_diag.calls=native_adreno_metal_diag.calls+1;
    native_adreno_metal_diag.last_selector=method;
    native_adreno_metal_diag.last_status=uint32_t(status);
    IOLockUnlock(g.lock);
    /* Bounded IOLog telemetry outside g.lock for ABI v2 handshake & rendering bring-up. */
    if(method==NativeAdrenoMethodQuery) {
        if(__atomic_fetch_add(&gLogQueries,1,__ATOMIC_RELAXED)<8) {
            const NativeAdrenoAbiParams *p=(!status && output && output_size==sizeof(NativeAdrenoAbiParams))?
                static_cast<const NativeAdrenoAbiParams *>(output):nullptr;
            IOLog("NativeAdrenoMetal: query process=%s status=%08x abi=%u flags=%03x max_bo=%llu\n",
                connection->name_,uint32_t(status),p?p->abi_version:0u,p?p->flags:0u,
                p?(unsigned long long)p->max_bo_bytes:0ull);
        }
    } else if(method==NativeAdrenoMethodGetDeviceInfo) {
        if(__atomic_fetch_add(&gLogDevInfos,1,__ATOMIC_RELAXED)<4) {
            const NativeAdrenoAbiDeviceInfo *d=(!status && output && output_size==sizeof(NativeAdrenoAbiDeviceInfo))?
                static_cast<const NativeAdrenoAbiDeviceInfo *>(output):nullptr;
            IOLog("NativeAdrenoMetal: devinfo process=%s status=%08x chip=%08x flags=%x va=%llx+%llx\n",
                connection->name_,uint32_t(status),d?d->chip_id:0u,d?d->flags:0u,
                d?(unsigned long long)d->va_start:0ull,d?(unsigned long long)d->va_size:0ull);
        }
    } else if(method==NativeAdrenoMethodGetTimestamp) {
        if(__atomic_fetch_add(&gLogTimestamps,1,__ATOMIC_RELAXED)<8) {
            const NativeAdrenoAbiTimestamp *ts=(!status && output && output_size==sizeof(NativeAdrenoAbiTimestamp))?
                static_cast<const NativeAdrenoAbiTimestamp *>(output):nullptr;
            IOLog("NativeAdrenoMetal: timestamp process=%s status=%08x ticks=%llu\n",
                connection->name_,uint32_t(status),ts?(unsigned long long)ts->ticks:0ull);
        }
    } else if(method==NativeAdrenoMethodSubmit || method==NativeAdrenoMethodSubmitManifest ||
        method==NativeAdrenoMethodSubmitManifestFlex) {
        const bool logOk=__atomic_fetch_add(&gLogSubmits,1,__ATOMIC_RELAXED)<12;
        const bool logErr=status && __atomic_fetch_add(&gLogErrors,1,__ATOMIC_RELAXED)<8;
        if(logOk || logErr || sampleWindow) {
            const uint64_t fence=(!status && output && output_size==sizeof(NativeAdrenoAbiSubmitReply))?
                static_cast<const NativeAdrenoAbiSubmitReply *>(output)->fence:0;
            IOLog("NativeAdrenoMetal: submit process=%s m=%u status=%08x in=%zu fence=%llu\n",
                connection->name_,method,uint32_t(status),input_size,(unsigned long long)fence);
        }
    } else if(status && !(method==NativeAdrenoMethodWaitFence && status==kIOReturnTimeout)) {
        if(__atomic_fetch_add(&gLogErrors,1,__ATOMIC_RELAXED)<8) {
            IOLog("NativeAdrenoMetal: err process=%s m=%u status=%08x in=%zu out=%zu\n",
                connection->name_,method,uint32_t(status),input_size,output_size);
        }
    }
    return status;
}
IOReturn AGXDeviceUserClient::run(uint32_t method,const void *input,size_t input_size,void *output,size_t output_size)
{
    if(method==NativeAdrenoMethodNote) {
        if(!input || input_size!=sizeof(NativeAdrenoAbiNote) || output_size) {
            return kIOReturnBadArgument;
        }
        NativeAdrenoAbiNote note{};
        memcpy(&note,input,sizeof(note));
        if((note.kind!=NativeAdrenoNotePass && note.kind!=NativeAdrenoNotePipeline) ||
            note.count>NativeAdrenoNoteWords) {
            return kIOReturnBadArgument;
        }
        if(note.kind==NativeAdrenoNotePass) {
            __atomic_fetch_add(&native_adreno_pass_count,1,__ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&native_adreno_pipe_count,1,__ATOMIC_RELAXED);
        }
        return kIOReturnSuccess;
    }
    if(method==NativeAdrenoMethodSetPriority) {
        if(!input || input_size!=sizeof(NativeAdrenoAbiPriority) || output_size) {
            return kIOReturnBadArgument;
        }
        NativeAdrenoAbiPriority request{};
        memcpy(&request,input,sizeof(request));
        IOLockLock(g.lock);
        const IOReturn status=live_ && !closing_ && !viewTeardownStatus_?
            core_->setPriority(request.foreground,request.background):kIOReturnNotReady;
        native_adreno_metal_diag.calls=native_adreno_metal_diag.calls+1;
        native_adreno_metal_diag.last_selector=method;
        native_adreno_metal_diag.last_status=uint32_t(status);
        IOLockUnlock(g.lock);
        return status;
    }
    if(method>=NativeAdrenoHandoffBase && method<=NativeAdrenoHandoffLast) {
        if(!handoffOnly_)return kIOReturnUnsupported;
        return integration.displayCall?
            integration.displayCall(method-NativeAdrenoHandoffBase,current_task(),this,input,input_size,output,output_size):
            kIOReturnUnsupported;
    }
    if(method==NativeAdrenoExportMethod) {
        struct Piece {uint32_t generation,total,offset,bytes;};
        char caller[20]={};proc_selfname(caller,sizeof caller);
        Piece piece{};
        if(input && input_size>=sizeof(piece))memcpy(&piece,input,sizeof(piece));
        const bool valid=!output_size && input && input_size>=sizeof(piece) && piece.bytes && piece.bytes<=NativeAdrenoExportMaxPiece &&
            input_size==sizeof(piece)+piece.bytes && !strncmp(caller,kRenderServer,sizeof caller);
        IOLockLock(g.export_lock);
        const int stored=valid && integration.exportPut?integration.exportPut(piece.generation,piece.total,piece.offset,
            static_cast<const uint8_t *>(input)+sizeof(piece),piece.bytes):-1;
        if(stored) {
            native_adreno_export_stats[1]=native_adreno_export_stats[1]+1;
        } else {
            native_adreno_export_stats[0]=native_adreno_export_stats[0]+1;
            native_adreno_export_stats[2]=piece.generation;
            native_adreno_export_stats[3]=piece.total;
        }
        IOLockUnlock(g.export_lock);
        return stored?kIOReturnBadArgument:kIOReturnSuccess;
    }
    if(method==NativeAdrenoMethodBoCpuMap || method==NativeAdrenoMethodBoCpuUnmap) {
        if(!legacyCpuLock_) {
            return kIOReturnNotReady;
        }
        IOLockLock(legacyCpuLock_);
        const IOReturn status=runLegacyCpuMapping(method,input,input_size,output,output_size);
        IOLockUnlock(legacyCpuLock_);
        return status;
    }
    if(method==NativeAdrenoMethodBoImport) {
        /* The pages belong to the task making this call (an external method runs in the caller's context). */
        if(!input || input_size!=sizeof(NativeAdrenoAbiBoImport) || !output || output_size!=sizeof(NativeAdrenoAbiBoAllocReply))
            return kIOReturnBadArgument;
        NativeAdrenoAbiBoImport request{};
        memcpy(&request,input,sizeof(request));
        NativeAdrenoAbiBoAllocReply reply{};
        IOLockLock(g.lock);
        const uint32_t previousInflight=native_adreno_metal_diag.inflight;
        native_adreno_metal_diag.inflight=method+1;
        const IOReturn status=live_ && !closing_ && !viewTeardownStatus_?
            core_->importBo(&request,current_task(),&reply):kIOReturnNotReady;
        native_adreno_method_stats[NativeAdrenoMethodBoImport][0]=native_adreno_method_stats[NativeAdrenoMethodBoImport][0]+1;
        if(status)native_adreno_method_stats[NativeAdrenoMethodBoImport][1]=native_adreno_method_stats[NativeAdrenoMethodBoImport][1]+1;
        native_adreno_method_stats[NativeAdrenoMethodBoImport][2]=uint32_t(status);
        native_adreno_metal_diag.inflight=previousInflight;
        ++native_adreno_metal_diag.calls;
        native_adreno_metal_diag.last_selector=method;
        native_adreno_metal_diag.last_status=uint32_t(status);
        IOLockUnlock(g.lock);
        if(status && __atomic_fetch_add(&gLogErrors,1,__ATOMIC_RELAXED)<8) {
            IOLog("NativeAdrenoMetal: err process=%s m=%u status=%08x addr=%llx bytes=%llu\n",
                name_,method,uint32_t(status),(unsigned long long)request.address,(unsigned long long)request.bytes);
        }
        if(!status) {
            if(__atomic_fetch_add(&gLogImports,1,__ATOMIC_RELAXED)<8) {
                IOLog("NativeAdrenoMetal: import process=%s m=%u status=0 addr=%llx bytes=%llu handle=%llu\n",
                    name_,method,(unsigned long long)request.address,(unsigned long long)request.bytes,
                    (unsigned long long)reply.handle);
            }
            memcpy(output,&reply,sizeof(reply));
        }
        return status;
    }
    return runCore(this,method,input,input_size,output,output_size);
}

/* The legacy mapping operation holds legacyCpuLock_ across its lease count,
 * descriptor teardown and final core update. V2 mappings own separate IDs and
 * use g.lock for their complete state transition. */
IOReturn AGXDeviceUserClient::runLegacyCpuMapping(uint32_t method,const void *input,size_t input_size,
    void *output,size_t output_size)
{
    if(method==NativeAdrenoMethodBoCpuUnmap) {
        if(!input || input_size!=sizeof(NativeAdrenoAbiBoCpuUnmap)) {
            return kIOReturnBadArgument;
        }
        /* The view is shared by every CPU mapping of the BO, and dropViews removes all of them. A BO mapped twice (the view cache served 207
         * second requests in int-177) lost both mappings at the first unmap, and the other holder's next store hit an unmapped page: the
         * render server's crash in the command stream writes of vkCmdCopyBuffer. Only the last lease takes the view down; the earlier
         * ones leave their mapping until it, or the client unmaps it itself (IOConnectUnmapMemory64 works on the cached view). */
        const auto *request=static_cast<const NativeAdrenoAbiBoCpuUnmap *>(input);
        const uint32_t token=request->token;
        IOLockLock(g.lock);
        const bool current=live_ && !closing_ && !viewTeardownStatus_ &&
            core_->hasMappingLease(request->handle,token);
        const uint32_t leases=live_?core_->mappingLeases(token):0;
        IOLockUnlock(g.lock);
        if(!current) {
            return kIOReturnBadArgument;
        }
        if(leases>1) {
            __atomic_fetch_add(&native_adreno_view_kept,1,__ATOMIC_RELAXED);
        }
        else {
            const IOReturn status=dropViews(token);
            if(status) {
                return status;
            }
        }
    }
    return runCore(this,method,input,input_size,output,output_size);
}
IOReturn AGXDeviceUserClient::action(OSObject *target,void *,IOExternalMethodArguments *arguments)
{
    AGXDeviceUserClient *connection=OSDynamicCast(AGXDeviceUserClient,target);
    if(!connection || !arguments)return kIOReturnBadArgument;
    return connection->run(arguments->selector,arguments->structureInput,arguments->structureInputSize,
        arguments->structureOutput,arguments->structureOutputSize);
}
IOReturn AGXDeviceUserClient::externalMethod(uint32_t selector,IOExternalMethodArguments *arguments,
    IOExternalMethodDispatch *,OSObject *target,void *reference)
{
    struct InputCopy {
        uint8_t *bytes=nullptr;
        size_t count=0;
        ~InputCopy() {
            if(bytes) {
                IODeleteData(bytes,uint8_t,count);
            }
        }
    } owned;
    IOExternalMethodArguments copied{};
    if(arguments && arguments->structureInputDescriptor) {
        IOMemoryDescriptor *descriptor=arguments->structureInputDescriptor;
        const uint64_t length=descriptor->getLength();
        if(!length || length>NativeAdrenoSubmitMaxPacketBytes+8) {
            return kIOReturnBadArgument;
        }
        owned.count=size_t(length);
        owned.bytes=IONewData(uint8_t,owned.count);
        if(!owned.bytes) {
            return kIOReturnNoMemory;
        }

        /* The IOKit input descriptor owns pageable user memory. Its pages must
         * stay wired while readBytes copies them into the bounded packet. */
        const IOReturn prepare_status=descriptor->prepare(kIODirectionOut);
        if(prepare_status) {
            return prepare_status;
        }
        const IOByteCount copied_bytes=descriptor->readBytes(0,owned.bytes,owned.count);
        const IOReturn complete_status=descriptor->complete(kIODirectionOut);
        if(complete_status) {
            return complete_status;
        }
        if(copied_bytes!=owned.count) {
            return kIOReturnBadArgument;
        }

        copied=*arguments;
        copied.structureInput=owned.bytes;
        copied.structureInputSize=uint32_t(owned.count);
        copied.structureInputDescriptor=nullptr;
        arguments=&copied;
    }
    /* One entry per ABI v2 method (selectors 1..21); sizes match UniXNU/drivers/Adreno740/NativeAdrenoABI.h. */
    static const IOExternalMethodDispatch table[]={
        {&action,0,0,0,sizeof(NativeAdrenoAbiParams)},
        {&action,0,sizeof(NativeAdrenoAbiBoAlloc),0,sizeof(NativeAdrenoAbiBoAllocReply)},
        {&action,0,sizeof(NativeAdrenoAbiBoMap),0,sizeof(NativeAdrenoAbiBoMapReply)},
        {&action,0,sizeof(NativeAdrenoAbiBoFree),0,0},
        {&action,0,kIOUCVariableStructureSize,0,sizeof(NativeAdrenoAbiSubmitReply)},
        {&action,0,sizeof(NativeAdrenoAbiWaitFence),0,0},
        {&action,0,0,0,sizeof(NativeAdrenoAbiTimestamp)},
        {&action,0,0,0,sizeof(NativeAdrenoAbiStatus)},
        {&action,0,sizeof(NativeAdrenoAbiMetadata),0,0},
        {&action,0,sizeof(NativeAdrenoAbiMetadata),0,sizeof(NativeAdrenoAbiMetadata)},
        {&action,0,sizeof(NativeAdrenoAbiQueue),0,sizeof(NativeAdrenoAbiQueueReply)},
        {&action,0,sizeof(NativeAdrenoAbiQueue),0,0},
        {&action,0,sizeof(NativeAdrenoAbiBoCpuMap),0,sizeof(NativeAdrenoAbiBoCpuMapReply)},
        {&action,0,sizeof(NativeAdrenoAbiBoCpuUnmap),0,0},
        {&action,0,0,0,sizeof(NativeAdrenoAbiDeviceInfo)},
        {&action,0,sizeof(NativeAdrenoAbiBoImport),0,sizeof(NativeAdrenoAbiBoAllocReply)},
        {&action,0,sizeof(NativeAdrenoAbiPriority),0,0},
        {&action,0,sizeof(NativeAdrenoAbiNote),0,0},
        {&action,0,sizeof(NativeAdrenoAbiSubmitManifest),0,sizeof(NativeAdrenoAbiSubmitReply)},
        {&action,0,sizeof(NativeAdrenoAbiSurfaceGenQuery),0,sizeof(NativeAdrenoAbiSurfaceGenReply)},
        {&action,0,kIOUCVariableStructureSize,0,sizeof(NativeAdrenoAbiSubmitReply)}};
    __atomic_fetch_add(&native_adreno_metal_diag.ext_entries,1,__ATOMIC_RELAXED);
    if(selector<256) {
        __atomic_fetch_or(&native_adreno_metal_diag.sel_bits[selector>>5],1u<<(selector&31),__ATOMIC_RELAXED);
    }
    /* Tunnel. The sandbox resolves a filter policy for this class at open time and then admits only the selectors its profile lists,
     * so which selector numbers reach this object is decided outside the driver. A tunnel call carries the real ABI method in its
     * first eight bytes and may use ANY admitted selector: {magic, method, payload...} in, the method's exact output out. Method
     * 0xffffffff is a probe that only proves the selector was admitted. */
    if(arguments && arguments->structureInput && arguments->structureInputSize>=8 &&
        static_cast<const uint32_t *>(arguments->structureInput)[0]==NativeAdrenoTunnelMagic) {
        const uint32_t *header=static_cast<const uint32_t *>(arguments->structureInput);
        if(header[1]==0xffffffffu) {
            __atomic_fetch_add(&native_adreno_metal_diag.probes,1,__ATOMIC_RELAXED);
            return kIOReturnSuccess;
        }
        __atomic_fetch_add(&native_adreno_metal_diag.tunnel_calls,1,__ATOMIC_RELAXED);
        const IOReturn tunneled=run(header[1],reinterpret_cast<const uint8_t *>(arguments->structureInput)+8,
            arguments->structureInputSize-8,arguments->structureOutput,arguments->structureOutputSize);
        __atomic_store_n(&native_adreno_metal_diag.ext_status,uint32_t(tunneled),__ATOMIC_RELAXED);
        return tunneled;
    }
    __atomic_store_n(&native_adreno_metal_diag.ext_selector,selector,__ATOMIC_RELAXED);
    __atomic_store_n(&native_adreno_metal_diag.ext_in,arguments?arguments->structureInputSize:0xffff,__ATOMIC_RELAXED);
    __atomic_store_n(&native_adreno_metal_diag.ext_out,arguments?arguments->structureOutputSize:0xffff,__ATOMIC_RELAXED);
    if(selector<1 || selector>sizeof(table)/sizeof(table[0])) {
        __atomic_store_n(&native_adreno_metal_diag.ext_status,uint32_t(kIOReturnUnsupported),__ATOMIC_RELAXED);
        return kIOReturnUnsupported;
    }
    const IOReturn result=IOUserClient::externalMethod(selector,arguments,const_cast<IOExternalMethodDispatch *>(&table[selector-1]),
        target?target:this,reference);
    __atomic_store_n(&native_adreno_metal_diag.ext_status,uint32_t(result),__ATOMIC_RELAXED);
    return result;
}
/* A nonzero limit caps simultaneously live connections for one process name.
 * Mount reserves its slot and increments the live count under g.lock. */
extern "C" IOReturn native_adreno_new_user_client(IOService *provider,task_t owningTask,void *securityID,UInt32 type,
    OSDictionary *properties,IOUserClient **handler,unsigned limit)
{
    if(handler)*handler=nullptr;
    if(!handler || !g.published)return kIOReturnNotReady;
    /* Progress markers: open types 0x4147xxxx (xxxx nonzero) are not connections. The plugin sends one before and after each step so
     * that a sandbox that admits neither selectors nor mapping, or a crash, still leaves a trace of how far it got. */
    if((type>>16)==NativeAdrenoPluginOpenType && (type&0xffff)) {
        const uint32_t value=type&0xffff,slot=native_adreno_metal_diag.marks_total&15;
        if((value&0xff00)==0x6d00) {
            nabu_gpu_problem_log_marker(value);
            return kIOReturnUnsupported;
        }
        /* Text stream into report2, one character per marker: 0x7fff starts a line, 0x70cc appends character cc. It needs no connection,
         * so the plugin's Turnip watchdog can report while Turnip itself holds its connection slot. Not counted as markers. */
        if(value>=0x8000) {
            static unsigned row=48,length;
            if(value>=0xC000) {
                row=value&0x3f;length=0;
                if(row<48)memset(native_adreno_metal_rows[row],0,sizeof(native_adreno_metal_rows[row]));
                native_adreno_metal_rows_seq=native_adreno_metal_rows_seq+1;
            } else if(row<48) {
                const char pair[2]={char((value>>7)&0x7f),char(value&0x7f)};
                for(unsigned i=0;i<2;++i)if(pair[i] && length<sizeof(native_adreno_metal_rows[row])-1)native_adreno_metal_rows[row][length++]=pair[i];
            }
            return kIOReturnUnsupported;
        }
        if(value>=0x7000 && value<0x8000) {
            /* 0x7ffe starts a line in report (GPU7) instead: the Metal bridge's result, after the raw test's line has been read. */
            static uint32_t length;
            static char *line=native_adreno_metal_diag.report2;
            static_assert(sizeof(native_adreno_metal_diag.report)==sizeof(native_adreno_metal_diag.report2),"stream lines");
            if(value==0x7fff || value==0x7ffe) {
                flushStreamLogNow();
                line=value==0x7fff?native_adreno_metal_diag.report2:native_adreno_metal_diag.report;
                /* A line from a process other than the render server goes to that process's own row (native_adreno_client_text): the render server
                 * rewrites report2 every ten seconds, so the reason another process's device failed would be gone from it. */
                char who[20]={};
                proc_selfname(who,sizeof who);
                if(value==0x7fff && strncmp(who,kRenderServer,sizeof who)) {
                    for(auto &entry:native_adreno_client_text) {
                        if(!entry.name[0]) strlcpy(entry.name,who,sizeof entry.name);
                        if(!strncmp(entry.name,who,sizeof entry.name)) {line=entry.text;break;}
                    }
                }
                memset(line,0,sizeof(native_adreno_metal_diag.report2));length=0;
                if(gStreamLock) {
                    IOLockLock(gStreamLock);
                    strlcpy(gStreamWho,who,sizeof(gStreamWho));
                    memset(gStreamText,0,sizeof(gStreamText));
                    gStreamKind=value;
                    gStreamLen=0;
                    gStreamDirty=false;
                    IOLockUnlock(gStreamLock);
                }
            } else if(value<0x7100) {
                const char ch=char(value&0xff);
                if(length<sizeof(native_adreno_metal_diag.report2)-1) {
                    line[length++]=ch;line[length]=0;
                }
                bool full=false;
                bool appended=false;
                if(gStreamLock) {
                    IOLockLock(gStreamLock);
                    if(gStreamLen<sizeof(gStreamText)-1) {
                        gStreamText[gStreamLen++]=ch;
                        gStreamText[gStreamLen]=0;
                        gStreamDirty=true;
                        appended=true;
                    }
                    full=(gStreamLen>=sizeof(gStreamText)-1);
                    IOLockUnlock(gStreamLock);
                }
                if(full && appended) {
                    flushStreamLogNow();
                } else if(appended && g.streamFlushCall) {
                    uint64_t deadline=0;
                    clock_interval_to_deadline(50,kMillisecondScale,&deadline);
                    thread_call_enter_delayed(g.streamFlushCall,deadline);
                }
            }
            return kIOReturnUnsupported;
        }
        if((value&0xff00)==0x6800 && __atomic_fetch_add(&gLogMarks,1,__ATOMIC_RELAXED)<48) {
            char who[20]={};
            proc_selfname(who,sizeof who);
            IOLog("NativeAdrenoMetal: marker process=%s value=%04x\n",who,value);
        }
        native_adreno_metal_diag.marks[slot]=value;
        native_adreno_metal_diag.marks_total=native_adreno_metal_diag.marks_total+1;
        if(value==1) {
            memcpy(native_adreno_metal_diag.starter[2],native_adreno_metal_diag.starter[1],17);
            memcpy(native_adreno_metal_diag.starter[1],native_adreno_metal_diag.starter[0],17);
            proc_selfname(native_adreno_metal_diag.starter[0],17);
        }
        return kIOReturnUnsupported;
    }
    shiftName(native_adreno_metal_diag.opener);
    AGXDeviceUserClient *connection=new AGXDeviceUserClient;
    if(!connection)return kIOReturnNoMemory;
    if(!connection->initWithTask(owningTask,securityID,type,properties) ||
        !connection->initializeMethodLocks()) {
        connection->release();
        native_adreno_metal_diag.bad=native_adreno_metal_diag.bad+1;
        return kIOReturnNoResources;
    }
    /* XNU gives ordinary external methods a shared IPC lock and gives close,
     * task death and legacy IOConnectMap/Unmap an exclusive IPC lock. The GPU
     * core uses g.lock; legacy lease/view changes also use legacyCpuLock_. */
    connection->setProperty(kIOUserClientDefaultLockingKey,kOSBooleanTrue);
    connection->setProperty(kIOUserClientDefaultLockingSingleThreadExternalMethodKey,kOSBooleanFalse);
    /* IOService::newUserClient attaches and starts what it creates (a client without a provider chain is also a reason for the sandbox to
     * refuse). Then the two sandbox gates IOServiceOpen would apply afterwards are run here for every opener and logged with the
     * process name and open type, so the boot page shows which processes the sandbox lets reach this class and with which type. */
    unsigned attach_state=0;
    if(provider) {
        const bool attached=connection->attach(provider);
        attach_state=attached?1:2;
        if(attached && !connection->start(provider)) {
            connection->detach(provider);
            attach_state=3;
        }
    }
    native_adreno_metal_diag.attach_status=attach_state;
    const uint32_t macf=uint32_t(mac_iokit_check_open(kauth_cred_get(),connection,type));
    uint32_t resolver=0xfeedfeed;
    if(gIOUCFilterCallbacks && gIOUCFilterCallbacks->io_filter_resolver) {
        io_filter_policy_t policy=0;
        const IOReturn resolved=gIOUCFilterCallbacks->io_filter_resolver(owningTask,connection,type,&policy);
        resolver=uint32_t(resolved);
        if(resolved==kIOReturnSuccess && policy && gIOUCFilterCallbacks->io_filter_release)gIOUCFilterCallbacks->io_filter_release(policy);
    }
    native_adreno_metal_diag.chk_type=type;
    native_adreno_metal_diag.chk_macf=macf;
    native_adreno_metal_diag.chk_res=resolver;
    {
        NativeAdrenoOpenRecord &record=native_adreno_open_log[native_adreno_open_log_count&7];
        proc_selfname(record.name,sizeof(record.name));
        record.type=type;record.macf=macf;record.res=resolver;record.attach=attach_state;record.foreign=type!=NativeAdrenoPluginOpenType;
        native_adreno_open_log_count=native_adreno_open_log_count+1;
    }
    if(type==NativeAdrenoHandoffOpenType) {
        char who[20]={};
        proc_selfname(who,sizeof who);
#if XNU_TARGET_OS_OSX
        const bool privileged=owningTask==kernel_task ||
            IOUserClient::clientHasPrivilege(securityID,kIOClientPrivilegeAdministrator)==kIOReturnSuccess ||
            (!strncmp(who,kRenderServer,sizeof who) && !macf);
        if(!privileged) {
            connection->release();
            if(__atomic_fetch_add(&gLogRefusals,1,__ATOMIC_RELAXED)<64) {
                IOLog("NativeAdrenoMetal: open_refused process=%s type=%08x status=%08x handoff=1 macf=%u res=%u\n",
                    who,uint32_t(type),uint32_t(kIOReturnNotPrivileged),macf,resolver);
            }
            return kIOReturnNotPrivileged;
        }
#endif
        connection->setHandoffOnly();
        *handler=connection;
        if(__atomic_fetch_add(&gLogOpens,1,__ATOMIC_RELAXED)<64) {
            IOLog("NativeAdrenoMetal: open_ok process=%s type=%08x handoff=1 macf=%u res=%u\n",
                who,uint32_t(type),macf,resolver);
        }
        return kIOReturnSuccess;
    }
    /* Only the Adreno plugin's open (type NativeAdrenoPluginOpenType) is served. The original IOGPU library opens the accelerator with type 1
     * (and an API value in the upper bits) for an IOGPUDeviceUserClient, which this driver is not; refuse it cleanly. */
    if(type!=NativeAdrenoPluginOpenType) {
        connection->release();
        native_adreno_metal_diag.foreign_opens=native_adreno_metal_diag.foreign_opens+1;
        native_adreno_metal_diag.foreign_type=type;
        if(__atomic_fetch_add(&gLogRefusals,1,__ATOMIC_RELAXED)<64) {
            char who[20]={};
            proc_selfname(who,sizeof who);
            IOLog("NativeAdrenoMetal: open_refused process=%s type=%08x status=%08x foreign=1 macf=%u res=%u\n",
                who,uint32_t(type),uint32_t(kIOReturnUnsupported),macf,resolver);
        }
        return kIOReturnUnsupported;
    }
    /* The diagnostic follows the kernel's process and signed-entitlement
     * predicates for this service, task and connection type. */
    const bool kernel=owningTask==kernel_task;
    char opener[20]={};
    proc_selfname(opener,sizeof opener);
    const OSString *grant=provider?OSDynamicCast(OSString,provider->getProperty("NativeSandboxGrantProcess")):nullptr;
    bool granted = false;
    if (grant && !strcmp(grant->getCStringNoCopy(), "*")) {
        granted = true;
    } else if (grant) {
        for (const char *entry = grant->getCStringNoCopy(); *entry;) {
            size_t length = 0;
            while (entry[length] && entry[length] != ',') {
                ++length;
            }

            const size_t compared = length < 16 ? length : 16;
            if (length && !strncmp(opener, entry, compared) &&
                (length >= 16 || opener[length] == 0)) {
                granted = true;
                break;
            }

            entry += length + (entry[length] == ',' ? 1 : 0);
        }
    }

    if(!granted && provider) {
        const OSMetaClass *meta=provider->getMetaClass();
        const OSString *plugin=OSDynamicCast(OSString,provider->getProperty("MetalPluginName"));
        const OSString *pluginClass=OSDynamicCast(OSString,provider->getProperty("MetalPluginClassName"));
        const OSString *entitlement=OSDynamicCast(OSString,provider->getProperty("NativeSandboxGrantEntitlement"));
        const OSNumber *nativeType=OSDynamicCast(OSNumber,provider->getProperty("NativeSandboxGrantConnectType"));
        granted=meta && !strcmp(meta->getClassName(),"AGXAccelerator") &&
            plugin && plugin->isEqualTo("NativeAdrenoMetal") &&
            pluginClass && pluginClass->isEqualTo("NativeAdrenoMetalDevice") &&
            entitlement && entitlement->isEqualTo("com.apple.security.ts.opengl-or-metal") &&
            nativeType && nativeType->unsigned32BitValue()==NativeAdrenoPluginOpenType &&
            type==NativeAdrenoPluginOpenType &&
            IOTaskHasEntitlement(owningTask,entitlement->getCStringNoCopy());
    }

    if(!kernel && granted &&
       (macf || (resolver!=uint32_t(kIOReturnSuccess) && resolver!=uint32_t(kIOReturnUnsupported)))) {
        __atomic_fetch_add(&native_adreno_metal_diag.grants,1,__ATOMIC_RELAXED);
    }
    /* Closed enumeration and device connections return their admission credit.
     * The fixed client slots also bound every process's live GPU resources. */
    const unsigned cap=strncmp(opener,kRenderServer,sizeof opener)?(limit && limit<8?limit:8):limit;
    const IOReturn refusal=connection->mount(kernel,cap);
    if(refusal) {
        connection->release();
        native_adreno_metal_diag.busy=native_adreno_metal_diag.busy+1;
        IOLockLock(g.lock);
        if(NativeAdrenoClientRecord *record=kernel?nullptr:clientRecord(opener)) {
            ++record->refused;
            record->last_refusal=uint32_t(refusal);
        }
        IOLockUnlock(g.lock);
        if(__atomic_fetch_add(&gLogRefusals,1,__ATOMIC_RELAXED)<64) {
            IOLog("NativeAdrenoMetal: open_refused process=%s type=%08x status=%08x macf=%u res=%u\n",
                opener,uint32_t(type),uint32_t(refusal),macf,resolver);
        }
        return refusal;
    }
    native_adreno_metal_diag.opens=native_adreno_metal_diag.opens+1;
    if(__atomic_fetch_add(&gLogOpens,1,__ATOMIC_RELAXED)<64) {
        IOLog("NativeAdrenoMetal: open_ok process=%s type=%08x slot=%u macf=%u res=%u granted=%u\n",
            opener,uint32_t(type),connection->slot(),macf,resolver,unsigned(granted));
    }
    *handler=connection;
    return kIOReturnSuccess;
}
extern "C" void native_adreno_note_property_read(const char *key)
{
    if(key && !strcmp(key,"MetalPluginName")) {
        proc_selfname(native_adreno_metal_diag.name_reader,17);
        native_adreno_metal_diag.name_reads=native_adreno_metal_diag.name_reads+1;
        char name[20]={};
        proc_selfname(name,sizeof name);
        bool first=false;
        /* Unlocked: the discovery runs at process start, a lost count is harmless and a row is claimed by its first byte. */
        for(auto &asker:native_adreno_metal_askers) {
            if(!asker.name[0]) {strlcpy(asker.name,name,sizeof asker.name);asker.reads=1;first=true;break;}
            if(!strncmp(asker.name,name,sizeof asker.name)) {asker.reads=asker.reads+1;break;}
        }
        if(first) {
            IOLog("NativeAdrenoMetal: plugin_read process=%s\n",name);
        }
    }
    shiftName(native_adreno_metal_diag.reader);
    native_adreno_metal_diag.property_reads=native_adreno_metal_diag.property_reads+1;
}
IOReturn NativeAdrenoGpuPublished::newUserClient(task_t owningTask,void *securityID,UInt32 type,
    OSDictionary *properties,IOUserClient **handler)
{
    return native_adreno_new_user_client(this,owningTask,securityID,type,properties,handler,0);
}

static uint64_t profileContinuousMicroseconds()
{
    uint64_t nanoseconds = 0;
    absolutetime_to_nanoseconds(mach_continuous_time(), &nanoseconds);
    return nanoseconds / 1000;
}

/* Publishes the service once. Everything passed in must outlive the system (the board probe keeps them in statics) and
 * the VM, submit object and ring must already be attached to the live GPU context. The core must not be open. */
extern "C" IOReturn native_adreno_publish(NativeAdrenoVm *vm,NativeAdrenoSubmit *submit,NativeAdrenoRing *ring,
    const NativeAdrenoRingClock *clock,const NativeAdrenoTimer *timer,const NativeAdrenoAbiDeviceInfo *info,
    uint32_t input_bits,uint32_t output_bits)
{
    if(g.published || !vm || !submit || !ring || !clock || !clock->now_us)return kIOReturnBadArgument;
    g.lock=IOLockAlloc();
    g.export_lock=IOLockAlloc();
    gStreamLock=IOLockAlloc();
    g.completionCall=thread_call_allocate(completionWorker,nullptr);
    g.streamFlushCall=thread_call_allocate(streamFlushWorker,nullptr);
    NativeAdrenoGpuPublished *service=new NativeAdrenoGpuPublished;
    if(!g.lock || !g.export_lock || !gStreamLock || !g.completionCall || !g.streamFlushCall || !service || !service->init() || !service->attach(IOService::getPlatform())) {
        if(service)service->release();
        if(gStreamLock) {
            IOLockFree(gStreamLock);
            gStreamLock=nullptr;
        }
        if(g.export_lock) {
            IOLockFree(g.export_lock);
            g.export_lock=nullptr;
        }
        if(g.lock) {
            IOLockFree(g.lock);
            g.lock=nullptr;
        }
        if(g.completionCall) {
            thread_call_free(g.completionCall);
            g.completionCall=nullptr;
        }
        if(g.streamFlushCall) {
            thread_call_free(g.streamFlushCall);
            g.streamFlushCall=nullptr;
        }
        return kIOReturnNoMemory;
    }
    g.vm=vm;g.submit=submit;g.ring=ring;g.clock=*clock;g.timer=timer;g.info=info;g.input_bits=input_bits;g.output_bits=output_bits;
    {
        unsigned status_page=1;
        PE_parse_boot_argn("gpu-status-page",&status_page,sizeof(status_page));
        gStatusPageEnabled=status_page!=0;
        if(gStatusPageEnabled && !gStatusPage) {
            gStatusPage=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,kIODirectionInOut,PAGE_SIZE,PAGE_SIZE);
            if(gStatusPage) {
                void *bytes=gStatusPage->getBytesNoCopy();
                if(bytes) {
                    memset(bytes,0,PAGE_SIZE);
                    gStatusLine=static_cast<NativeAdrenoSharedStatus *>(bytes);
                    gStatusLine->magic=NativeAdrenoStatusPageMagic;
                    gStatusLine->version=NativeAdrenoStatusPageVer;
                } else {
                    gStatusPage->release();gStatusPage=nullptr;
                }
            }
        }
        gStatusPageEnabled=gStatusPageEnabled && gStatusLine!=nullptr;
        NativeAdrenoUserClient::setStatusPageEnabled(gStatusPageEnabled);
        unsigned import_rw_coherent=0;
        PE_parse_boot_argn("gpu-import-rw-coherent",&import_rw_coherent,sizeof(import_rw_coherent));
        NativeAdrenoUserClient::setImportRwCoherentAllowed(import_rw_coherent!=0);
        if(gStatusPageEnabled) {
            IOLockLock(g.lock);
            publishSharedStatus();
            IOLockUnlock(g.lock);
        }
        IOLog("NativeAdrenoA6xx: status_page=%u import_rw_coherent=%u\n",
            gStatusPageEnabled?1u:0u,import_rw_coherent?1u:0u);
    }
    native_adreno_profile_set_continuous_clock(profileContinuousMicroseconds);
    nabu_gpu_problem_log_initialize();
    g.service=service;
    __atomic_store_n(&g.published,true,__ATOMIC_RELEASE);
    service->setName("NativeAdrenoGpu");
    service->registerService();

    unsigned metal=1;
    PE_parse_boot_argn("native-adreno-metal",&metal,sizeof(metal));
    if(metal) {
        const IOReturn status=native_adreno_accelerator_publish(service,info?info->chip_id:0);
        service->setProperty("MetalStatus",uint32_t(status),32);
        service->setProperty("MetalAvailable",status==kIOReturnSuccess?kOSBooleanTrue:kOSBooleanFalse);
        if(status) {
            IOLog("NativeAdrenoA6xx: Metal accelerator publication failed %08x\n",status);
        }
    }
    return kIOReturnSuccess;
}
extern "C" uint32_t native_adreno_publish_stats(uint32_t *closed)
{
    if(closed)*closed=g.closed;
    return g.opened;
}

extern "C" {
extern volatile uint32_t native_adreno_method_stats[22][4];
extern volatile uint32_t native_adreno_client_stats[5][6];
extern volatile uint32_t native_adreno_pool_stats[8];
extern volatile uint32_t native_adreno_import_stage;
extern volatile uint64_t native_adreno_import_fail_pa,native_adreno_import_fail_offset;
extern volatile uint64_t native_adreno_vm_phase_us[2][8];
extern volatile uint64_t native_adreno_memory_stage_stats[10][4];
extern volatile uint64_t native_adreno_backing_cache_stats[12];
}

/* The USB worker requests one sample of discovery, client and submission
 * counters. Logging takes place after releasing the GPU connection lock. */
extern "C" void native_adreno_metal_dump_stats(void)
{
    const NativeAdrenoMetalDiag diag=native_adreno_metal_diag;
    IOLog("NativeAdrenoMetal: begin published=%u trace=%u rows_seq=%u\n",
        unsigned(g.published),native_adreno_trace_stage,native_adreno_metal_rows_seq);
    IOLog("NativeAdrenoMetal: opens=%u busy=%u bad=%u closes=%u grants=%u reports=%u property_reads=%u name_reads=%u foreign_opens=%u foreign_type=%08x\n",
        diag.opens,diag.busy,diag.bad,diag.closes,diag.grants,diag.reports,
        diag.property_reads,diag.name_reads,diag.foreign_opens,diag.foreign_type);
    IOLog("NativeAdrenoMetal: calls=%u selector=%u status=%08x inflight=%u since_calls=%u ext_entries=%u ext_selector=%u ext_status=%08x ext_in=%u ext_out=%u tunnel=%u probes=%u\n",
        diag.calls,diag.last_selector,diag.last_status,diag.inflight,diag.inflight_since_calls,
        diag.ext_entries,diag.ext_selector,diag.ext_status,diag.ext_in,diag.ext_out,
        diag.tunnel_calls,diag.probes);
    IOLog("NativeAdrenoMetal: attach=%u macf=%u resolver=%u type=%08x pass=%08x/%08x mailbox_maps=%u mailbox_calls=%u forced_unmaps=%u\n",
        diag.attach_status,diag.chk_macf,diag.chk_res,diag.chk_type,diag.type_pass_hi,
        diag.type_pass_lo,diag.mb_maps,diag.mb_calls,diag.forced_unmaps);
    IOLog("NativeAdrenoMetal: selectors=%08x %08x %08x %08x %08x %08x %08x %08x\n",
        diag.sel_bits[0],diag.sel_bits[1],diag.sel_bits[2],diag.sel_bits[3],
        diag.sel_bits[4],diag.sel_bits[5],diag.sel_bits[6],diag.sel_bits[7]);
    IOLog("NativeAdrenoMetal: name_reader=%.*s report=%.*s report2=%.*s\n",
        17,diag.name_reader,64,diag.report,64,diag.report2);
    for(unsigned index=0;index<3;++index) {
        IOLog("NativeAdrenoMetal: recent=%u opener=%.*s reader=%.*s starter=%.*s\n",
            index,17,diag.opener[index],17,diag.reader[index],17,diag.starter[index]);
    }
    const uint32_t markCount=diag.marks_total<16?diag.marks_total:16;
    for(uint32_t index=0;index<markCount;++index) {
        const uint32_t serial=diag.marks_total-markCount+index;
        IOLog("NativeAdrenoMetal: marker=%u value=%04x\n",serial,diag.marks[serial&15]);
    }

    for(unsigned index=0;index<12;++index) {
        const NativeAdrenoAskerRecord asker=native_adreno_metal_askers[index];
        if(asker.name[0]) {
            IOLog("NativeAdrenoMetal: discovery process=%.*s reads=%u\n",20,asker.name,asker.reads);
        }
    }
    for(unsigned index=0;index<8;++index) {
        const NativeAdrenoOpenRecord open=native_adreno_open_log[index];
        if(open.name[0]) {
            IOLog("NativeAdrenoMetal: open=%u process=%.*s type=%08x macf=%u resolver=%u attach=%u foreign=%u\n",
                index,20,open.name,open.type,open.macf,open.res,open.attach,open.foreign);
        }
        const NativeAdrenoClientRecord client=native_adreno_client_log[index];
        if(client.name[0]) {
            IOLog("NativeAdrenoMetal: client=%.*s opens=%u refused=%u closes=%u slot=%u peak_mib=%u last_refusal=%08x\n",
                20,client.name,client.opens,client.refused,client.closes,client.slot,
                client.peak_mib,client.last_refusal);
        }
    }
    for(unsigned index=0;index<4;++index) {
        const NativeAdrenoClientText client=native_adreno_client_text[index];
        if(client.name[0]) {
            IOLog("NativeAdrenoMetal: client_report process=%.*s text=%.*s\n",20,client.name,64,client.text);
        }
    }
    for(unsigned index=0;index<48;++index) {
        char row[96];
        memcpy(row,native_adreno_metal_rows[index],sizeof(row));
        if(row[0]) {
            IOLog("NativeAdrenoMetal: row=%u text=%.*s\n",index,96,row);
        }
    }

    IOLog("NativeAdrenoMetal: mount_reason=%u status=%08x slot=%u failures=%u views=%u new=%u reused=%u refused=%u last_refusal=%08x inside=%u kept=%u\n",
        native_adreno_mount_fail[0],native_adreno_mount_fail[1],native_adreno_mount_fail[2],native_adreno_mount_fail[3],
        native_adreno_view_diag[0],native_adreno_view_diag[1],native_adreno_view_diag[2],native_adreno_view_diag[3],
        native_adreno_view_diag[4],native_adreno_view_diag[5],native_adreno_view_kept);
    for(unsigned index=0;index<5;++index) {
        const volatile uint32_t *counts=native_adreno_client_stats[index];
        IOLog("NativeAdrenoMetal: bo_slot=%u live=%u peak=%u refused=%u status=%08x refused_bytes=%u mapped_mib=%u\n",
            index,counts[0],counts[1],counts[2],counts[3],counts[4],counts[5]);
    }
    IOLog("NativeAdrenoMetal: pool_mib=%u pool_bos=%u fallback_bos=%u used_mib=%u peak_mib=%u scattered_bos=%u scattered_spans=%u imported_spans=%u\n",
        native_adreno_pool_stats[0],native_adreno_pool_stats[1],native_adreno_pool_stats[2],native_adreno_pool_stats[3],
        native_adreno_pool_stats[4],native_adreno_pool_stats[5],native_adreno_pool_stats[6],native_adreno_pool_stats[7]);
    IOLog("NativeAdrenoMetal: import_stage=%u fail_pa=%llx fail_offset=%llx waits=%llu total_us=%llu pauses=%llu longest_us=%llu\n",
        native_adreno_import_stage,native_adreno_import_fail_pa,native_adreno_import_fail_offset,
        native_adreno_wait_outer[0],native_adreno_wait_outer[1],native_adreno_wait_outer[2],native_adreno_wait_outer[3]);
    for(unsigned method=0;method<22;++method) {
        const volatile uint32_t *counts=native_adreno_method_stats[method];
        if(counts[0]) {
            IOLog("NativeAdrenoMetal: method=%u calls=%u failures=%u status=%08x total_us=%u\n",
                method,counts[0],counts[1],counts[2],counts[3]);
        }
    }

    if(g.published && g.lock && IOLockTryLock(g.lock)) {
        uint64_t vmPhases[2][8],tablePhases[2][8],memoryStages[10][4],backingCache[12];
        for(unsigned row=0;row<2;++row) {
            for(unsigned slot=0;slot<8;++slot) {
                vmPhases[row][slot]=native_adreno_vm_phase_us[row][slot];
                tablePhases[row][slot]=arm_smmu_4k_live_phase_us[row][slot];
            }
        }
        for(unsigned row=0;row<10;++row) {
            for(unsigned slot=0;slot<4;++slot) {
                memoryStages[row][slot]=native_adreno_memory_stage_stats[row][slot];
            }
        }
        for(unsigned slot=0;slot<12;++slot) {
            backingCache[slot]=native_adreno_backing_cache_stats[slot];
        }
        const NativeAdrenoSubmitStats submit=g.submit->stats();
        static NativeAdrenoSchedulerSample scheduled[256];
        g.submit->scheduler()->copySamples(scheduled);
        const size_t mappingCapacity=g.vm->objectCapacity(),mappingReserved=g.vm->reservedObjects();
        const uint64_t mappingGeneration=g.vm->budgetGeneration();
        const size_t objects=g.vm->objectCount(),spans=g.vm->spanCount(),jobs=g.submit->outstanding();
        const uint32_t submitted=g.ring->lastSubmitted(),completed=g.ring->completedFence();
        const uint32_t opened=g.opened,closed=g.closed;
        const uint64_t faults=g.status.faults(),suspends=g.status.suspends();
        const bool failed=g.failed,vmPoisoned=g.vm->poisoned(),submitPoisoned=g.submit->poisoned(),ringPoisoned=g.ring->poisoned();
        IOLockUnlock(g.lock);

        IOLog("NativeAdrenoMetal: mapping_budget capacity=%zu used=%zu reserved=%zu generation=%llu\n",
            mappingCapacity,objects,mappingReserved,mappingGeneration);

        for(unsigned row=0;row<2;++row) {
            const uint64_t *phase=vmPhases[row];
            IOLog("NativeAdrenoMetal: vm_%s calls=%llu metadata_us=%llu cache_us=%llu tables_us=%llu index_us=%llu %s_us=%llu max_us=%llu bytes=%llu\n",
                row?"unmap":"map",phase[0],phase[1],phase[2],phase[3],phase[4],
                row?"release":"preflight",phase[5],phase[6],phase[7]);
            phase=tablePhases[row];
            IOLog("NativeAdrenoMetal: pte_%s calls=%llu validation_us=%llu old_leaf_us=%llu publish_us=%llu tlb_us=%llu new_leaf_us=%llu max_us=%llu pages=%llu\n",
                row?"unmap":"map",phase[0],phase[1],phase[2],phase[3],phase[4],phase[5],phase[6],phase[7]);
        }
        static const char *memoryNames[]={"allocation","prepare","spans","zero","initial_clean",
            "set_wc","reassert_wc","restore_attributes","complete","descriptor_release"};
        for(unsigned row=0;row<10;++row) {
            const uint64_t *phase=memoryStages[row];
            IOLog("NativeAdrenoMetal: memory_stage=%s calls=%llu total_us=%llu max_us=%llu bytes=%llu\n",
                memoryNames[row],phase[0],phase[1],phase[2],phase[3]);
        }
        IOLog("NativeAdrenoMetal: backing_cache hits=%llu misses=%llu puts=%llu evictions=%llu rejected=%llu objects=%llu bytes=%llu peak_bytes=%llu pressure=%llu allocation_retry=%llu reset_pages=%llu quarantined=%llu\n",
            backingCache[0],backingCache[1],backingCache[2],backingCache[3],backingCache[4],backingCache[5],
            backingCache[6],backingCache[7],backingCache[8],backingCache[9],backingCache[10],backingCache[11]);
        IOLog("NativeAdrenoMetal: opened=%u closed=%u failed=%u faults=%llu suspends=%llu objects=%zu spans=%zu jobs=%zu poisoned_vm=%u poisoned_submit=%u poisoned_ring=%u\n",
            opened,closed,unsigned(failed),faults,suspends,objects,spans,jobs,
            unsigned(vmPoisoned),unsigned(submitPoisoned),unsigned(ringPoisoned));
        IOLog("NativeAdrenoMetal: submissions=%u completed=%u timeouts=%u poisoned_jobs=%u held=%zu retired=%zu peak_jobs=%zu submitted_fence=%u completed_fence=%u\n",
            submit.submissions,submit.completed,submit.timeouts,submit.poisoned_jobs,
            submit.references_held,submit.references_retired,submit.peak_jobs,submitted,completed);
        for(const NativeAdrenoSchedulerSample &sample:scheduled) {
            if(!sample.completion) {
                continue;
            }
            IOLog("NativeAdrenoAsync: completion=%llu queue=%u hardware=%u accepted=%llu issued=%llu completed=%llu status=%08x\n",
                sample.completion,sample.queue,sample.hardware,sample.acceptedUs,
                sample.issuedUs,sample.completedUs,sample.status);
            IOLog("NativeAdrenoAsync: ranges completion=%llu resources=%u alias_queries=%llu alias_hits=%llu waits=%u signals=%u gpu_dependencies=%u dpu_readers=%u pages_walked=0\n",
                sample.completion,sample.resources,sample.aliasQueries,sample.aliasHits,
                sample.waits,sample.signals,sample.gpuDependencies,sample.dpuReaders);
        }
    } else {
        IOLog("NativeAdrenoMetal: submission_sample=%s\n",g.published?"lock_busy":"not_published");
    }
    dumpBoProfiles();
    native_adreno_profile_dump();
    /* native_legacy_frame_profile_dump is declared weak_import in the upstream
     * A642L tree, which a static Mach-O kernel link cannot leave undefined, and no
     * object here defines it. The hook is dropped rather than stubbed so the dump
     * path claims only what this kernel can actually report. */
    IOLog("NativeAdrenoMetal: end\n");
}

extern "C" void native_adreno_fault(void)
{
    if(!g.published || !g.lock) {
        return;
    }
    IOLockLock(g.lock);
    if(!g.failed) {
        g.failed=true;
        g.status.noteFault();
        g.ring->recordFault();
    }
    g.submit->scheduler()->fault(kIOReturnIOError,false);
    publishSharedStatus();
    IOLockWakeup(g.lock,&g.completionEvent,false);
    IOLockUnlock(g.lock);
    thread_call_enter(g.completionCall);
}

extern "C" void native_adreno_dma_stopped(void)
{
    if(!g.published || !g.lock) {
        return;
    }
    IOLockLock(g.lock);
    g.submit->releaseAfterDmaStopped();
    publishSharedStatus();
    IOLockWakeup(g.lock,&g.completionEvent,false);
    IOLockUnlock(g.lock);
    thread_call_enter(g.completionCall);
}

extern "C" void native_adreno_gpu_interrupt(bool failed)
{
    if(!g.published || !g.completionCall) {
        return;
    }
    if(failed) {
        __atomic_store_n(&g.interruptFailure,1,__ATOMIC_RELEASE);
    }
    thread_call_enter(g.completionCall);
}
#if XNU_TARGET_OS_OSX
// The display workloop must never block behind a submit or recurse into
// scheduler callbacks. A missing producer is distinct from a busy/faulted one.
extern "C" unsigned nabu_a640_display_snapshot(uint32_t *issued,uint32_t *retired,
    uint32_t *epoch,uint32_t *wsCount,uint32_t *wsFence)
{
    *issued=*retired=*epoch=0;
    *wsCount=*wsFence=0;
    if(!__atomic_load_n(&g.published,__ATOMIC_ACQUIRE))return 0;
    if(!IOLockTryLock(g.lock))return 1;
    *wsCount=windowSubmits;
    *wsFence=windowFence;
    const bool ok=!g.failed && g.submit->softwareFenceStatus(issued,retired,nullptr);
    *epoch=g.submit->recoveryEpoch();
    IOLockUnlock(g.lock);
    return ok?2u:3u;
}
extern "C" volatile uint32_t native_adreno_a6xx_stats[24];
extern "C" void nabu_a640_diag_snapshot(uint32_t *hwFence,uint32_t *activeJobs,
    uint32_t *oldestJob,uint32_t *schedJobs,uint32_t *rptr,uint32_t *wptr,
    uint32_t *pollTicks,uint32_t *irqFences)
{
    if(hwFence)*hwFence=0;
    if(activeJobs)*activeJobs=0;
    if(oldestJob)*oldestJob=0;
    if(schedJobs)*schedJobs=0;
    if(rptr)*rptr=0;
    if(wptr)*wptr=0;
    if(pollTicks)*pollTicks=__atomic_load_n(&native_adreno_a6xx_stats[15],__ATOMIC_RELAXED);
    if(irqFences)*irqFences=__atomic_load_n(&native_adreno_a6xx_stats[14],__ATOMIC_RELAXED);
    if(!__atomic_load_n(&g.published,__ATOMIC_ACQUIRE) || !g.lock || !IOLockTryLock(g.lock))return;
    if(g.ring) {
        uint32_t hw=0;
        if(g.ring->peekHardwareFence(&hw) && hwFence)*hwFence=hw;
        if(rptr)*rptr=g.ring->readPointer();
        if(wptr)*wptr=g.ring->writePointer();
    }
    if(g.submit) {
        if(activeJobs)*activeJobs=uint32_t(g.submit->outstanding());
        if(oldestJob)*oldestJob=g.submit->oldestActiveFence();
        if(schedJobs)*schedJobs=g.submit->schedulerLiveJobs();
    }
    IOLockUnlock(g.lock);
}
#endif

extern "C" int native_adreno_progress(uint32_t *submitted,uint32_t *completed)
{
    if(!g.published || !g.lock || !submitted || !completed) {
        return 1;
    }
    IOLockLock(g.lock);
    IOReturn status=g.failed?kIOReturnNotReady:kIOReturnSuccess;
    *submitted=g.ring->lastSubmitted();
    uint32_t observed=0;
    bool needsRetire=false;
    if(!status && *submitted) {
        const uint32_t prevCompleted=g.ring->completedFence();
        const NativeAdrenoRingFence result=g.ring->observeFence(*submitted,nullptr,0,&observed);
        if(result==NativeAdrenoRingFencePoisoned) {
            status=kIOReturnIOError;
        } else {
            uint32_t issued=0,swRet=0;
            const bool swOk=g.submit->softwareFenceStatus(&issued,&swRet,nullptr);
            needsRetire=(!swOk || observed>swRet || observed>prevCompleted);
        }
    }
    *completed=observed;
    IOLockUnlock(g.lock);
    if(needsRetire && g.completionCall) {
        thread_call_enter(g.completionCall);
    }
    return status?1:0;
}
extern "C" IOService *native_adreno_published_service()
{
    return g.service;
}

extern "C" IOReturn native_adreno_surface_acquire_read(IOMemoryDescriptor *memory,
    void (*callback)(void *,IOReturn),void *context,NativeAdrenoSurfaceRead **out)
{
    if(!out) {
        return kIOReturnBadArgument;
    }
    *out=nullptr;
    if(!g.published) {
        return kIOReturnSuccess;
    }
    IOLockLock(g.lock);
    const IOReturn status=g.failed?kIOReturnNotReady:
        g.submit->scheduler()->acquireRead(memory,callback,context,out);
    IOLockUnlock(g.lock);
    return status;
}

extern "C" IOReturn native_adreno_surface_read_status(NativeAdrenoSurfaceRead *read,
    uint32_t *latestHardware)
{
    if(!read) {
        if(latestHardware) {
            *latestHardware=0;
        }
        return kIOReturnSuccess;
    }
    IOLockLock(g.lock);
    const IOReturn status=g.submit->scheduler()->readStatus(read,latestHardware);
    IOLockUnlock(g.lock);
    return status;
}

extern "C" void native_adreno_surface_release_read(NativeAdrenoSurfaceRead *read)
{
    if(!read) {
        return;
    }
    IOLockLock(g.lock);
    NativeAdrenoScheduler *scheduler=g.submit->scheduler();
    scheduler->cancelRead(read);
    while(scheduler->callbackRunning(read)) {
        IOLockSleep(g.lock,read,THREAD_UNINT);
    }
    scheduler->releaseRead(read);
    IOLockWakeup(g.lock,&g.completionEvent,false);
    IOLockUnlock(g.lock);
}

static IOReturn pollSurfaceProducerLocked(uint32_t fence)
{
    if(g.failed || g.vm->poisoned() || g.submit->poisoned() || g.ring->poisoned()) {
        return kIOReturnIOError;
    }

    if(fence) {
        const NativeAdrenoRingFence observed=g.ring->wait(fence,nullptr,0,nullptr);
        if(observed==NativeAdrenoRingFenceTimeout) {
            return kIOReturnTimeout;
        }
        if(observed!=NativeAdrenoRingFenceComplete) {
            return kIOReturnIOError;
        }
        const IOReturn status=g.submit->retireCompleted();
        if(status) {
            return status;
        }
    }

    __asm__ volatile("dsb sy" ::: "memory");
    return kIOReturnSuccess;
}

extern "C" IOReturn native_adreno_capture_surface_producer(uint32_t *captured_fence)
{
    if(!captured_fence) {
        return kIOReturnBadArgument;
    }
    *captured_fence=0;
    if(!g.published) {
        return kIOReturnSuccess;
    }
    if(!g.lock) {
        return kIOReturnNotReady;
    }
    if(!IOLockTryLock(g.lock)) {
        return kIOReturnTimeout;
    }

    IOReturn status=kIOReturnSuccess;
    if(g.failed || g.vm->poisoned() || g.submit->poisoned() || g.ring->poisoned()) {
        status=kIOReturnIOError;
    } else {
        *captured_fence=g.ring->lastSubmitted();
    }
    IOLockUnlock(g.lock);
    return status;
}

extern "C" IOReturn native_adreno_poll_surface_producer(uint32_t captured_fence)
{
    if(!g.published) {
        return captured_fence?kIOReturnNotReady:kIOReturnSuccess;
    }
    if(!g.lock) {
        return kIOReturnNotReady;
    }
    if(!IOLockTryLock(g.lock)) {
        return kIOReturnTimeout;
    }

    const IOReturn status=pollSurfaceProducerLocked(captured_fence);
    IOLockUnlock(g.lock);
    return status;
}

extern "C" IOReturn native_adreno_surface_profile_capture(IOMemoryDescriptor *memory,
    uint32_t captured_fence, uint64_t composition_start_continuous_us,
    NativeAdrenoSurfaceProfile *profile)
{
    if (!memory || !profile) {
        return kIOReturnBadArgument;
    }
    *profile = {};
    if (!g.published || !g.lock) {
        return kIOReturnNotReady;
    }
    if (!IOLockTryLock(g.lock)) {
        return kIOReturnTimeout;
    }

    g.submit->captureSurfaceProfile(memory, captured_fence,
        composition_start_continuous_us, profile);
    IOLockUnlock(g.lock);
    return kIOReturnSuccess;
}

extern "C" IOReturn nabu_gpu_rotate_blit_locked(
    NativeAdrenoVm *vm, NativeAdrenoRing *ring, NativeAdrenoSubmit *submit,
    IOLock *lock, uint32_t *completionEvent, uint32_t output_bits,
    IOReturn (*pollLocked)(uint32_t fence),
    IOMemoryDescriptor *srcMem, uint32_t srcStride, uint32_t srcW, uint32_t srcH,
    int dstBufIdx, uint32_t dstStride, uint64_t *outBlitUs) __attribute__((weak_import));

extern "C" IOReturn nabu_gpu_rotate_blit_async_locked(
    NativeAdrenoVm *vm, NativeAdrenoRing *ring, NativeAdrenoSubmit *submit,
    IOLock *lock, uint32_t *completionEvent, uint32_t output_bits,
    IOReturn (*pollLocked)(uint32_t fence),
    IOMemoryDescriptor *srcMem, uint32_t srcStride, uint32_t srcW, uint32_t srcH,
    int dstBufIdx, uint32_t dstStride,
    void (*callback)(void *ctx, IOReturn status, int dstBufIdx, uint64_t blitUs),
    void *callbackCtx) __attribute__((weak_import));

extern "C" IOReturn native_adreno_rotate_blit(
    IOMemoryDescriptor *srcMem, uint32_t srcStride, uint32_t srcW, uint32_t srcH,
    int dstBufIdx, uint32_t dstStride, uint64_t *outBlitUs)
{
    if (outBlitUs) {
        *outBlitUs = 0;
    }
    if (!&nabu_gpu_rotate_blit_locked) {
        return kIOReturnUnsupported;
    }
    if (!g.published || g.failed || !g.lock || !g.vm || !g.ring || !g.submit) {
        return kIOReturnNotReady;
    }
    IOLockLock(g.lock);
    if (g.failed || g.vm->poisoned() || g.submit->poisoned() || g.ring->poisoned()) {
        IOLockUnlock(g.lock);
        return kIOReturnIOError;
    }
    const IOReturn status = nabu_gpu_rotate_blit_locked(
        g.vm, g.ring, g.submit, g.lock, &g.completionEvent, g.output_bits,
        pollSurfaceProducerLocked,
        srcMem, srcStride, srcW, srcH, dstBufIdx, dstStride, outBlitUs);
    IOLockUnlock(g.lock);
    return status;
}

extern "C" IOReturn native_adreno_rotate_blit_async(
    IOMemoryDescriptor *srcMem, uint32_t srcStride, uint32_t srcW, uint32_t srcH,
    int dstBufIdx, uint32_t dstStride,
    void (*callback)(void *ctx, IOReturn status, int dstBufIdx, uint64_t blitUs),
    void *callbackCtx)
{
    if (!&nabu_gpu_rotate_blit_async_locked) {
        return kIOReturnUnsupported;
    }
    if (!g.published || g.failed || !g.lock || !g.vm || !g.ring || !g.submit) {
        return kIOReturnNotReady;
    }
    IOLockLock(g.lock);
    if (g.failed || g.vm->poisoned() || g.submit->poisoned() || g.ring->poisoned()) {
        IOLockUnlock(g.lock);
        return kIOReturnIOError;
    }
    const IOReturn status = nabu_gpu_rotate_blit_async_locked(
        g.vm, g.ring, g.submit, g.lock, &g.completionEvent, g.output_bits,
        pollSurfaceProducerLocked,
        srcMem, srcStride, srcW, srcH, dstBufIdx, dstStride, callback, callbackCtx);
    IOLockUnlock(g.lock);
    return status;
}

extern "C" IOReturn native_adreno_wait_surface_producer(uint32_t timeout_us,
    uint32_t *captured_fence)
{
    if(captured_fence) {
        *captured_fence=0;
    }
    if(!g.published) {
        return kIOReturnSuccess;
    }
    if(!g.lock || !g.clock.now_us) {
        return kIOReturnNotReady;
    }

    uint64_t deadline=0;
    clock_interval_to_deadline(timeout_us,kMicrosecondScale,&deadline);
    IOLockLock(g.lock);
    const uint32_t fence=g.ring->lastSubmitted();
    if(captured_fence) {
        *captured_fence=fence;
    }
    for(;;) {
        const IOReturn status=pollSurfaceProducerLocked(fence);
        if(status!=kIOReturnTimeout || !timeout_us) {
            IOLockUnlock(g.lock);
            return status;
        }
        const uint64_t nowAbs=mach_absolute_time();
        if(nowAbs>=deadline) {
            IOLockUnlock(g.lock);
            return kIOReturnTimeout;
        }
        // Sleep in short 500 us slices (clamped to deadline) so polled-IRQ fallback
        // observes fence completion promptly instead of stalling for the full deadline.
        uint64_t slice=0;
        clock_interval_to_deadline(500u,kMicrosecondScale,&slice);
        if(slice>deadline) {
            slice=deadline;
        }
        const int awakened=IOLockSleepDeadline(g.lock,&g.completionEvent,slice,THREAD_ABORTSAFE);
        if(awakened==THREAD_TIMED_OUT) {
            if(mach_absolute_time()>=deadline) {
                const IOReturn finalStatus=pollSurfaceProducerLocked(fence);
                IOLockUnlock(g.lock);
                return finalStatus;
            }
            continue;
        }
        if(awakened!=THREAD_AWAKENED) {
            IOLockUnlock(g.lock);
            return kIOReturnAborted;
        }
    }
}
