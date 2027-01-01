/* SPDX-License-Identifier: MIT */
#include "NativeAdrenoUserClient.h"
#include "NativeAdrenoScheduler.h"
#include <IOKit/IOLib.h>
#include <pexpert/pexpert.h>
#include <stddef.h>
#include <string.h>

static bool gNativeAdrenoStatusPageEnabled=false;
static bool gNativeAdrenoImportRwCoherentAllowed=false;
bool NativeAdrenoUserClient::statusPageEnabled() {return gNativeAdrenoStatusPageEnabled;}
void NativeAdrenoUserClient::setStatusPageEnabled(bool enabled) {gNativeAdrenoStatusPageEnabled=enabled;}
bool NativeAdrenoUserClient::importRwCoherentAllowed() {return gNativeAdrenoImportRwCoherentAllowed;}
void NativeAdrenoUserClient::setImportRwCoherentAllowed(bool allowed) {gNativeAdrenoImportRwCoherentAllowed=allowed;}

/* Verify ABI v2 wire contract parity with UniXNU/drivers/Adreno740/NativeAdrenoABI.h. */
static_assert(NativeAdrenoAbiVersion == 2, "ABI v2 version");
static_assert(NativeAdrenoAbiMaxBuffers == 128, "ABI v2 max buffers");
static_assert(NativeAdrenoAbiScopedMaxBuffers == 160, "ABI v2 scoped max buffers");
static_assert(NativeAdrenoMethodSetPriority == 17, "ABI v2 SetPriority selector");
static_assert(NativeAdrenoMethodNote == 18, "ABI v2 Note selector");
static_assert(NativeAdrenoMethodSubmitManifest == 19, "ABI v2 SubmitManifest selector");
static_assert(NativeAdrenoMethodGetSurfaceGen == 20, "ABI v2 GetSurfaceGen selector");
static_assert(NativeAdrenoMethodSubmitManifestFlex == 21, "ABI v2 SubmitManifestFlex selector");
static_assert(sizeof(NativeAdrenoAbiPriority) == 8, "ABI v2 priority layout");
static_assert(sizeof(NativeAdrenoAbiNote) == 128, "ABI v2 note layout");
static_assert(sizeof(NativeAdrenoAbiSubmit) == 3104, "ABI v2 submit size");
static_assert(sizeof(NativeAdrenoAbiSubmitScoped) == 3872, "ABI v2 scoped submit size");
static_assert(sizeof(NativeAdrenoAbiSubmitManifest) == 4080, "ABI v2 submit manifest size");
static_assert(offsetof(NativeAdrenoAbiSubmitManifest, manifest_flags) == 3104, "ABI v2 manifest_flags offset");
static_assert(offsetof(NativeAdrenoAbiSubmitManifest, access_count) == 3108, "ABI v2 access_count offset");
static_assert(offsetof(NativeAdrenoAbiSubmitManifest, manifest_seq) == 3112, "ABI v2 manifest_seq offset");
static_assert(offsetof(NativeAdrenoAbiSubmitManifest, accesses) == 3120, "ABI v2 accesses offset");
static_assert(offsetof(NativeAdrenoAbiSubmitManifestFlexHdr, manifest_seq) == 40, "ABI v2 flex manifest_seq offset");

extern "C" volatile uint32_t native_adreno_trace_stage;
/* The board diagnostic ABI retains its inactive WC control field. */
extern "C" {volatile uint32_t native_adreno_wc_enabled;volatile uint32_t native_adreno_owned_coherent=~0u;}
bool NativeAdrenoUserClient::ownedCoherent() const
{
    if(native_adreno_owned_coherent==~0u) {
        uint32_t on=0;
        PE_parse_boot_argn("gpu-owned-coherent",&on,sizeof(on));
        native_adreno_owned_coherent=on==1?1u:0u;
    }
    return native_adreno_owned_coherent!=0 && vm_ && vm_->cachedCoherentImports();
}
/* BoImport record: [0] calls, [1] refused, [2..5] last refusal (status, stage, bytes, address), [6..9] first refusal. Stages 1..3 are this file's
 * checks, 10..19 NativeAdrenoMemory::importTask's. */
extern "C" {volatile uint64_t native_adreno_import_diag[10];}
extern "C" volatile uint32_t native_adreno_import_stage;
/* Imports and their release: [0] imports alive, [1] frees of an import refused, [2] last refusal status;
 * then the 8 newest imports as {address, pid<<40|bytes, handle, state}, state 1 alive, 2 released, 3 free refused. */
extern "C" {volatile uint64_t native_adreno_import_live[3+8*4];}
extern "C" int proc_selfpid(void);
static unsigned gImportNext;
static void noteImportState(uint64_t handle,uint64_t state)
{
    for(unsigned i=0;i<8;++i)if(native_adreno_import_live[3+i*4+2]==handle) {native_adreno_import_live[3+i*4+3]=state;return;}
}
/* Per kernel method: [method][0] calls, [1] calls that returned non-zero, [2] last status, [3] total time (us, 32-bit). Method numbers are ABI v2 (1..21). */
extern "C" {extern uint64_t (*native_adreno_vm_now_us)(void);volatile uint32_t native_adreno_method_stats[22][4];volatile uint32_t native_adreno_map_fail[7][2];}
extern "C" void native_adreno_profile_map(uint32_t pages,uint64_t us);
static void noteImport(IOReturn status,uint32_t stage,uint64_t bytes,uint64_t address)
{
    if(!status)return;
    native_adreno_import_diag[1]=native_adreno_import_diag[1]+1;
    native_adreno_import_diag[2]=(uint32_t)status;native_adreno_import_diag[3]=stage;native_adreno_import_diag[4]=bytes;native_adreno_import_diag[5]=address;
    if(native_adreno_import_diag[1]==1) {
        native_adreno_import_diag[6]=(uint32_t)status;native_adreno_import_diag[7]=stage;native_adreno_import_diag[8]=bytes;native_adreno_import_diag[9]=address;
    }
}
extern "C" {volatile uint32_t native_adreno_window_overflow[4][3];}   /* {count, last size KiB, last end MiB} per client window */

NativeAdrenoUserClient::Entry *NativeAdrenoUserClient::find(uint64_t handle)
{
    return const_cast<Entry *>(static_cast<const NativeAdrenoUserClient *>(this)->find(handle));
}

const NativeAdrenoUserClient::Entry *NativeAdrenoUserClient::find(uint64_t handle) const
{
    if(!entries_ || !handle) {
        return nullptr;
    }
    const uint32_t slot=index_.find(handle);
    if(slot>=entry_count_) {
        return nullptr;
    }
    const Entry &entry=entries_[slot];
    return entry.used && entry.handle==handle?&entry:nullptr;
}

void NativeAdrenoUserClient::returnEntry(Entry &entry)
{
    if(entry.handle) {
        index_.erase(entry.handle);
    }
    entry.handle=0;
    entry.mapped=0;
    entry.iova=0;
    entry.used=false;
    entry.mapped_state=false;
    entry.unreleasable=false;
    entry.imported=false;
    entry.metadata_bytes=0;
    entry.token=0;
    entry.mapping_leases=0;

    entry.next_free=free_head_;
    free_head_=static_cast<uint32_t>(&entry-entries_);
    if(live_count_) {
        --live_count_;
    }
}

NativeAdrenoUserClient::Entry *NativeAdrenoUserClient::takeEntry()
{
    if(free_head_>=entry_count_) {
        return nullptr;
    }
    if(!index_.reserve(live_count_+1)) {
        return nullptr;
    }
    const uint32_t index=free_head_;
    Entry &entry=entries_[index];
    free_head_=entry.next_free;
    entry.next_free=NativeAdrenoClientMaxObjects;
    uint64_t handle=next_handle_++;
    if(!handle) {
        handle=next_handle_++;
    }
    entry.handle=handle;
    entry.token=index+1;
    entry.used=true;
    ++live_count_;
    index_.insert(entry.handle,index);
    return &entry;
}

size_t NativeAdrenoUserClient::liveObjects() const
{
    return live_count_;
}
bool NativeAdrenoUserClient::mapped(uint64_t handle)
{
    Entry *entry=find(handle);return entry && entry->mapped_state;
}
NativeAdrenoMemory *NativeAdrenoUserClient::memoryOf(uint64_t handle)
{
    Entry *entry=find(handle);return entry && !entry->unreleasable?&entry->memory:nullptr;
}
IOReturn NativeAdrenoUserClient::open(uint32_t abi_version,NativeAdrenoVm *vm,
    NativeAdrenoSubmit *submit,NativeAdrenoRing *ring,uint32_t input_bits,uint32_t output_bits)
{
    if(open_ || vm_ || submit_)return kIOReturnBusy;
    if(abi_version!=NativeAdrenoAbiVersion)return kIOReturnUnsupported;
    if(!vm || !submit || !ring || input_bits<31 || input_bits>48 ||
        output_bits<32 || output_bits>48 || vm->poisoned() || submit->poisoned() ||
        ring->poisoned())return kIOReturnBadArgument;
    entries_=IONewData(Entry,NativeAdrenoClientMaxObjects);
    submit_resources_=IONewData(NativeAdrenoSubmitResource,NativeAdrenoSubmitMaxResources);
    submit_buffers_=IONewData(NativeAdrenoSubmitBuffer,NativeAdrenoSubmitMaxIbs);
    submit_request_=IONewData(NativeAdrenoAbiSubmitScoped,1);
    submit_manifest_request_=IONewData(NativeAdrenoAbiSubmitManifest,1);
    const bool index_ok=index_.allocate();
    if(!entries_ || !submit_resources_ || !submit_buffers_ || !submit_request_ ||
        !submit_manifest_request_ || !index_ok) {
        index_.release();
        if(entries_) {
            IODeleteData(entries_,Entry,NativeAdrenoClientMaxObjects);
            entries_=nullptr;
        }
        if(submit_resources_) {
            IODeleteData(submit_resources_,NativeAdrenoSubmitResource,NativeAdrenoSubmitMaxResources);
            submit_resources_=nullptr;
        }
        if(submit_buffers_) {
            IODeleteData(submit_buffers_,NativeAdrenoSubmitBuffer,NativeAdrenoSubmitMaxIbs);
            submit_buffers_=nullptr;
        }
        if(submit_request_) {
            IODeleteData(submit_request_,NativeAdrenoAbiSubmitScoped,1);
            submit_request_=nullptr;
        }
        if(submit_manifest_request_) {
            IODeleteData(submit_manifest_request_,NativeAdrenoAbiSubmitManifest,1);
            submit_manifest_request_=nullptr;
        }
        return kIOReturnNoMemory;
    }
    memset(entries_,0,sizeof(Entry)*NativeAdrenoClientMaxObjects);
    memset(submit_request_,0,sizeof(NativeAdrenoAbiSubmitScoped));
    memset(submit_manifest_request_,0,sizeof(NativeAdrenoAbiSubmitManifest));
    entry_count_=NativeAdrenoClientMaxObjects;
    for(size_t index=0;index<entry_count_;++index) {
        entries_[index].next_free=static_cast<uint32_t>(index+1);
    }
    free_head_=0;
    live_count_=0;
    mapped_count_=0;
    next_handle_=1;
    priority_foreground_=-1;
    priority_background_=-1;
    vm_=vm;submit_=submit;ring_=ring;input_bits_=input_bits;output_bits_=output_bits;
    vm_->addClient();
    open_=true;
    queues_[0]={0,true};
    /* Each client is a new GPU context for the CP: its first submission clears the BR/BV synchronization state. */
    ring_->requestContextReset();
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::setScope(uint32_t queue_base,uint64_t window_start,uint64_t window_bytes)
{
    if(!open_)return kIOReturnNotReady;
    if(queue_base%NativeAdrenoAbiMaxQueues || queue_base>UINT32_MAX-NativeAdrenoAbiMaxQueues || (window_start&4095) || (window_bytes&4095) ||
        (window_bytes && (window_start+window_bytes<window_start || window_start+window_bytes>(UINT64_C(1)<<input_bits_))))
        return kIOReturnBadArgument;
    if(liveObjects() || ownRangeOutstanding() || submit_->rangeOutstanding(queue_base,NativeAdrenoAbiMaxQueues))return kIOReturnBusy;
    queue_base_=queue_base;scoped_=true;window_start_=window_start;window_bytes_=window_bytes;window_peak_=0;
    return kIOReturnSuccess;
}
bool NativeAdrenoUserClient::ownRangeOutstanding() const
{
    return (scoped_ || used_) && submit_->rangeOutstanding(queue_base_,NativeAdrenoAbiMaxQueues);
}
void NativeAdrenoUserClient::beginClose()
{
    if(open_) {
        submit_->scheduler()->closeOwner(queue_base_);
    }
}
IOReturn NativeAdrenoUserClient::close()
{
    if(!open_)return kIOReturnNotReady;
    if(liveObjects() || ownRangeOutstanding())return kIOReturnBusy;
    submit_->scheduler()->closeOwner(queue_base_);
    for(size_t i=1;i<NativeAdrenoAbiMaxQueues;++i)if(queues_[i].active)return kIOReturnBusy;
    (void)NativeAdrenoMemory::trimBackingCache();
    index_.release();
    IODeleteData(entries_,Entry,entry_count_);
    IODeleteData(submit_resources_,NativeAdrenoSubmitResource,NativeAdrenoSubmitMaxResources);
    IODeleteData(submit_buffers_,NativeAdrenoSubmitBuffer,NativeAdrenoSubmitMaxIbs);
    IODeleteData(submit_request_,NativeAdrenoAbiSubmitScoped,1);
    IODeleteData(submit_manifest_request_,NativeAdrenoAbiSubmitManifest,1);
    submit_resources_=nullptr;
    submit_buffers_=nullptr;
    submit_request_=nullptr;
    submit_manifest_request_=nullptr;
    vm_->removeClient();
    entries_=nullptr;
    entry_count_=0;
    live_count_=0;
    mapped_count_=0;
    free_head_=NativeAdrenoClientMaxObjects;
    queue_base_=0;scoped_=used_=false;window_start_=window_bytes_=window_peak_=0;
    priority_foreground_=-1;priority_background_=-1;
    open_=false;for(auto &queue:queues_)queue=Queue{};vm_=nullptr;submit_=nullptr;ring_=nullptr;timer_=nullptr;status_=nullptr;info_=nullptr;
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::releaseAll(const NativeAdrenoRingClock *clock,uint32_t timeout_us)
{
    if(!open_)return kIOReturnNotReady;
    if(!clock)return kIOReturnBadArgument;
    IOReturn pending=(scoped_ || used_)?
        submit_->waitRange(queue_base_,NativeAdrenoAbiMaxQueues,clock,timeout_us):kIOReturnSuccess;
    if(pending && pending!=kIOReturnTimeout && pending!=kIOReturnBusy)return pending;
    /* Drain every independent BO even if one BO remains busy under scanout or a pending fence. */
    for(size_t index=0;index<entry_count_;++index) {
        Entry &entry=entries_[index];
        if(!entry.used)continue;
        entry.mapping_leases=0;
        NativeAdrenoAbiBoFree request{entry.handle};
        const IOReturn status=freeBo(&request);
        if(status && (!pending || pending==kIOReturnTimeout || pending==kIOReturnBusy)) {
            pending=status;
        }
    }
    if(pending)return pending;
    for(size_t i=1;i<NativeAdrenoAbiMaxQueues;++i)queues_[i]=Queue{};
    return close();
}
NativeAdrenoMemory *NativeAdrenoUserClient::memoryForToken(uint32_t token)
{
    if(!open_ || !token || token>entry_count_)return nullptr;
    Entry &entry=entries_[token-1];
    return entry.used && !entry.unreleasable && entry.token==token && entry.mapping_leases?&entry.memory:nullptr;
}
uint32_t NativeAdrenoUserClient::mappingLeases(uint32_t token) const
{
    if(!open_ || !token || token>entry_count_)return 0;
    const Entry &entry=entries_[token-1];
    return entry.used && entry.token==token?entry.mapping_leases:0;
}
bool NativeAdrenoUserClient::hasMappingLease(uint64_t handle,uint32_t token) const
{
    const Entry *entry=find(handle);
    return open_ && entry && !entry->unreleasable && entry->token==token && entry->mapping_leases;
}
IOReturn NativeAdrenoUserClient::query(NativeAdrenoAbiParams *params)
{
    if(!params)return kIOReturnBadArgument;
    *params={};
    if(!open_)return kIOReturnNotReady;
    params->abi_version=NativeAdrenoAbiVersion;
    params->input_bits=input_bits_;params->output_bits=output_bits_;
    /* When gpu-owned-coherent=1 is set and the VM authorizes cached coherence,
     * owned BOs use CPU kIOMapCopybackCache and SMMU WB-IS (NormalWriteBack +
     * InnerShareable) and advertise NativeAdrenoParamsOwnedCoherent (0x2).
     * Otherwise owned BOs stay write-combined (Normal-NC). */
    params->flags=NativeAdrenoParamsHostImport|
        (ownedCoherent()?NativeAdrenoParamsOwnedCoherent:0u)|
        NativeAdrenoParamsSubmitManifest|
        NativeAdrenoParamsSubmitManifestSeed|
        (statusPageEnabled()?NativeAdrenoParamsStatusPage:0u)|
        NativeAdrenoParamsSubmitManifestFlex|
        (importRwCoherentAllowed() && ownedCoherent()?NativeAdrenoParamsImportRwCoherent:0u)|
        NativeAdrenoParamsImportUncachedProbe;
    params->max_bo_bytes=maxBoBytes();
    return kIOReturnSuccess;
}
/* Per client slot (4, the kernel's own client last): [0] live objects now, [1] their peak, [2] refused BoAllocs, [3] last refusal status,
 * [4] bytes of the last refused request, [5] the window's highest mapped end in MiB above its start. */
extern "C" {volatile uint32_t native_adreno_client_stats[5][6];}
static volatile uint32_t *clientStats(uint32_t queue_base,uint64_t window_bytes) {
    const uint32_t slot=window_bytes?queue_base/NativeAdrenoAbiMaxQueues:4;
    return native_adreno_client_stats[slot<4?slot:4];
}
static void noteLive(uint32_t queue_base,uint64_t window_bytes,size_t live) {
    volatile uint32_t *stats=clientStats(queue_base,window_bytes);
    stats[0]=(uint32_t)live;if(live>stats[1])stats[1]=(uint32_t)live;
}
IOReturn NativeAdrenoUserClient::allocBo(const NativeAdrenoAbiBoAlloc *request,
    NativeAdrenoAbiBoAllocReply *reply)
{
    const IOReturn status=allocBoInner(request,reply);
    if(status && request) {
        volatile uint32_t *stats=clientStats(queue_base_,window_bytes_);
        stats[2]=stats[2]+1;stats[3]=(uint32_t)status;stats[4]=(uint32_t)request->bytes;
    }
    if(entries_)noteLive(queue_base_,window_bytes_,liveObjects());
    return status;
}
IOReturn NativeAdrenoUserClient::allocBoInner(const NativeAdrenoAbiBoAlloc *request,
    NativeAdrenoAbiBoAllocReply *reply)
{
    if(!request || !reply)return kIOReturnBadArgument;reply->handle=0;
    if(!open_)return kIOReturnNotReady;
    const uint64_t limit=maxBoBytes();
    if(!request->bytes || (request->bytes&4095) || request->bytes>limit ||
        request->align_log2<12 || request->align_log2>24 || request->contiguous>1)
        return kIOReturnBadArgument;
    Entry *entry=takeEntry();
    if(!entry)return kIOReturnNoResources;
    /* The GPU VM maps scattered pages into the caller's contiguous IOVA range.
     * Physical contiguity is requested only when the ABI caller requires it.
     * Under gpu-owned-coherent=1, owned BOs allocate CPU-cacheable (kIOMapCopybackCache)
     * storage matching their SMMU WB-IS mapping; otherwise Normal-NC (WC). */
    const bool write_combined=!ownedCoherent();
    IOReturn status=entry->memory.allocate(static_cast<size_t>(request->bytes),output_bits_,
        request->contiguous!=0,static_cast<size_t>(request->bytes),true,true,write_combined);
    if(status) {
        /* A failed allocation can leave quarantine behind; never reuse it. */
        if(entry->memory.release()!=kIOReturnSuccess) {
            entry->unreleasable=true;
        } else {
            returnEntry(*entry);
        }
        return status==kIOReturnUnsupported?kIOReturnUnsupported:status;
    }
    entry->mapped=0;entry->iova=0;entry->mapped_state=false;
    reply->handle=entry->handle;
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::importBo(const NativeAdrenoAbiBoImport *request,void *task,
    NativeAdrenoAbiBoAllocReply *reply)
{
    if(!request || !reply)return kIOReturnBadArgument;reply->handle=0;
    if(!open_)return kIOReturnNotReady;
    native_adreno_import_diag[0]=native_adreno_import_diag[0]+1;
    const uint64_t limit=maxBoBytes();
    if(!task || !request->address || ((request->address|request->bytes)&4095) || !request->bytes || request->bytes>limit) {
        noteImport(kIOReturnBadArgument,1,request->bytes,request->address);
        return kIOReturnBadArgument;
    }
    Entry *entry=takeEntry();
    if(!entry) {noteImport(kIOReturnNoResources,2,request->bytes,request->address);return kIOReturnNoResources;}
    const IOReturn status=entry->memory.importTask(task,request->address,(size_t)request->bytes,output_bits_,(size_t)request->bytes);
    if(status) {
        noteImport(status,native_adreno_import_stage,request->bytes,request->address);
        if(entry->memory.release()!=kIOReturnSuccess) {
            entry->unreleasable=true;
        } else {
            returnEntry(*entry);
        }
        return status;
    }
    entry->mapped=0;entry->iova=0;entry->mapped_state=false;entry->imported=true;
    reply->handle=entry->handle;
    native_adreno_import_live[0]=native_adreno_import_live[0]+1;
    {
        const unsigned slot=3+(gImportNext++%8)*4;
        native_adreno_import_live[slot]=request->address;native_adreno_import_live[slot+1]=(uint64_t)proc_selfpid()<<40|request->bytes;
        native_adreno_import_live[slot+2]=entry->handle;native_adreno_import_live[slot+3]=1;
    }
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::mapBo(const NativeAdrenoAbiBoMap *request,
    NativeAdrenoAbiBoMapReply *reply)
{
    if(!request || !reply)return kIOReturnBadArgument;reply->iova=0;
    if(!open_)return kIOReturnNotReady;
    const bool require_uncached=(request->reserved==NativeAdrenoMapFlagRequireUncached);
    if(!(request->permissions&1) || (request->permissions&~3u) || request->writeback>1 ||
        (request->shareability!=2 && request->shareability!=3) ||
        (request->reserved && !require_uncached) ||
        (request->iova&4095))return kIOReturnBadArgument;
    Entry *entry=find(request->handle);
    if(!entry || entry->unreleasable)return kIOReturnBadArgument;
    if(entry->mapped_state)return kIOReturnBusy;
    const uint64_t end=request->iova+entry->memory.bytes();
    if(window_bytes_ && (request->iova<window_start_ || end<request->iova || end>window_start_+window_bytes_)) {
        const uint32_t slot=queue_base_/NativeAdrenoAbiMaxQueues;
        if(slot<4) {
            native_adreno_window_overflow[slot][0]=native_adreno_window_overflow[slot][0]+1;
            native_adreno_window_overflow[slot][1]=uint32_t(entry->memory.bytes()>>10);
            native_adreno_window_overflow[slot][2]=uint32_t(end>>20);
        }
        return kIOReturnBadArgument;
    }
    uint64_t handle=0;
    /* Memory the owner maps read-only could only be pinned for reading: the GPU gets the read half of what was asked. */
    const unsigned permissions=entry->memory.readOnly()?(request->permissions&~2u):request->permissions;
    if(require_uncached) {
        if(!entry->memory.imported() || !(permissions&2u) || request->writeback || request->shareability!=2u) {
            return kIOReturnBadArgument;
        }
        const NativeAdrenoCpuCacheMode mode=entry->memory.cpuCacheMode();
        if(mode!=NativeAdrenoCpuCacheMode::NormalUncached && mode!=NativeAdrenoCpuCacheMode::FirmwareUncached) {
            return kIOReturnUnsupported;
        }
    }
    /* The platform and backing choose coherence. Cached imports map WB/WA;
     * owned BOs under gpu-owned-coherent=1 map Normal WB + Inner Shareable (SH=3)
     * to match their CPU kIOMapCopybackCache view and Adreno740's IO-coherent ABI. */
    const bool coherent=vm_->cachedCoherentImports() && entry->memory.cpuCacheCoherent();
    if(request->writeback && !coherent) {
        return kIOReturnUnsupported;
    }
    const bool owned_coherent_map=!entry->memory.imported() && ownedCoherent();
    const unsigned map_writeback=owned_coherent_map?1u:(request->writeback?1u:0u);
    const unsigned map_shareability=owned_coherent_map?3u:request->shareability;
    NativeAdrenoScheduler *scheduler=submit_->scheduler();
    const IOReturn completed=scheduler?scheduler->advance():submit_->retireCompleted();
    if(completed) {
        return completed;
    }
    const uint64_t mapBegan=native_adreno_vm_now_us?native_adreno_vm_now_us():0;
    const IOReturn status=vm_->map(&entry->memory,0,request->iova,permissions,
        map_writeback,map_shareability,&handle);
    if(mapBegan && native_adreno_vm_now_us) {
        const uint64_t mapEnded=native_adreno_vm_now_us();
        const uint64_t pages=(entry->memory.bytes()+4095)/4096;
        native_adreno_profile_map(uint32_t(pages>0xffffffffu?0xffffffffu:pages),mapEnded>mapBegan?mapEnded-mapBegan:0);
    }
    if(status) {
        return status;
    }
    entry->mapped=handle;entry->iova=request->iova;entry->mapped_state=true;
    ++mapped_count_;
    if(end>window_peak_)window_peak_=end;
    if(window_bytes_ && window_peak_>window_start_)clientStats(queue_base_,window_bytes_)[5]=(uint32_t)((window_peak_-window_start_)>>20);
    reply->iova=request->iova;
    return kIOReturnSuccess;
}
static void noteFreeRefused(bool imported,uint64_t handle,IOReturn status)
{
    if(!imported)return;
    native_adreno_import_live[1]=native_adreno_import_live[1]+1;native_adreno_import_live[2]=(uint32_t)status;noteImportState(handle,3);
}
IOReturn NativeAdrenoUserClient::freeBo(const NativeAdrenoAbiBoFree *request)
{
    native_adreno_trace_stage=1;
    if(!request)return kIOReturnBadArgument;
    if(!open_)return kIOReturnNotReady;
    Entry *entry=find(request->handle);
    if(!entry)return kIOReturnBadArgument;
    if(entry->unreleasable) {noteFreeRefused(entry->imported,entry->handle,kIOReturnBusy);return kIOReturnBusy;}
    if(entry->mapping_leases) {
        noteFreeRefused(entry->imported,entry->handle,kIOReturnBusy);
        return kIOReturnBusy;
    }
    native_adreno_trace_stage=2;
    if(entry->mapped_state) {
        /* Completed jobs must not pin the buffer: retire what the CP has passed before the unmap decides. */
        NativeAdrenoScheduler *scheduler=submit_->scheduler();
        if(scheduler)scheduler->advance();
        else submit_->retireCompleted();
        native_adreno_trace_stage=3;
        const IOReturn unmap=vm_->unmap(entry->mapped);
        native_adreno_trace_stage=4;
        if(unmap) {noteFreeRefused(entry->imported,entry->handle,unmap);return unmap;}
        entry->mapped_state=false;entry->mapped=0;entry->iova=0;
        --mapped_count_;
    }
    const IOReturn release=entry->memory.release(true);
    if(release) {noteFreeRefused(entry->imported,entry->handle,release);return release;}
    if(entry->imported) {native_adreno_import_live[0]=native_adreno_import_live[0]-1;noteImportState(entry->handle,2);}
    returnEntry(*entry);
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::setPriority(uint32_t foreground,uint32_t background)
{
    if(!open_)return kIOReturnNotReady;
    if(foreground>5 || background>5 || foreground==3)return kIOReturnBadArgument;
    priority_foreground_=int32_t(foreground);
    priority_background_=int32_t(background);
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::getSurfaceGen(const NativeAdrenoAbiSurfaceGenQuery *request,
    NativeAdrenoAbiSurfaceGenReply *reply)
{
    if(!request || !reply)return kIOReturnBadArgument;
    reply->gen=0;
    if(!open_)return kIOReturnNotReady;
    const Entry *entry=find(request->handle);
    if(!entry || !entry->mapped_state || !entry->imported) {
        return kIOReturnSuccess;
    }
    uint64_t first_pa=0,mid_pa=0,last_pa=0,byte_len=0;
    if(vm_->describeSurfaceKey(entry->mapped,&first_pa,&mid_pa,&last_pa,&byte_len)==kIOReturnSuccess) {
        reply->gen=submit_->querySurfaceGen(first_pa,mid_pa,last_pa,byte_len);
    }
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::submit(const NativeAdrenoAbiSubmit *request,
    NativeAdrenoAbiSubmitReply *reply,const NativeAdrenoRingClock *clock)
{
    if(!request || !reply)return kIOReturnBadArgument;
    if(!open_ || !submit_request_)return kIOReturnNotReady;
    memset(submit_request_,0,sizeof(*submit_request_));
    memcpy(submit_request_,request,sizeof(*request));
    return submitInner(submit_request_,NativeAdrenoAbiMaxBuffers,false,
        nullptr,0,false,nullptr,0,false,reply,clock);
}
IOReturn NativeAdrenoUserClient::submitScoped(const NativeAdrenoAbiSubmitScoped *request,
    NativeAdrenoAbiSubmitReply *reply,const NativeAdrenoRingClock *clock)
{
    return submitInner(request,NativeAdrenoAbiScopedMaxBuffers,false,
        nullptr,0,false,nullptr,0,false,reply,clock);
}
IOReturn NativeAdrenoUserClient::submitManifest(const NativeAdrenoAbiSubmitManifest *request,
    NativeAdrenoAbiSubmitReply *reply,const NativeAdrenoRingClock *clock)
{
    if(!request || !reply)return kIOReturnBadArgument;
    reply->fence=0;
    if(!open_ || !submit_request_)return kIOReturnNotReady;
    const bool has_cpu_tags=(request->manifest_flags & NativeAdrenoManifestFlagHasCpuTags)!=0;
    const uint32_t max_entries=has_cpu_tags?NativeAdrenoAbiMaxManifestAccesses:NativeAdrenoAbiMaxManifestLegacyAccesses;
    if(request->access_count>max_entries ||
       request->base.reserved ||
       (request->manifest_flags & ~NativeAdrenoManifestFlagKnownMask)) {
        return kIOReturnBadArgument;
    }
    const bool complete=(request->manifest_flags & NativeAdrenoManifestFlagHasManifest)!=0 &&
        (request->manifest_flags & NativeAdrenoManifestFlagComplete)!=0;
    uint64_t manifest_imports[NativeAdrenoAbiMaxManifestLegacyAccesses]{};
    size_t manifest_import_count=0;
    NativeAdrenoWriteTarget writes[64]{};
    size_t write_count=0;
    bool writes_complete=complete;
    const uint8_t *raw_accesses=reinterpret_cast<const uint8_t *>(request->accesses);
    const size_t stride=has_cpu_tags?sizeof(NativeAdrenoAbiSubmitAccess):sizeof(NativeAdrenoAbiSubmitAccessLegacy);
    for(uint32_t i=0;i<request->access_count;++i) {
        NativeAdrenoAbiSubmitAccessLegacy acc{};
        memcpy(&acc,raw_accesses+size_t(i)*stride,sizeof(acc));
        const Entry *entry=find(acc.handle);
        if(!entry || !entry->mapped_state) {
            return kIOReturnBadArgument;
        }
        if(entry->imported) {
            if(manifest_import_count<NativeAdrenoAbiMaxManifestLegacyAccesses) {
                manifest_imports[manifest_import_count++]=entry->mapped;
            }
            if(acc.pages_and_flags & NativeAdrenoAccessFlagWrite) {
                uint64_t fpa=0,mpa=0,lpa=0,blen=0;
                if(vm_->describeSurfaceKey(entry->mapped,&fpa,&mpa,&lpa,&blen)==kIOReturnSuccess) {
                    if(write_count<64) {
                        writes[write_count++]={fpa,mpa,lpa,blen};
                    } else {
                        writes_complete=false;
                    }
                } else {
                    writes_complete=false;
                }
            }
        }
    }
    memset(submit_request_,0,sizeof(*submit_request_));
    memcpy(submit_request_,&request->base,sizeof(request->base));
    return submitInner(submit_request_,NativeAdrenoAbiMaxBuffers,true,
        manifest_imports,manifest_import_count,complete,writes,write_count,writes_complete,reply,clock);
}
IOReturn NativeAdrenoUserClient::submitManifestFlex(const void *input,size_t input_size,
    NativeAdrenoAbiSubmitReply *reply,const NativeAdrenoRingClock *clock)
{
    if(!input || !reply)return kIOReturnBadArgument;
    reply->fence=0;
    if(!open_ || !submit_request_)return kIOReturnNotReady;
    if(input_size<sizeof(NativeAdrenoAbiSubmitManifestFlexHdr) ||
       input_size>NativeAdrenoAbiMaxManifestFlexWireBytes) {
        return kIOReturnBadArgument;
    }
    NativeAdrenoAbiSubmitManifestFlexHdr hdr{};
    memcpy(&hdr,input,sizeof(hdr));
    if(!hdr.buffer_count ||
       hdr.buffer_count>NativeAdrenoAbiMaxManifestFlexBuffers ||
       hdr.access_count>NativeAdrenoAbiMaxManifestFlexAccesses ||
       hdr.buffer_count+hdr.access_count>NativeAdrenoAbiMaxManifestFlexEntries ||
       hdr.reserved ||
       (hdr.manifest_flags & ~NativeAdrenoManifestFlagKnownMask)) {
        return kIOReturnBadArgument;
    }
    const size_t expected_bytes=sizeof(hdr)+
        size_t(hdr.buffer_count+hdr.access_count)*sizeof(NativeAdrenoAbiSubmitBuffer);
    if(input_size!=expected_bytes) {
        return kIOReturnBadArgument;
    }
    const bool complete=(hdr.manifest_flags & NativeAdrenoManifestFlagHasManifest)!=0 &&
        (hdr.manifest_flags & NativeAdrenoManifestFlagComplete)!=0;
    const uint8_t *const raw_ibs=static_cast<const uint8_t *>(input)+sizeof(hdr);
    const uint8_t *const raw_accesses=raw_ibs+size_t(hdr.buffer_count)*sizeof(NativeAdrenoAbiSubmitBuffer);
    uint64_t manifest_imports[NativeAdrenoAbiMaxManifestFlexAccesses]{};
    size_t manifest_import_count=0;
    NativeAdrenoWriteTarget writes[64]{};
    size_t write_count=0;
    bool writes_complete=complete;
    for(uint32_t i=0;i<hdr.access_count;++i) {
        NativeAdrenoAbiSubmitAccess acc{};
        memcpy(&acc,raw_accesses+size_t(i)*sizeof(acc),sizeof(acc));
        const Entry *entry=find(acc.handle);
        if(!entry || !entry->mapped_state) {
            return kIOReturnBadArgument;
        }
        if(entry->imported) {
            if(manifest_import_count<NativeAdrenoAbiMaxManifestFlexAccesses) {
                manifest_imports[manifest_import_count++]=entry->mapped;
            }
            if(acc.pages_and_flags & NativeAdrenoAccessFlagWrite) {
                uint64_t fpa=0,mpa=0,lpa=0,blen=0;
                if(vm_->describeSurfaceKey(entry->mapped,&fpa,&mpa,&lpa,&blen)==kIOReturnSuccess) {
                    if(write_count<64) {
                        writes[write_count++]={fpa,mpa,lpa,blen};
                    } else {
                        writes_complete=false;
                    }
                } else {
                    writes_complete=false;
                }
            }
        }
    }
    memset(submit_request_,0,sizeof(*submit_request_));
    submit_request_->buffer_count=hdr.buffer_count;
    submit_request_->reserved=0;
    submit_request_->queue=hdr.queue;
    submit_request_->wait_fence=hdr.wait_fence;
    submit_request_->wait_timeout_ns=hdr.wait_timeout_ns;
    memcpy(submit_request_->buffers,raw_ibs,size_t(hdr.buffer_count)*sizeof(NativeAdrenoAbiSubmitBuffer));
    return submitInner(submit_request_,NativeAdrenoAbiMaxManifestFlexBuffers,true,
        manifest_imports,manifest_import_count,complete,writes,write_count,writes_complete,reply,clock);
}
IOReturn NativeAdrenoUserClient::submitInner(const NativeAdrenoAbiSubmitScoped *request,
    uint32_t max_buffers,bool has_manifest,
    const uint64_t *manifest_imports,size_t manifest_import_count,bool manifest_complete,
    const NativeAdrenoWriteTarget *writes,size_t write_count,bool writes_complete,
    NativeAdrenoAbiSubmitReply *reply,const NativeAdrenoRingClock *clock)
{
    if(!request || !reply)return kIOReturnBadArgument;
    reply->fence=0;
    if(!open_)return kIOReturnNotReady;
    const bool scoped_imports=(request->reserved&NativeAdrenoSubmitScopedImports)!=0;
    const uint32_t import_count=scoped_imports?(request->reserved&NativeAdrenoSubmitScopedImportMask):0;
    if((scoped_imports && has_manifest) ||
       (!scoped_imports && request->reserved) ||
       (scoped_imports && (request->reserved&~(NativeAdrenoSubmitScopedImports|NativeAdrenoSubmitScopedImportMask))) ||
       !request->buffer_count || request->buffer_count>max_buffers ||
       (scoped_imports && import_count>max_buffers-request->buffer_count)) {
        return kIOReturnBadArgument;
    }
    if(request->queue>=NativeAdrenoAbiMaxQueues || !queues_[request->queue].active) {
        return kIOReturnBadArgument;
    }
    if(request->wait_fence) {
        if(request->wait_fence>UINT32_MAX || !clock) {
            return kIOReturnBadArgument;
        }
        const uint32_t wait_us=request->wait_timeout_ns==0?0:
            (request->wait_timeout_ns>UINT64_C(0xffffffff)*1000u?0xffffffffu:
            (uint32_t)(request->wait_timeout_ns/1000));
        const IOReturn waited=submit_->observeFence(uint32_t(request->wait_fence),clock,wait_us);
        if(waited) {
            return waited;
        }
    }
    for(uint32_t i=0;i<request->buffer_count;++i) {
        const NativeAdrenoAbiSubmitBuffer &wire=request->buffers[i];
        if(!wire.bytes || (wire.bytes&3))return kIOReturnBadArgument;
        Entry *entry=find(wire.handle);
        if(!entry || !entry->mapped_state)return kIOReturnBadArgument;
        submit_buffers_[i]={entry->mapped,wire.iova,(size_t)wire.bytes};
    }
    uint64_t scoped_handles[NativeAdrenoAbiScopedMaxBuffers]{};
    size_t scoped_handle_count=0;
    NativeAdrenoWriteTarget scoped_writes[64]{};
    size_t scoped_write_count=0;
    bool scoped_writes_complete=scoped_imports;
    for(uint32_t i=0;i<import_count;++i) {
        const NativeAdrenoAbiSubmitBuffer &wire=request->buffers[request->buffer_count+i];
        if(wire.iova || (wire.bytes!=NativeAdrenoScopedImportRead &&
            wire.bytes!=NativeAdrenoScopedImportScanoutWrite &&
            wire.bytes!=NativeAdrenoScopedImportReadWrite)) {
            return kIOReturnBadArgument;
        }
        Entry *entry=find(wire.handle);
        if(!entry || !entry->mapped_state || !entry->imported) {
            return kIOReturnBadArgument;
        }
        scoped_handles[scoped_handle_count++]=entry->mapped;
        if(wire.bytes==NativeAdrenoScopedImportScanoutWrite ||
           wire.bytes==NativeAdrenoScopedImportReadWrite) {
            uint64_t fpa=0,mpa=0,lpa=0,blen=0;
            if(vm_->describeSurfaceKey(entry->mapped,&fpa,&mpa,&lpa,&blen)==kIOReturnSuccess) {
                if(scoped_write_count<64) {
                    scoped_writes[scoped_write_count++]={fpa,mpa,lpa,blen};
                } else {
                    scoped_writes_complete=false;
                }
            } else {
                scoped_writes_complete=false;
            }
        }
    }
    /* Retire any already-completed jobs before claiming a hardware slot so back-to-back
     * frames do not observe spurious kIOReturnBusy ahead of the IRQ worker. */
    NativeAdrenoScheduler *scheduler=submit_->scheduler();
    const IOReturn advanced=scheduler->advance();
    if(advanced) {
        return advanced;
    }
    const bool filter_imports=scoped_imports || (has_manifest && manifest_complete);
    const uint64_t *active_imports=scoped_imports?scoped_handles:manifest_imports;
    const size_t active_import_count=scoped_imports?scoped_handle_count:manifest_import_count;
    auto importListed=[&](uint64_t mapped) -> bool {
        for(size_t k=0;k<active_import_count;++k) {
            if(active_imports[k]==mapped)return true;
        }
        return false;
    };
    size_t resource_count=0;
    for(size_t at=0;at<entry_count_;++at) {
        const Entry &entry=entries_[at];
        if(!entry.used || !entry.mapped_state) {
            continue;
        }
        if(filter_imports && entry.imported && !importListed(entry.mapped)) {
            continue;
        }
        uint64_t iova=0;
        size_t bytes=0;
        unsigned permissions=0;
        const IOReturn described=vm_->describe(entry.mapped,&iova,&bytes,&permissions);
        if(described) {
            return described;
        }
        if(resource_count==NativeAdrenoSubmitMaxResources) {
            return kIOReturnNoResources;
        }
        submit_resources_[resource_count++]={entry.mapped,0,bytes,permissions&3u,false};
    }
    uint32_t fence=0;
    used_=true;
    const uint32_t fallback_reason=filter_imports?NativeAdrenoFallbackNone:NativeAdrenoFallbackLegacySubmit;
    const IOReturn status=scheduler->submitLegacy(
        queue_base_+static_cast<uint32_t>(request->queue),submit_buffers_,request->buffer_count,
        submit_resources_,resource_count,fallback_reason,&fence);
    if(status)return status;
    if(has_manifest) {
        submit_->recordSurfaceWrites(writes,write_count,writes_complete);
    } else if(scoped_imports) {
        submit_->recordSurfaceWrites(scoped_writes,scoped_write_count,scoped_writes_complete);
    } else {
        submit_->bumpSurfaceGenOverflow();
    }
    reply->fence=fence;
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::attachTimer(const NativeAdrenoTimer *timer)
{
    if(!open_)return kIOReturnNotReady;
    if(!timer || timer_)return kIOReturnBadArgument;
    timer_=timer;
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::timestamp(NativeAdrenoAbiTimestamp *reply)
{
    if(!reply)return kIOReturnBadArgument;*reply={};
    if(!open_)return kIOReturnNotReady;
    if(!timer_)return kIOReturnUnsupported;
    return timer_->read(&reply->ticks);
}
IOReturn NativeAdrenoUserClient::attachDeviceInfo(const NativeAdrenoAbiDeviceInfo *info)
{
    if(!open_)return kIOReturnNotReady;
    if(!info || info_ || info->reserved || !info->chip_id || !info->va_size)return kIOReturnBadArgument;
    info_=info;
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::deviceInfo(NativeAdrenoAbiDeviceInfo *reply)
{
    if(!reply)return kIOReturnBadArgument;*reply={};
    if(!open_)return kIOReturnNotReady;
    if(!info_)return kIOReturnUnsupported;
    *reply=*info_;
    if(window_bytes_){reply->va_start=window_start_;reply->va_size=window_bytes_;}
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::attachStatus(const NativeAdrenoStatus *status)
{
    if(!open_)return kIOReturnNotReady;
    if(!status || status_)return kIOReturnBadArgument;
    status_=status;
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::status(NativeAdrenoAbiStatus *reply)
{
    if(!reply)return kIOReturnBadArgument;*reply={};
    if(!open_)return kIOReturnNotReady;
    if(!status_)return kIOReturnUnsupported;
    const NativeAdrenoStatusCounts counts=status_->counts();
    reply->faults=counts.faults;reply->suspends=counts.suspends;
    return kIOReturnSuccess;
}
size_t NativeAdrenoUserClient::inputSize(uint32_t method)
{
    switch(method) {
    case NativeAdrenoMethodQuery:
    case NativeAdrenoMethodGetTimestamp:
    case NativeAdrenoMethodGetStatus:
    case NativeAdrenoMethodGetDeviceInfo:return 0;
    case NativeAdrenoMethodBoAlloc:return sizeof(NativeAdrenoAbiBoAlloc);
    case NativeAdrenoMethodBoMap:return sizeof(NativeAdrenoAbiBoMap);
    case NativeAdrenoMethodBoImport:return sizeof(NativeAdrenoAbiBoImport);
    case NativeAdrenoMethodBoFree:return sizeof(NativeAdrenoAbiBoFree);
    case NativeAdrenoMethodSubmit:return sizeof(NativeAdrenoAbiSubmit);
    case NativeAdrenoMethodSubmitManifest:return sizeof(NativeAdrenoAbiSubmitManifest);
    case NativeAdrenoMethodSubmitManifestFlex:return sizeof(NativeAdrenoAbiSubmitManifestFlexHdr);
    case NativeAdrenoMethodGetSurfaceGen:return sizeof(NativeAdrenoAbiSurfaceGenQuery);
    case NativeAdrenoMethodSetMetadata:
    case NativeAdrenoMethodGetMetadata:return sizeof(NativeAdrenoAbiMetadata);
    case NativeAdrenoMethodCreateQueue:
    case NativeAdrenoMethodCloseQueue:return sizeof(NativeAdrenoAbiQueue);
    case NativeAdrenoMethodBoCpuMap:return sizeof(NativeAdrenoAbiBoCpuMap);
    case NativeAdrenoMethodBoCpuUnmap:return sizeof(NativeAdrenoAbiBoCpuUnmap);
    case NativeAdrenoMethodWaitFence:return sizeof(NativeAdrenoAbiWaitFence);
    case NativeAdrenoMethodSetPriority:return sizeof(NativeAdrenoAbiPriority);
    case NativeAdrenoMethodNote:return sizeof(NativeAdrenoAbiNote);
    default:return SIZE_MAX;
    }
}
size_t NativeAdrenoUserClient::outputSize(uint32_t method)
{
    switch(method) {
    case NativeAdrenoMethodQuery:return sizeof(NativeAdrenoAbiParams);
    case NativeAdrenoMethodBoAlloc:return sizeof(NativeAdrenoAbiBoAllocReply);
    case NativeAdrenoMethodBoMap:return sizeof(NativeAdrenoAbiBoMapReply);
    case NativeAdrenoMethodBoFree:return 0;
    case NativeAdrenoMethodSubmit:return sizeof(NativeAdrenoAbiSubmitReply);
    case NativeAdrenoMethodSubmitManifest:return sizeof(NativeAdrenoAbiSubmitReply);
    case NativeAdrenoMethodSubmitManifestFlex:return sizeof(NativeAdrenoAbiSubmitReply);
    case NativeAdrenoMethodGetSurfaceGen:return sizeof(NativeAdrenoAbiSurfaceGenReply);
    case NativeAdrenoMethodWaitFence:return 0;
    case NativeAdrenoMethodGetTimestamp:return sizeof(NativeAdrenoAbiTimestamp);
    case NativeAdrenoMethodGetStatus:return sizeof(NativeAdrenoAbiStatus);
    case NativeAdrenoMethodGetDeviceInfo:return sizeof(NativeAdrenoAbiDeviceInfo);
    case NativeAdrenoMethodGetMetadata:return sizeof(NativeAdrenoAbiMetadata);
    case NativeAdrenoMethodSetMetadata:return 0;
    case NativeAdrenoMethodCreateQueue:return sizeof(NativeAdrenoAbiQueueReply);
    case NativeAdrenoMethodCloseQueue:return 0;
    case NativeAdrenoMethodBoCpuMap:return sizeof(NativeAdrenoAbiBoCpuMapReply);
    case NativeAdrenoMethodBoCpuUnmap:return 0;
    case NativeAdrenoMethodBoImport:return sizeof(NativeAdrenoAbiBoAllocReply);
    case NativeAdrenoMethodSetPriority:return 0;
    case NativeAdrenoMethodNote:return 0;
    default:return SIZE_MAX;
    }
}
IOReturn NativeAdrenoUserClient::dispatch(uint32_t method,const void *input,
    size_t input_size,void *output,size_t output_size,const NativeAdrenoRingClock *clock)
{
    struct Tally {
        uint32_t method;uint64_t began;IOReturn *result;const NativeAdrenoRingClock *clock;
        Tally(uint32_t m,IOReturn *r,const NativeAdrenoRingClock *c):method(m),began(c && c->now_us?c->now_us(c->cookie):0),result(r),clock(c) {}
        ~Tally() {
            if(method>=22)return;
            const uint64_t now=clock && clock->now_us?clock->now_us(clock->cookie):0;
            native_adreno_method_stats[method][0]=native_adreno_method_stats[method][0]+1;
            if(*result)native_adreno_method_stats[method][1]=native_adreno_method_stats[method][1]+1;
            native_adreno_method_stats[method][2]=(uint32_t)*result;
            native_adreno_method_stats[method][3]=native_adreno_method_stats[method][3]+(uint32_t)(now-began);
        }
    };
    static const NativeAdrenoRingClock *vm_clock=nullptr;
    vm_clock=clock;
    native_adreno_vm_now_us=[]()->uint64_t{return vm_clock && vm_clock->now_us?vm_clock->now_us(vm_clock->cookie):0;};
    IOReturn tally_result=kIOReturnSuccess;
    Tally tally(method,&tally_result,clock);
    const size_t expected_in=inputSize(method),expected_out=outputSize(method);
    if(expected_in==SIZE_MAX || expected_out==SIZE_MAX) {
        tally_result=kIOReturnUnsupported;
        return kIOReturnUnsupported;
    }
    const bool valid_in=input_size==expected_in ||
        (method==NativeAdrenoMethodSubmit && input_size==sizeof(NativeAdrenoAbiSubmitScoped)) ||
        (method==NativeAdrenoMethodSubmitManifestFlex &&
         input_size>=sizeof(NativeAdrenoAbiSubmitManifestFlexHdr) &&
         input_size<=NativeAdrenoAbiMaxManifestFlexWireBytes);
    if(!valid_in || output_size!=expected_out) {
        tally_result=kIOReturnBadArgument;
        return kIOReturnBadArgument;
    }
    if((expected_in && !input) || (expected_out && !output)) {
        tally_result=kIOReturnBadArgument;
        return kIOReturnBadArgument;
    }
    IOReturn status=kIOReturnSuccess;
    switch(method) {
    case NativeAdrenoMethodQuery: {
        NativeAdrenoAbiParams reply{};
        status=query(&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodBoAlloc: {
        NativeAdrenoAbiBoAlloc request{};
        memcpy(&request,input,sizeof(request));
        NativeAdrenoAbiBoAllocReply reply{};
        status=allocBo(&request,&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodBoImport:
        status=kIOReturnUnsupported;
        break;
    case NativeAdrenoMethodBoMap: {
        NativeAdrenoAbiBoMap request{};
        memcpy(&request,input,sizeof(request));
        NativeAdrenoAbiBoMapReply reply{};
        status=mapBo(&request,&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        else {
            unsigned at=0;while(at<5 && native_adreno_map_fail[at][0] && native_adreno_map_fail[at][0]!=(uint32_t)status)++at;
            native_adreno_map_fail[at][0]=(uint32_t)status;native_adreno_map_fail[at][1]=native_adreno_map_fail[at][1]+1;
            native_adreno_map_fail[5][0]=vm_?(uint32_t)vm_->spanCount():0;native_adreno_map_fail[5][1]=vm_?(uint32_t)vm_->objectCount():0;
            native_adreno_map_fail[6][0]=(uint32_t)(request.iova>>12);native_adreno_map_fail[6][1]=(uint32_t)(request.handle);
        }
        break;
    }
    case NativeAdrenoMethodBoFree: {
        NativeAdrenoAbiBoFree request{};
        memcpy(&request,input,sizeof(request));
        status=freeBo(&request);
        break;
    }
    case NativeAdrenoMethodSubmit: {
        if(!open_ || !submit_request_) {
            status=kIOReturnNotReady;
            break;
        }
        NativeAdrenoAbiSubmitScoped &request=*submit_request_;
        NativeAdrenoAbiSubmitReply reply{};
        if(input_size==sizeof(NativeAdrenoAbiSubmit)) {
            memset(&request,0,sizeof(request));
            memcpy(&request,input,sizeof(NativeAdrenoAbiSubmit));
            status=submitInner(&request,NativeAdrenoAbiMaxBuffers,false,nullptr,0,false,nullptr,0,false,&reply,clock);
        } else {
            memcpy(&request,input,sizeof(NativeAdrenoAbiSubmitScoped));
            status=submitScoped(&request,&reply,clock);
        }
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodSubmitManifest: {
        if(!open_ || !submit_manifest_request_) {
            status=kIOReturnNotReady;
            break;
        }
        NativeAdrenoAbiSubmitManifest &request=*submit_manifest_request_;
        memcpy(&request,input,sizeof(request));
        NativeAdrenoAbiSubmitReply reply{};
        status=submitManifest(&request,&reply,clock);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodSubmitManifestFlex: {
        NativeAdrenoAbiSubmitReply reply{};
        status=submitManifestFlex(input,input_size,&reply,clock);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodGetSurfaceGen: {
        NativeAdrenoAbiSurfaceGenQuery request{};
        memcpy(&request,input,sizeof(request));
        NativeAdrenoAbiSurfaceGenReply reply{};
        status=getSurfaceGen(&request,&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodSetPriority: {
        NativeAdrenoAbiPriority request{};
        memcpy(&request,input,sizeof(request));
        status=setPriority(request.foreground,request.background);
        break;
    }
    case NativeAdrenoMethodNote: {
        NativeAdrenoAbiNote note{};
        memcpy(&note,input,sizeof(note));
        status=((note.kind==NativeAdrenoNotePass || note.kind==NativeAdrenoNotePipeline) &&
            note.count<=NativeAdrenoNoteWords)?kIOReturnSuccess:kIOReturnBadArgument;
        break;
    }
    case NativeAdrenoMethodWaitFence: {
        NativeAdrenoAbiWaitFence request{};
        memcpy(&request,input,sizeof(request));
        status=waitFence(&request,clock);
        break;
    }
    case NativeAdrenoMethodGetDeviceInfo: {
        NativeAdrenoAbiDeviceInfo reply{};
        status=deviceInfo(&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodGetTimestamp: {
        NativeAdrenoAbiTimestamp reply{};
        status=timestamp(&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodBoCpuMap: {
        NativeAdrenoAbiBoCpuMap request{};
        memcpy(&request,input,sizeof(request));
        NativeAdrenoAbiBoCpuMapReply reply{};
        status=cpuMap(&request,&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodBoCpuUnmap: {
        NativeAdrenoAbiBoCpuUnmap request{};
        memcpy(&request,input,sizeof(request));
        status=cpuUnmap(&request);
        break;
    }
    case NativeAdrenoMethodCreateQueue: {
        NativeAdrenoAbiQueueReply reply{};
        status=createQueue(&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodCloseQueue: {
        NativeAdrenoAbiQueue request{};
        memcpy(&request,input,sizeof(request));
        status=closeQueue(&request);
        break;
    }
    case NativeAdrenoMethodSetMetadata: {
        NativeAdrenoAbiMetadata request{};
        memcpy(&request,input,sizeof(request));
        status=setMetadata(&request);
        break;
    }
    case NativeAdrenoMethodGetMetadata: {
        NativeAdrenoAbiMetadata request{};
        memcpy(&request,input,sizeof(request));
        NativeAdrenoAbiMetadata reply{};
        status=getMetadata(&request,&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    case NativeAdrenoMethodGetStatus: {
        NativeAdrenoAbiStatus reply{};
        status=this->status(&reply);
        if(!status)memcpy(output,&reply,sizeof(reply));
        break;
    }
    default:status=kIOReturnUnsupported;break;
    }
    tally_result=status;
    return status;
}
IOReturn NativeAdrenoUserClient::cpuMap(const NativeAdrenoAbiBoCpuMap *request,
    NativeAdrenoAbiBoCpuMapReply *reply)
{
    if(!request || !reply)return kIOReturnBadArgument;*reply={};
    if(!open_)return kIOReturnNotReady;
    Entry *entry=find(request->handle);
    if(!entry || entry->unreleasable)return kIOReturnBadArgument;
    /* An imported BO is the caller's own memory, already mapped where it came from. */
    if(entry->memory.imported())return kIOReturnUnsupported;
    if(entry->mapping_leases==UINT32_MAX)return kIOReturnNoResources;
    ++entry->mapping_leases;
    reply->token=entry->token;reply->bytes=entry->memory.bytes();
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::cpuUnmap(const NativeAdrenoAbiBoCpuUnmap *request)
{
    if(!request)return kIOReturnBadArgument;
    if(!open_)return kIOReturnNotReady;
    if(request->reserved)return kIOReturnBadArgument;
    Entry *entry=find(request->handle);
    if(!entry || entry->unreleasable || !entry->token)return kIOReturnBadArgument;
    if(request->token!=entry->token)return kIOReturnBadArgument;
    if(!entry->mapping_leases)return kIOReturnBusy;
    --entry->mapping_leases;
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::createQueue(NativeAdrenoAbiQueueReply *reply)
{
    if(!reply)return kIOReturnBadArgument;
    if(!open_)return kIOReturnNotReady;
    for(size_t i=1;i<NativeAdrenoAbiMaxQueues;++i)if(!queues_[i].active) {
        queues_[i]={static_cast<uint32_t>(i),true};
        reply->queue=i;
        return kIOReturnSuccess;
    }
    return kIOReturnNoResources;
}
IOReturn NativeAdrenoUserClient::closeQueue(const NativeAdrenoAbiQueue *request)
{
    if(!request)return kIOReturnBadArgument;
    if(!open_)return kIOReturnNotReady;
    if(!request->queue || request->queue>=NativeAdrenoAbiMaxQueues)return kIOReturnBadArgument;
    Queue &queue=queues_[request->queue];
    if(!queue.active)return kIOReturnBadArgument;
    /* A queue must be drained by the caller before it disappears. */
    if(submit_->queueOutstanding(queue_base_+static_cast<uint32_t>(request->queue)))
        return kIOReturnBusy;
    queue={};
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::setMetadata(const NativeAdrenoAbiMetadata *request)
{
    if(!request)return kIOReturnBadArgument;
    if(!open_)return kIOReturnNotReady;
    if(request->reserved || request->bytes>NativeAdrenoAbiMetadataBytes)return kIOReturnBadArgument;
    Entry *entry=find(request->handle);
    if(!entry || entry->unreleasable)return kIOReturnBadArgument;
    if(request->bytes)memcpy(entry->metadata,request->text,request->bytes);
    entry->metadata_bytes=request->bytes;
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::getMetadata(const NativeAdrenoAbiMetadata *request,
    NativeAdrenoAbiMetadata *reply)
{
    if(!request || !reply)return kIOReturnBadArgument;
    /* Snapshot the request so an in/out alias is still well defined. */
    const uint64_t handle=request->handle;
    const uint32_t asked=request->bytes;
    const uint32_t reserved=request->reserved;
    *reply={};
    if(!open_)return kIOReturnNotReady;
    if(reserved || asked>NativeAdrenoAbiMetadataBytes)return kIOReturnBadArgument;
    Entry *entry=find(handle);
    if(!entry || entry->unreleasable)return kIOReturnBadArgument;
    if(asked<entry->metadata_bytes)return kIOReturnBadArgument;
    reply->handle=entry->handle;reply->bytes=entry->metadata_bytes;
    if(entry->metadata_bytes)memcpy(reply->text,entry->metadata,entry->metadata_bytes);
    return kIOReturnSuccess;
}
IOReturn NativeAdrenoUserClient::waitFence(const NativeAdrenoAbiWaitFence *request,
    const NativeAdrenoRingClock *clock)
{
    if(!request || !clock)return kIOReturnBadArgument;
    if(!open_)return kIOReturnNotReady;
    if(!request->fence || request->fence>UINT32_MAX)return kIOReturnBadArgument;
    const uint32_t timeout_us=request->timeout_ns==0?0:
        (request->timeout_ns>UINT64_C(0xffffffff)*1000u?0xffffffffu:
        (uint32_t)(request->timeout_ns/1000));
    const IOReturn status=submit_->wait((uint32_t)request->fence,clock,timeout_us);
    if(!status) {
        if(NativeAdrenoScheduler *scheduler=submit_->scheduler()) {
            (void)scheduler->advance();
        }
    }
    return status;
}
