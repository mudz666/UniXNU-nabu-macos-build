// Host-only transport mock. Never opens a device.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <cstdint>
#define NABU_LOG_IMPLEMENTATION
#include "../ufs/NabuLogCore.h"
static constexpr unsigned kLogReserveBlocks = 8192, kIOReturnSuccess = 0, KERN_SUCCESS = 0;
static constexpr uint8_t NABU_WRITER_ID[32] = {1};
static struct { bool valid; uint64_t first, last, imageBytes; } gStoreGeometry = {true, 10, 400009, 4096};
static struct { bool ready; } gHost = {true};
static uint64_t gStoreRegionFirst = 100010, gStoreRegionBlocks = 37856;
static unsigned storeMode() { return 2; }
static unsigned reserveBlocks() { return 262144; }
static uint8_t disk[NB_LOG_FILE_BYTES];
static unsigned writes, syncs, failAt;
static constexpr uint64_t first = 400010 - kLogReserveBlocks;
static bool hostLogOpen(uint64_t i, unsigned n) { return i == first && n*4096 == sizeof disk; }
static unsigned hostRead4k(int, uint64_t i, unsigned n, void *dst) {
    assert(i >= first && (i-first+n)*4096 <= sizeof disk);
    memcpy(dst,disk+(i-first)*4096,n*4096); return 0;
}
static unsigned hostWrite4k(int, uint64_t i, unsigned n, const void *src) {
    assert(i >= first && (i-first+n)*4096 <= sizeof disk);
    if (++writes == failAt) return 1;
    memcpy(disk+(i-first)*4096,src,n*4096); return 0;
}
static unsigned hostSyncCache() { ++syncs; return 0; }
using wait_result_t = int;
using thread_t = void *;
static void thread_terminate(int) {}
static int current_thread() {return 0;}
static void IOSleep(int) {}
static void IOLog(const char *) {}
static void thread_deallocate(thread_t) {}
static int kernel_thread_start(void (*)(void *, int), void *, thread_t *) { assert(false); return 1; }
static bool PE_parse_boot_argn(const char *, unsigned *, unsigned) {return false;}
#include "../ufs/NabuLogMac27.h"
static void save(const char *name) {
    FILE *f=fopen(name,"wb"); assert(f);
    assert(fwrite(disk,1,sizeof disk,f)==sizeof disk); fclose(f);
}
int main() {
    using namespace nabu_persist;
    start();
    ++gStoreRegionBlocks; assert(!openRegion()); --gStoreRegionBlocks;
    disk[sizeof disk-1]=1; assert(!openRegion() && !writes); disk[sizeof disk-1]=0;
    assert(openRegion());
    nabu_capture_append("first",5); assert(commit() && syncs==3);
    nabu_capture_append(" second",7); assert(commit() && syncs==5);
    save("normal.bin");
    disk[NB_LOG_SLOT_BYTES+8192]^=1; save("bad.bin"); disk[NB_LOG_SLOT_BYTES+8192]^=1;
    nabu_capture_append(" third",6); failAt=writes+2; assert(!commit());
    save("torn.bin");
    sequence=0; target=0;
    assert(openRegion() && sequence==2 && target==0);
    static char wrap[NB_LOG_CAPACITY+128];
    memset(wrap,'a',sizeof wrap);
    nabu_capture_append(wrap,sizeof wrap); assert(commit());
    save("wrap.bin");
}
