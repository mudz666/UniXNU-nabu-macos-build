// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included once in the macOS 27 NativeUfs translation unit, after hostStoreOpen.
#pragma once
#include "NabuLogCore.h"
namespace nabu_persist {
constexpr unsigned block = NB_LOG_BLOCK;
constexpr unsigned stride = NB_LOG_SLOT_BYTES / block;
constexpr unsigned count = NB_LOG_FILE_BYTES / block;
constexpr unsigned batch = 16;
constexpr uint8_t token[16] = "nabu-system-v01";
static_assert(count <= kLogReserveBlocks, "log exceeds reserve");
static uint64_t base, sequence, lastEnd, boot;
static unsigned target;
alignas(4096) static uint8_t buffer[batch * block];
alignas(4096) static uint8_t header[block];

static bool readBlocks(unsigned offset, unsigned n, void *dst) {
    return n && n <= batch && offset < count && n <= count - offset &&
        hostRead4k(0, base + offset, n, dst) == kIOReturnSuccess;
}
static bool writeBlocks(unsigned offset, unsigned n, const void *src) {
    return n && n <= batch && offset < count && n <= count - offset &&
        hostWrite4k(0, base + offset, n, src) == kIOReturnSuccess;
}
static bool blank(const uint8_t *p, unsigned n) {
    for (unsigned i = 0; i < n; ++i) if (p[i]) return false;
    return true;
}
static bool openRegion() {
    const auto &g = gStoreGeometry;
    if (!g.valid || !gHost.ready || !gStoreRegionBlocks || storeMode() != 2 ||
        g.last <= g.first || g.last > 0xffffffffULL || !g.imageBytes ||
        reserveBlocks() != 262144 || g.last + 1 - g.first <= reserveBlocks()) return false;
    const uint64_t end = g.last + 1 - reserveBlocks();
    if (gStoreRegionFirst < g.first || gStoreRegionFirst >= end ||
        gStoreRegionBlocks != end - gStoreRegionFirst ||
        g.imageBytes > (gStoreRegionFirst - g.first) * block) return false;
    base = g.last + 1 - kLogReserveBlocks;
    if (base < end || !readBlocks(0, 1, header)) return false;
    const bool fresh = blank(header, block);
    if (fresh) {
        // Never claim an unrecognised or partially occupied region.
        for (unsigned i = 1; i < count; i += batch) {
            unsigned n = count - i < batch ? count - i : batch;
            if (!readBlocks(i, n, buffer) || !blank(buffer, n * block)) return false;
        }
    } else {
        if (!nb_config_valid(header, token)) return false;
        for (unsigned slot = 0; slot < 2; ++slot) {
            unsigned off = 1 + slot * stride;
            if (!readBlocks(off, 1, header)) return false;
            if (!nb_slot_valid(header, token)) continue;
            unsigned left = nb_le32(header + 72);
            uint32_t crc = ~0u;
            while (left) {
                unsigned n = left < sizeof(buffer) ? left : sizeof(buffer);
                if (!readBlocks(off + 1, (n + block - 1) / block, buffer)) return false;
                crc = nb_crc_update(crc, buffer, n);
                left -= n;
                off += batch;
            }
            if (~crc != nb_le32(header + 76)) continue;
            uint64_t seq = nb_le64(header + 24);
            if (seq == sequence) return false;
            if (seq > sequence) { sequence = seq; target = 1 - slot; }
        }
    }
    if (!hostLogOpen(base, count)) return false;
    if (fresh) {
        nb_copy(header, "NABUCFG2", 8);
        nb_put32(header + 8, 2); nb_put32(header + 12, block);
        nb_put32(header + 16, NB_LOG_CAPACITY); nb_put32(header + 20, NB_LOG_SLOT_BYTES);
        nb_put32(header + 24, NB_LOG_FILE_BYTES); nb_copy(header + 32, token, 16);
        nb_put32(header + 48, block); nb_put32(header + 56, nb_header_crc(header, 56));
        if (!writeBlocks(0, 1, header) || hostSyncCache() != kIOReturnSuccess) return false;
    }
    boot = sequence + 1;
    return boot != 0;
}

// A failed copy (ring contention or overwrite) leaves the other slot intact.
// Flush data before publishing the header. Stop on any transport failure.
static bool commit() {
    nb_log_snapshot s = {};
    if (!nabu_capture_snapshot(&s) || s.end == lastEnd) return true;
    if (s.length > NB_LOG_CAPACITY || sequence == ~uint64_t(0)) return false;
    unsigned off = 1 + target * stride;
    uint32_t crc = ~0u;
    for (unsigned i = 0; i < s.length; i += sizeof(buffer)) {
        unsigned n = s.length - i < sizeof(buffer) ? s.length - i : sizeof(buffer);
        unsigned blocks = (n + block - 1) / block;
        for (unsigned j = 0; j < n; j += 1024)
            if (!nabu_capture_copy(s.first + i + j, n-j < 1024 ? n-j : 1024, buffer + j)) return true;
        nb_zero(buffer + n, blocks * block - n);
        crc = nb_crc_update(crc, buffer, n);
        if (!writeBlocks(off + 1 + i / block, blocks, buffer)) return false;
    }
    if (hostSyncCache() != kIOReturnSuccess) return false;
    nb_zero(header, block);
    nb_copy(header, "NABULOG2", 8);
    nb_put32(header + 8, 2); nb_put32(header + 12, block);
    nb_put32(header + 16, 1); nb_put32(header + 20, NB_LOG_CAPACITY);
    nb_put64(header + 24, ++sequence); nb_put64(header + 32, boot);
    nb_put64(header + 40, base); nb_put64(header + 48, s.end);
    nb_put64(header + 56, s.lost); nb_put64(header + 64, s.first);
    nb_put32(header + 72, s.length); nb_put32(header + 76, ~crc);
    nb_put64(header + 88, s.first); nb_copy(header + 96, token, 16);
    nb_copy(header + 112, NABU_WRITER_ID, 32);
    nb_put32(header + 80, nb_header_crc(header, 80));
    if (!writeBlocks(off, 1, header) || hostSyncCache() != kIOReturnSuccess) return false;
    target ^= 1;
    lastEnd = s.end;
    return true;
}

static void worker(void *, wait_result_t) {
    if (openRegion()) {
        IOLog("nabu-ufs-log: recording console snapshots\n");
        while (commit()) IOSleep(10000);
    }
    IOLog("nabu-ufs-log: stopped or refused\n");
    thread_terminate(current_thread());
}
static void start() {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("nabu-ufs-log", &enabled, sizeof(enabled)) || enabled != 1) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(worker, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
}
