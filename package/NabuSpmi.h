// SPDX-License-Identifier: BSD-2-Clause-Patent
// Header-only SM8150 SPMI PMIC Arbiter v5 observer-read helper for Xiaomi Pad 5 (nabu).
// Read-only via EE 0 observer channels (zero SPMI writes, thread-safe via IOLock).
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <stdint.h>

class NabuSpmi {
public:
    static constexpr uint64_t kCoreBase = 0x0c440000ull;
    static constexpr uint64_t kCoreSize = 0x00002000ull;
    static constexpr uint64_t kObsrvrBase = 0x0e600000ull;
    static constexpr uint64_t kObsrvrSize = 0x00100000ull;
    static constexpr uint32_t kEe = 0u;
    static constexpr uint32_t kMaxApid = 512u;
    static constexpr uint32_t kApidMapOff = 0x900u;
    static constexpr uint16_t kInvalidApid = 0xffffu;

    static NabuSpmi &shared() {
        static NabuSpmi instance;
        return instance;
    }

    bool init() {
        if (!lock_) {
            IOLock *l = IOLockAlloc();
            if (!l) return false;
            IOLock *expected = nullptr;
            if (!__atomic_compare_exchange_n(&lock_, &expected, l, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                IOLockFree(l);
            }
        }
        IOLockLock(lock_);
        if (ready_) {
            IOLockUnlock(lock_);
            return true;
        }
        if (!mapWindow(coreMap_, coreVa_, kCoreBase, kCoreSize) ||
            !mapWindow(obsMap_, obsVa_, kObsrvrBase, kObsrvrSize)) {
            if (coreMap_) { coreMap_->release(); coreMap_ = nullptr; coreVa_ = nullptr; }
            if (obsMap_) { obsMap_->release(); obsMap_ = nullptr; obsVa_ = nullptr; }
            IOLockUnlock(lock_);
            return false;
        }
        ready_ = true;
        IOLockUnlock(lock_);
        return true;
    }

    uint16_t findApid(uint16_t ppid) {
        if (!ready_ && !init()) return kInvalidApid;
        IOLockLock(lock_);
        uint16_t found = kInvalidApid;
        for (uint32_t n = 0; n < kMaxApid; ++n) {
            const uint32_t v = rd32(coreVa_, kApidMapOff + 4u * n);
            if (((v >> 8) & 0xfffu) == (ppid & 0xfffu)) {
                found = static_cast<uint16_t>(n);
                break;
            }
        }
        IOLockUnlock(lock_);
        return found;
    }

    bool readBytes(uint16_t apid, uint8_t reg, uint8_t *out, unsigned count) {
        if (!out || apid >= kMaxApid || !count || count > 4u || reg + count > 256u)
            return false;
        uint32_t data = 0;
        if (!readRaw(apid, reg, count, &data)) return false;
        for (unsigned i = 0; i < count; ++i)
            out[i] = static_cast<uint8_t>(data >> (8u * i));
        return true;
    }

    bool read8(uint16_t apid, uint8_t reg, uint8_t *out) {
        if (!out || apid >= kMaxApid) return false;
        uint32_t rdata = 0;
        if (!readRaw(apid, reg, 1u, &rdata)) return false;
        *out = static_cast<uint8_t>(rdata & 0xffu);
        return true;
    }

    bool read16(uint16_t apid, uint8_t reg, uint16_t *out) {
        if (!out || apid >= kMaxApid) return false;
        uint32_t rdata = 0;
        if (!readRaw(apid, reg, 2u, &rdata)) return false;
        *out = static_cast<uint16_t>(rdata & 0xffffu);
        return true;
    }

private:
    IOLock *lock_ = nullptr;
    IOMemoryMap *coreMap_ = nullptr;
    IOMemoryMap *obsMap_ = nullptr;
    volatile uint32_t *coreVa_ = nullptr;
    volatile uint32_t *obsVa_ = nullptr;
    bool ready_ = false;

    static bool mapWindow(IOMemoryMap *&map, volatile uint32_t *&va, uint64_t base, uint64_t size) {
        IODeviceMemory *mem = IODeviceMemory::withRange(base, size);
        map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        if (mem) mem->release();
        va = map ? reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress()) : nullptr;
        return va != nullptr;
    }

    static inline uint32_t rd32(volatile uint32_t *base, uint32_t off) {
        return base[off / 4u];
    }

    static inline void wr32(volatile uint32_t *base, uint32_t off, uint32_t val) {
        base[off / 4u] = val;
        __asm__ volatile("dsb sy" ::: "memory");
    }

    bool readRaw(uint16_t apid, uint8_t reg, uint32_t bc, uint32_t *out) {
        if (!ready_ && !init()) return false;
        if (bc < 1u || bc > 4u) return false;
        IOLockLock(lock_);
        const uint32_t ch = 0x10000u * kEe + 0x80u * static_cast<uint32_t>(apid);
        const uint32_t cmd = (1u << 27) | (static_cast<uint32_t>(reg) << 4) | (bc - 1u);
        wr32(obsVa_, ch + 0x00u, cmd);
        bool ok = false;
        for (unsigned t = 0; t < 2000u; ++t) {
            const uint32_t sts = rd32(obsVa_, ch + 0x08u);
            if (sts & 1u) {
                if (!(sts & 0xeu)) {
                    *out = rd32(obsVa_, ch + 0x18u);
                    ok = true;
                }
                break;
            }
            IODelay(1);
        }
        IOLockUnlock(lock_);
        return ok;
    }
};
