// SPDX-License-Identifier: BSD-2-Clause-Patent
// Header-only SM8150 SPMI PMIC Arbiter v5 helper for Xiaomi Pad 5 (nabu).
// Supports thread-safe EE 0 observer reads and owner-verified EE 0 RW channel writes.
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
    static constexpr uint64_t kCnfgBase = 0x0c40a000ull;
    static constexpr uint64_t kCnfgSize = 0x00026000ull;
    static constexpr uint64_t kObsrvrBase = 0x0e600000ull;
    static constexpr uint64_t kObsrvrSize = 0x00100000ull;
    static constexpr uint64_t kChnlsBase = 0x0c600000ull;
    static constexpr uint64_t kChnlStride = 0x00010000ull;
    static constexpr uint32_t kEe = 0u;
    static constexpr uint32_t kMaxApid = 512u;
    static constexpr uint32_t kApidMapOff = 0x900u;
    static constexpr uint32_t kOwnerOff = 0x700u;
    static constexpr uint16_t kInvalidApid = 0xffffu;

    static NabuSpmi &shared() {
        static NabuSpmi instance;
        return instance;
    }

    // The USB driver has its own early MMIO mappings. Serialize its entire
    // command/status/data transaction with the other EE0 users as well.
    class Transaction {
        IOLock *lock_;
    public:
        Transaction() : lock_(NabuSpmi::shared().busLock()) {
            if (lock_) IOLockLock(lock_);
        }
        ~Transaction() { if (lock_) IOLockUnlock(lock_); }
        Transaction(const Transaction &) = delete;
        Transaction &operator=(const Transaction &) = delete;
        explicit operator bool() const { return lock_ != nullptr; }
    };

private:
    IOLock *busLock() {
        if (!__atomic_load_n(&lock_, __ATOMIC_ACQUIRE)) {
            IOLock *l = IOLockAlloc();
            if (!l) return nullptr;
            IOLock *expected = nullptr;
            if (!__atomic_compare_exchange_n(&lock_, &expected, l, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                IOLockFree(l);
            }
        }
        return __atomic_load_n(&lock_, __ATOMIC_ACQUIRE);
    }

public:
    bool init() {
        if (!busLock()) return false;
        IOLockLock(lock_);
        if (__atomic_load_n(&ready_, __ATOMIC_RELAXED)) {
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
        // CNFG window is needed for EE0 ownership checks before RW writes; fail-open for RO callers.
        (void)mapWindow(cnfgMap_, cnfgVa_, kCnfgBase, kCnfgSize);
        uint32_t cnt = rd32(coreVa_, 0x0004u) & 0x7ffu;
        apidCount_ = (cnt > 0u && cnt <= kMaxApid) ? cnt : kMaxApid;
        __atomic_store_n(&ready_, true, __ATOMIC_RELEASE);
        IOLockUnlock(lock_);
        return true;
    }

    uint16_t findApid(uint16_t ppid) {
        if (!__atomic_load_n(&ready_, __ATOMIC_ACQUIRE) && !init()) return kInvalidApid;
        IOLockLock(lock_);
        const uint16_t found = findApidLocked(ppid);
        IOLockUnlock(lock_);
        return found;
    }

    bool isOwnedByEe0(uint16_t ppid) {
        if (!__atomic_load_n(&ready_, __ATOMIC_ACQUIRE) && !init()) return false;
        IOLockLock(lock_);
        const uint16_t apid = findApidLocked(ppid);
        const bool owned = (apid != kInvalidApid) && isApidOwnedLocked(apid);
        IOLockUnlock(lock_);
        return owned;
    }

    // Existing APID-based observer reads (used by NabuBattery / NabuButtons).
    bool read8(uint16_t apid, uint8_t reg, uint8_t *out) {
        if (!out || apid >= kMaxApid) return false;
        if (!__atomic_load_n(&ready_, __ATOMIC_ACQUIRE) && !init()) return false;
        IOLockLock(lock_);
        uint32_t d0 = 0, d1 = 0;
        const bool ok = readChunkLocked(apid, reg, 1u, &d0, &d1);
        IOLockUnlock(lock_);
        if (ok) *out = static_cast<uint8_t>(d0 & 0xffu);
        return ok;
    }

    bool read16(uint16_t apid, uint8_t reg, uint16_t *out) {
        if (!out || apid >= kMaxApid) return false;
        if (!__atomic_load_n(&ready_, __ATOMIC_ACQUIRE) && !init()) return false;
        IOLockLock(lock_);
        uint32_t d0 = 0, d1 = 0;
        const bool ok = readChunkLocked(apid, reg, 2u, &d0, &d1);
        IOLockUnlock(lock_);
        if (ok) *out = static_cast<uint16_t>(d0 & 0xffffu);
        return ok;
    }

    // PPID-based thread-safe observer reads & EE0 owner-verified RW channel writes.
    bool read8Ppid(uint16_t ppid, uint8_t reg, uint8_t *out) {
        return readBulk(ppid, reg, out, 1u);
    }

    bool readBulk(uint16_t ppid, uint8_t reg, uint8_t *buf, uint8_t len) {
        if (!buf || len == 0u || static_cast<uint32_t>(reg) + len > 0x100u) return false;
        if (!__atomic_load_n(&ready_, __ATOMIC_ACQUIRE) && !init()) return false;
        IOLockLock(lock_);
        const uint16_t apid = findApidLocked(ppid);
        if (apid == kInvalidApid) {
            IOLockUnlock(lock_);
            return false;
        }
        bool ok = true;
        uint8_t pos = 0;
        while (pos < len) {
            uint8_t chunk = static_cast<uint8_t>(len - pos);
            if (chunk > 8u) chunk = 8u;
            uint32_t d0 = 0, d1 = 0;
            if (!readChunkLocked(apid, static_cast<uint8_t>(reg + pos), chunk, &d0, &d1)) {
                ok = false;
                break;
            }
            for (uint8_t i = 0; i < chunk; ++i) {
                buf[pos + i] = static_cast<uint8_t>(((i < 4u ? d0 : d1) >> (8u * (i & 3u))) & 0xffu);
            }
            pos = static_cast<uint8_t>(pos + chunk);
        }
        IOLockUnlock(lock_);
        return ok;
    }

    bool write8(uint16_t ppid, uint8_t reg, uint8_t val) {
        return writeBulk(ppid, reg, &val, 1u);
    }

    bool updateBits8(uint16_t ppid, uint8_t reg, uint8_t mask, uint8_t val) {
        if (!__atomic_load_n(&ready_, __ATOMIC_ACQUIRE) && !init()) return false;
        IOLockLock(lock_);
        const uint16_t apid = findApidLocked(ppid);
        if (apid == kInvalidApid || !isApidOwnedLocked(apid)) {
            IOLockUnlock(lock_);
            return false;
        }
        volatile uint32_t *rwVa = getRwChannelLocked(apid);
        if (!rwVa) {
            IOLockUnlock(lock_);
            return false;
        }
        uint32_t d0 = 0, d1 = 0;
        if (!readChunkLocked(apid, reg, 1u, &d0, &d1)) {
            IOLockUnlock(lock_);
            return false;
        }
        const uint8_t cur = static_cast<uint8_t>(d0 & 0xffu);
        const uint8_t next = static_cast<uint8_t>((cur & ~mask) | (val & mask));
        const bool ok = writeChunkLocked(rwVa, reg, &next, 1u);
        IOLockUnlock(lock_);
        return ok;
    }

    bool writeBulk(uint16_t ppid, uint8_t reg, const uint8_t *buf, uint8_t len) {
        if (!buf || len == 0u || static_cast<uint32_t>(reg) + len > 0x100u) return false;
        if (!__atomic_load_n(&ready_, __ATOMIC_ACQUIRE) && !init()) return false;
        IOLockLock(lock_);
        const uint16_t apid = findApidLocked(ppid);
        if (apid == kInvalidApid || !isApidOwnedLocked(apid)) {
            IOLockUnlock(lock_);
            return false;
        }
        volatile uint32_t *rwVa = getRwChannelLocked(apid);
        if (!rwVa) {
            IOLockUnlock(lock_);
            return false;
        }
        bool ok = true;
        uint8_t pos = 0;
        while (pos < len) {
            uint8_t chunk = static_cast<uint8_t>(len - pos);
            if (chunk > 8u) chunk = 8u;
            if (!writeChunkLocked(rwVa, static_cast<uint8_t>(reg + pos), buf + pos, chunk)) {
                ok = false;
                break;
            }
            pos = static_cast<uint8_t>(pos + chunk);
        }
        IOLockUnlock(lock_);
        return ok;
    }

private:
    static constexpr uint32_t kCacheSize = 16u;

    struct PpidCacheEntry {
        uint16_t ppid;
        uint16_t apid;
        bool valid;
    };

    struct RwChanEntry {
        uint16_t apid;
        IOMemoryMap *map;
        volatile uint32_t *va;
    };

    IOLock *lock_ = nullptr;
    IOMemoryMap *coreMap_ = nullptr;
    IOMemoryMap *cnfgMap_ = nullptr;
    IOMemoryMap *obsMap_ = nullptr;
    volatile uint32_t *coreVa_ = nullptr;
    volatile uint32_t *cnfgVa_ = nullptr;
    volatile uint32_t *obsVa_ = nullptr;
    uint32_t apidCount_ = kMaxApid;
    bool ready_ = false;
    PpidCacheEntry ppidCache_[kCacheSize] = {};
    uint32_t ppidCacheCount_ = 0;
    RwChanEntry rwChans_[kCacheSize] = {};
    uint32_t rwChanCount_ = 0;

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

    bool isApidOwnedLocked(uint16_t apid) const {
        if (!cnfgVa_ || apid >= kMaxApid) return false;
        const uint32_t owner = rd32(cnfgVa_, kOwnerOff + 4u * static_cast<uint32_t>(apid)) & 0x7u;
        return owner == kEe;
    }

    uint16_t findApidLocked(uint16_t ppid) {
        const uint16_t key = static_cast<uint16_t>(ppid & 0xfffu);
        for (uint32_t i = 0; i < ppidCacheCount_; ++i) {
            if (ppidCache_[i].valid && ppidCache_[i].ppid == key) {
                return ppidCache_[i].apid;
            }
        }
        uint16_t found = kInvalidApid;
        for (uint32_t n = 0; n < apidCount_; ++n) {
            const uint32_t off = kApidMapOff + 4u * n;
            if (off >= kCoreSize) break;
            const uint32_t v = rd32(coreVa_, off);
            if (!v) continue;
            if (((v >> 8) & 0xfffu) == key) {
                const uint16_t cand = static_cast<uint16_t>(n);
                if (found == kInvalidApid || isApidOwnedLocked(cand)) {
                    found = cand;
                    if (isApidOwnedLocked(cand)) break;
                }
            }
        }
        if (found != kInvalidApid && ppidCacheCount_ < kCacheSize) {
            ppidCache_[ppidCacheCount_++] = {key, found, true};
        }
        return found;
    }

    volatile uint32_t *getRwChannelLocked(uint16_t apid) {
        for (uint32_t i = 0; i < rwChanCount_; ++i) {
            if (rwChans_[i].apid == apid) return rwChans_[i].va;
        }
        if (rwChanCount_ >= kCacheSize) return nullptr;
        IOMemoryMap *m = nullptr;
        volatile uint32_t *va = nullptr;
        if (!mapWindow(m, va, kChnlsBase + kChnlStride * static_cast<uint64_t>(apid), kChnlStride)) {
            return nullptr;
        }
        rwChans_[rwChanCount_++] = {apid, m, va};
        return va;
    }

    bool readChunkLocked(uint16_t apid, uint8_t reg, uint32_t bc, uint32_t *out0, uint32_t *out1) {
        if (bc < 1u || bc > 8u) return false;
        const uint32_t ch = 0x10000u * kEe + 0x80u * static_cast<uint32_t>(apid);
        const uint32_t cmd = (1u << 27) | (static_cast<uint32_t>(reg) << 4) | (bc - 1u);
        wr32(obsVa_, ch + 0x00u, cmd);
        for (unsigned t = 0; t < 2000u; ++t) {
            const uint32_t sts = rd32(obsVa_, ch + 0x08u);
            if (sts & 1u) {
                if (sts & 0xeu) return false;
                *out0 = rd32(obsVa_, ch + 0x18u);
                if (bc > 4u) *out1 = rd32(obsVa_, ch + 0x1cu);
                return true;
            }
            IODelay(1);
        }
        return false;
    }

    bool writeChunkLocked(volatile uint32_t *rwVa, uint8_t reg, const uint8_t *buf, uint32_t bc) {
        if (bc < 1u || bc > 8u) return false;
        uint32_t w0 = 0, w1 = 0;
        for (uint32_t i = 0; i < bc; ++i) {
            if (i < 4u) w0 |= static_cast<uint32_t>(buf[i]) << (8u * i);
            else w1 |= static_cast<uint32_t>(buf[i]) << (8u * (i - 4u));
        }
        wr32(rwVa, 0x10u, w0);
        if (bc > 4u) wr32(rwVa, 0x14u, w1);
        const uint32_t cmd = (0u << 27) | (static_cast<uint32_t>(reg) << 4) | (bc - 1u);
        wr32(rwVa, 0x00u, cmd);
        for (unsigned t = 0; t < 2000u; ++t) {
            const uint32_t sts = rd32(rwVa, 0x08u);
            if (sts & 1u) {
                return (sts & 0xeu) == 0u;
            }
            IODelay(1);
        }
        return false;
    }
};
