// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>
#include <kern/clock.h>

// One set in the final kernel link. No allocation, printing or sleeping in
// completion paths. Buckets are disjoint so a concurrent reset loses no sample.
namespace NabuPerf {
enum Metric { Drain, Rotate, FlushWait, CommitGap, InputGap, Read, Write, Other, Source, Count };
constexpr unsigned Bins = 7;
struct Counters {
    unsigned enabled;
    unsigned hist[Count][Bins];
    uint64_t lastCommit, firstTouch;
    unsigned drainTimeout, flushTimeout, ioError, rotateError, cacheMiss;
    int batteryCentiC = -32768; // No valid fuel-gauge sample yet.
};
extern Counters stats;

inline bool active() { return __atomic_load_n(&stats.enabled, __ATOMIC_RELAXED) != 0; }
inline void touch(uint64_t now) {
    uint64_t empty = 0;
    __atomic_compare_exchange_n(&stats.firstTouch, &empty, now, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
}
inline unsigned bin(uint64_t us) {
    return us <= 1000 ? 0 : us <= 8333 ? 1 : us <= 16667 ? 2 :
           us <= 33333 ? 3 : us <= 50000 ? 4 : us <= 100000 ? 5 : 6;
}
inline void record(Metric metric, uint64_t us) {
    __atomic_fetch_add(&stats.hist[metric][bin(us)], 1u, __ATOMIC_RELAXED);
}
inline void elapsed(Metric metric, uint64_t start, uint64_t end) {
    if (!start || start > end || !active()) return;
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(end - start, &ns);
    record(metric, ns / 1000);
}
inline void error(unsigned &counter) {
    if (active()) __atomic_fetch_add(&counter, 1u, __ATOMIC_RELAXED);
}
} // namespace NabuPerf
