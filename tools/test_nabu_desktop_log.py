# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host unit tests for tools/nabu_desktop_log.py."""
from pathlib import Path
import sys
import unittest

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import nabu_desktop_log as desktop_log  # noqa: E402


class NabuDesktopLogTest(unittest.TestCase):
    def test_latency_bounds_and_missing_temperature(self):
        result = desktop_log.summarize([
            "nabu-perf: tick=1 ms=5002 vote_mhz=100,200,300 battery_centi=-32768 misses=3",
            "nabu-latency: tick=1 rotate=0,10,8,0,0,1,1",
            "nabu-latency: tick=1 read=0,0,0,0,0,0,1",
            "nabu-latency: tick=2 input=1,2",
        ])
        w = result['performance_windows'][1]
        self.assertEqual(w['vote_mhz'], [100, 200, 300])
        self.assertIsNone(w['battery_centi'])
        self.assertEqual(w['latency']['rotate'], dict(samples=20, p50_upper_us=8333,
                         p95_upper_us=100000, over_50ms=2, over_100ms=1))
        self.assertIsNone(w['latency']['read']['p95_upper_us'])
        self.assertEqual(result['incomplete_latency_rows'], 1)

    def test_multiple_perf_boots_rejected(self):
        with self.assertRaises(ValueError):
            desktop_log.summarize(["nabu-perf: tick=1 ms=5000"] * 2)

    def test_legacy_rec001_backwards_compatible(self):
        capture = TOOLS.parent / "out/rec-001/console.log"
        if not capture.is_file():
            self.skipTest("rec-001 console.log not present")
        with capture.open(encoding="utf-8", errors="replace") as f:
            result = desktop_log.summarize(f)
        self.assertEqual(result["samples"], 99)
        self.assertEqual(result["heartbeats"], 90)
        self.assertEqual(result["ws_submissions_observed"], 210)
        self.assertEqual(result["ws_fence_observed_retired"], 4)
        self.assertEqual(result["swaps_after_ws_retirement"], 4)
        self.assertNotIn("stall_diagnosis", result)

    def test_diag_healthy_progress(self):
        lines = [
            "nabu-heartbeat: tick=1 swaps=10 validated=10 rejected=0 transfers=10 state=2 ws=12 ws_fence=15 issued=15 retired=15 epoch=0 hw=15 jobs=0 oldest=0 sched=0 rptr=100 wptr=100 poll=50 irqs=15",
            "nabu-heartbeat: tick=2 swaps=20 validated=20 rejected=0 transfers=20 state=2 ws=24 ws_fence=30 issued=30 retired=30 epoch=0 hw=30 jobs=0 oldest=0 sched=0 rptr=200 wptr=200 poll=550 irqs=30",
        ]
        result = desktop_log.summarize(lines)
        self.assertEqual(result["max_hw_fence"], 30)
        self.assertEqual(result["max_retired_fence"], 30)
        self.assertEqual(result["last_issued_fence"], 30)
        self.assertEqual(result["last_hw_fence"], 30)
        self.assertEqual(result["last_retired_fence"], 30)
        self.assertEqual(result["poll_ticks_delta"], 500)
        self.assertEqual(result["stall_diagnosis"], "none")

    def test_diag_hw_stall(self):
        lines = [
            "nabu-heartbeat: tick=1 swaps=100 validated=100 rejected=0 transfers=100 state=2 ws=110 ws_fence=120 issued=120 retired=100 epoch=0 hw=100 jobs=2 oldest=101 sched=2 rptr=100 wptr=160 poll=100 irqs=100",
            "nabu-heartbeat: tick=2 swaps=100 validated=100 rejected=0 transfers=100 state=2 ws=110 ws_fence=120 issued=120 retired=100 epoch=0 hw=100 jobs=2 oldest=101 sched=2 rptr=100 wptr=160 poll=600 irqs=100",
        ]
        result = desktop_log.summarize(lines)
        self.assertEqual(result["last_active_jobs"], 2)
        self.assertEqual(result["last_oldest_job"], 101)
        self.assertEqual(result["stall_diagnosis"], "hw_stall")

    def test_diag_sw_retire_lag(self):
        lines = [
            "nabu-heartbeat: tick=1 swaps=201 validated=201 rejected=0 transfers=201 state=2 ws=210 ws_fence=256 issued=256 retired=186 epoch=0 hw=256 jobs=5 oldest=187 sched=5 rptr=300 wptr=300 poll=100 irqs=186",
            "nabu-heartbeat: tick=2 swaps=201 validated=201 rejected=0 transfers=201 state=2 ws=210 ws_fence=256 issued=256 retired=186 epoch=0 hw=256 jobs=5 oldest=187 sched=5 rptr=300 wptr=300 poll=600 irqs=186",
        ]
        result = desktop_log.summarize(lines)
        self.assertEqual(result["stall_diagnosis"], "sw_retire_lag")

    def test_diag_userland_idle(self):
        lines = [
            "nabu-heartbeat: tick=1 swaps=201 validated=201 rejected=0 transfers=201 state=2 ws=210 ws_fence=256 issued=256 retired=256 epoch=0 hw=256 jobs=0 oldest=0 sched=0 rptr=300 wptr=300 poll=100 irqs=256",
            "nabu-heartbeat: tick=2 swaps=201 validated=201 rejected=0 transfers=201 state=2 ws=210 ws_fence=256 issued=256 retired=256 epoch=0 hw=256 jobs=0 oldest=0 sched=0 rptr=300 wptr=300 poll=600 irqs=256",
        ]
        result = desktop_log.summarize(lines)
        self.assertEqual(result["stall_diagnosis"], "userland_or_compositor_idle")


if __name__ == "__main__":
    unittest.main()
