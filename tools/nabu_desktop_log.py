"""Summarize one nabu macOS console capture without echoing raw log content."""
import argparse
import json
import re
from pathlib import Path

SAMPLE = re.compile(r'nabu-(desktop|heartbeat): (.+)')
FIELD = re.compile(r'\b([a-z_]+)=(\d+)\b')
REQUIRED = {'state', 'swaps', 'transfers', 'ws', 'ws_fence', 'issued', 'retired', 'epoch'}
LATENCY = re.compile(r'nabu-latency: tick=(\d+) (drain|rotate|flush|commit|input|read|write|other|source)=(\d+(?:,\d+){6})(?![\d,])')
LIMITS_US = (1000, 8333, 16667, 33333, 50000, 100000, None)


def latency_summary(bins):
    """Upper bounds, not interpolated timings. None means above 100 ms."""
    n = sum(bins)
    if not n:
        return {'samples': 0}

    def bound(percent):
        seen = 0
        for limit, count in zip(LIMITS_US, bins):
            seen += count
            if seen * 100 >= n * percent:
                return limit

    return dict(samples=n, p50_upper_us=bound(50), p95_upper_us=bound(95),
                over_50ms=sum(bins[-2:]), over_100ms=bins[-1])


def summarize(lines):
    counts = dict(samples=0, heartbeats=0, busy=0, faulted=0, timeouts=0,
                  ws_submissions_observed=0, ws_fence_observed_retired=0,
                  swaps_after_ws_retirement=0, gop_completed=0, gop_fallback=0)
    previous = pending = observed = None
    last_tick = 0
    has_diag = False
    max_hw = 0
    max_retired = 0
    first_poll = None
    last_diag = None
    tail_stalled = False
    prev_hb = None
    windows = {}
    last_ms = None
    for line in lines:
        if 'nabu-perf: ' in line:
            data = line.split('nabu-perf: ', 1)[1]
            fields = {k: int(v) for k, v in re.findall(r'\b([a-z_]+)=(-?\d+)(?=\s|$)', data)}
            if 'tick' in fields and 'ms' in fields:
                tick = fields.pop('tick')
                if windows and (tick <= max(windows) or fields['ms'] <= last_ms):
                    raise ValueError('Non-monotonic performance samples. Supply a single boot.')
                votes = re.search(r'\bvote_mhz=(\d+,\d+,\d+)\b', data)
                if votes:
                    fields['vote_mhz'] = list(map(int, votes[1].split(',')))
                if fields.get('battery_centi') == -32768:
                    fields['battery_centi'] = None
                last_ms = fields['ms']
                windows[tick] = dict(fields, latency={})
            continue
        if 'nabu-latency: ' in line:
            entry = LATENCY.search(line)
            if entry and int(entry[1]) in windows:
                window = windows[int(entry[1])]['latency']
                if entry[2] in window:
                    raise ValueError('Repeated latency histogram.')
                window[entry[2]] = latency_summary(list(map(int, entry[3].split(','))))
            else:
                counts['incomplete_latency_rows'] = counts.get('incomplete_latency_rows', 0) + 1
            continue
        if 'NativeAdrenoA6xx: watchdog timeout' in line:
            counts['timeouts'] += 1
        match = SAMPLE.search(line)
        if not match:
            continue
        sample = {key: int(value) for key, value in FIELD.findall(match[2])}
        if not REQUIRED <= sample.keys():
            continue
        if match[1] == 'heartbeat':
            if 'tick' not in sample:
                continue
            if sample['tick'] <= last_tick:
                raise ValueError('Repeated heartbeat sequence. Supply a single boot.')
            last_tick = sample['tick']
            counts['heartbeats'] += 1
            if prev_hb is not None:
                tail_stalled = (sample['swaps'] == prev_hb['swaps'] and
                                sample['ws'] == prev_hb['ws'] and
                                sample['issued'] == prev_hb['issued'])
            prev_hb = sample
        counts['samples'] += 1
        counts['gop_completed'] = max(counts['gop_completed'], sample.get('done', 0))
        counts['gop_fallback'] = max(counts['gop_fallback'], sample.get('fallback', 0))
        if {'hw', 'jobs', 'oldest', 'poll', 'irqs'} <= sample.keys():
            has_diag = True
            max_hw = max(max_hw, sample['hw'])
            max_retired = max(max_retired, sample['retired'])
            if first_poll is None:
                first_poll = sample['poll']
            last_diag = sample
        if sample['state'] == 1:
            counts['busy'] += 1
            continue
        if sample['state'] != 2:
            counts['faulted'] += int(sample['state'] == 3)
            previous = pending = observed = None
            continue
        if previous and (previous['epoch'] != sample['epoch'] or
                         previous['swaps'] > sample['swaps'] or previous['ws'] > sample['ws']):
            previous = pending = observed = None
        if observed is not None and sample['swaps'] > observed:
            counts['swaps_after_ws_retirement'] += 1
            observed = None
        counts['ws_submissions_observed'] = max(counts['ws_submissions_observed'], sample['ws'])
        # Compare a fixed target. The newest submission can stay ahead forever.
        if pending is None and sample['ws'] and (not previous or previous['ws'] < sample['ws']):
            pending = sample['ws_fence']
        if pending and (sample['retired'] - pending) % (1 << 32) < (1 << 31):
            counts['ws_fence_observed_retired'] += 1
            observed = sample['swaps']
            pending = None
        previous = sample
    if has_diag and last_diag is not None:
        issued = last_diag['issued']
        hw = last_diag['hw']
        retired = last_diag['retired']
        if tail_stalled and issued > 0:
            if hw < issued:
                diagnosis = 'hw_stall'
            elif retired < hw:
                diagnosis = 'sw_retire_lag'
            else:
                diagnosis = 'userland_or_compositor_idle'
        else:
            diagnosis = 'none'
        counts.update(
            max_hw_fence=max_hw,
            max_retired_fence=max_retired,
            last_issued_fence=issued,
            last_hw_fence=hw,
            last_retired_fence=retired,
            last_active_jobs=last_diag['jobs'],
            last_oldest_job=last_diag['oldest'],
            poll_ticks_delta=last_diag['poll'] - first_poll,
            stall_diagnosis=diagnosis,
        )
    if windows:
        counts['performance_windows'] = windows
    return counts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    args = parser.parse_args()
    with args.capture.open(encoding='utf-8', errors='replace') as capture:
        result = summarize(capture)
    print(json.dumps(result, indent=2))
    if not result['samples'] and not result.get('performance_windows'):
        raise SystemExit('No complete desktop samples. No inference about GPU usage is possible.')
    print('Temporal correlation only. Confirm actual composition with a render trace and visible window changes.')
