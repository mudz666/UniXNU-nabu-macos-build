"""Summarize one nabu macOS console capture without echoing raw log content."""
import argparse
import json
import re
from pathlib import Path

SAMPLE = re.compile(r'nabu-(desktop|heartbeat): (.+)')
FIELD = re.compile(r'\b([a-z_]+)=(\d+)\b')
REQUIRED = {'state', 'swaps', 'transfers', 'ws', 'ws_fence', 'issued', 'retired', 'epoch'}


def summarize(lines):
    counts = dict(samples=0, heartbeats=0, busy=0, faulted=0, timeouts=0,
                  ws_submissions_observed=0, ws_fence_observed_retired=0,
                  swaps_after_ws_retirement=0, gop_completed=0, gop_fallback=0)
    previous = pending = observed = None
    last_tick = 0
    for line in lines:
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
        counts['samples'] += 1
        counts['gop_completed'] = max(counts['gop_completed'], sample.get('done', 0))
        counts['gop_fallback'] = max(counts['gop_fallback'], sample.get('fallback', 0))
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
    return counts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    args = parser.parse_args()
    with args.capture.open(encoding='utf-8', errors='replace') as capture:
        result = summarize(capture)
    print(json.dumps(result, indent=2))
    if not result['samples']:
        raise SystemExit('No complete desktop samples. No inference about GPU usage is possible.')
    print('Temporal correlation only. Confirm actual composition with a render trace and visible window changes.')
