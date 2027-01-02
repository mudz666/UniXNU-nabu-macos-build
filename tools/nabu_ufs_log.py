"""Read-only recovery export for the macOS nabu-ufs-log=1 writer."""
import argparse
import json
from pathlib import Path
import subprocess
from nabu_log_volume import BLOCK, FILE_BYTES, check_config, decode_container


def read_rec():
    def adb(*args):
        return subprocess.check_output(['adb', *args])
    if adb('get-state').strip() != b'recovery' or adb('shell', 'getprop ro.product.device').strip() != b'nabu':
        raise ValueError('Expected one nabu in recovery')
    device = '/dev/block/by-name/nabu_system'
    size = int(adb('shell', 'blockdev', '--getsize64', device))
    if size % BLOCK or size <= 1024**3:
        raise ValueError('Invalid partition geometry')
    offset = size // BLOCK - 8192
    return adb('exec-out', f'dd if={device} bs={BLOCK} skip={offset} count={FILE_BYTES // BLOCK} 2>/dev/null')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--container', type=Path, help='Read an offline NABULOG2 container instead of ADB')
    args = parser.parse_args()
    data = args.container.read_bytes() if args.container else read_rec()
    if len(data) != FILE_BYTES:
        raise SystemExit('Short log read')
    if not any(data):
        raise SystemExit('Reserved region is blank. No persistent snapshots.')
    if check_config(data[:BLOCK]) != b'nabu-system-v01\0':
        raise SystemExit('Unexpected allocation identity')
    payload, info = decode_container(data)
    info['identity_scope'] = 'UFS source and writer headers, not a full kernel hash'
    args.destination.mkdir(parents=True, exist_ok=False)
    for name, content in [('slots.bin', data), ('console.log', payload),
                          ('metadata.json', json.dumps(info, indent=2).encode())]:
        (args.destination / name).write_bytes(content)
    print('Verified sequence', info['sequence'], 'bytes', len(payload), 'lost', info['lost_bytes_exact'])


if __name__ == '__main__':
    main()
