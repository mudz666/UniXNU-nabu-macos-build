#!/usr/bin/env python3
"""Build libNabuModem.a for Xiaomi Pad 5 (nabu) on macOS 27.3 (26C5035r, arm64e, 4K).

Compiles SM8150 MPSS PAS Stage 1 + WCN3990 Wi-Fi Stage 2 bring-up + Qualcomm IPC stack:
  - package/QcomMdt.c
  - package/QcomSmem.c
  - package/QcomSmp2p.c
  - package/QcomGlink.c
  - package/QcomQrtr.c
  - package/QcomRpmh.c
  - package/QcomQmp.c
  - package/NabuModemFw.c
  - package/NabuModemPas.cpp  (pure kernel thread, no IOKit C++ subclass / __mod_init_func)
  - package/NabuWifiWlfw.cpp  (WCN3990 Stage 2 QMI WLFW + SMMU + VRM + MMIO verify)
  - package/NabuWifiWmi.cpp   (WCN3990 Stage 3A CE + HTC + WMI-TLV + MAC + SSID scan)

Archives build/nabu-modem/libNabuModem.a.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys


C_SOURCES = (
    'QcomMdt.c',
    'QcomSmem.c',
    'QcomSmp2p.c',
    'QcomGlink.c',
    'QcomQrtr.c',
    'QcomRpmh.c',
    'QcomQmp.c',
)
BSD_C_SOURCES = (
    'NabuModemFw.c',
)
CPP_SOURCES = (
    'NabuModemPas.cpp',
    'NabuWifiWlfw.cpp',
    'NabuWifiWmi.cpp',
    'WifiNet.cpp',
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(cond, why):
    if not cond:
        raise SystemExit(f'nabu-macos27-modem: {why}')


def load_helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def has_mod_init(data):
    magic, cpu, _, _, count = struct.unpack_from('<5I', data)
    require(magic == 0xfeedfacf and cpu == 0x100000c, 'not an arm64/arm64e Mach-O object')
    offset = 32
    for _ in range(count):
        command, size = struct.unpack_from('<2I', data, offset)
        if command == 0x19:
            nsects = struct.unpack_from('<I', data, offset + 64)[0]
            for i in range(nsects):
                at = offset + 72 + 80 * i
                sec_name = data[at:at + 16].rstrip(b'\0').decode('ascii', 'replace')
                if sec_name == '__mod_init_func':
                    return True
        offset += size
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=Path.cwd())
    parser.add_argument('--device', type=Path)
    parser.add_argument('-j', '--jobs', type=int, default=8)
    args = parser.parse_args()

    tree = args.tree.resolve()
    device = (args.device or Path(os.environ.get('UNIXNU_DEVICE') or Path(__file__).resolve().parents[1])).resolve()
    sys.path.insert(0, str(tree / 'scripts'))

    target = load_helper('modem_target', tree / 'scripts/kernel_target.py')
    build = load_helper('modem_compile', tree / 'scripts/build-sheng-source-drivers.py')

    build_id = os.environ.get('UNIXNU_IPSW_BUILD') or '26C5035r'
    macos = os.environ.get('UNIXNU_XNU_TARGET') == 'macosx'
    require(target.ARCH == 'arm64e' and macos and build_id == '26C5035r',
            f'Unsupported target: ARCH={target.ARCH} BUILD={build_id} MACOS={macos}')

    out = tree / 'build/nabu-modem'
    out.mkdir(parents=True, exist_ok=True)
    pkg = device / 'package'

    obj_base = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp_rec = json.loads((obj_base / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    c_rec = json.loads((obj_base / 'osfmk/DEVELOPMENT/startup.o.json').read_text().strip().rstrip(','))
    bsd_rec = json.loads((obj_base / 'bsd/DEVELOPMENT/kern_exec.o.json').read_text().strip().rstrip(','))

    # 1 & 2. Compile C and C++ translation units in parallel
    c_flags = ['-DXNU_TARGET_OS_OSX=1', '-Wno-missing-prototypes', '-Wno-unused-function']
    cpp_flags = ['-DXNU_TARGET_OS_OSX=1', '-Wno-missing-designated-field-initializers']

    tasks = (
        [(n, c_rec, c_flags, False) for n in C_SOURCES]
        + [(n, bsd_rec, c_flags, False) for n in BSD_C_SOURCES]
        + [(n, cpp_rec, cpp_flags, True) for n in CPP_SOURCES]
    )

    def compile_one(item):
        name, rec, flags, is_cpp = item
        src = pkg / name
        require(src.is_file(), f'Missing {src}')
        obj = out / (src.stem + '.o')
        cmd = build.compile_command(rec, src, obj, ['-I', str(pkg)], flags)
        res = subprocess.run(cmd, cwd=rec['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / (src.stem + '.log')).write_text(res.stdout, encoding='utf-8')
        if res.returncode:
            raise SystemExit(f'{name} failed:\n' + res.stdout[-6000:])
        raw = obj.read_bytes()
        target.check_object(raw, name)
        if is_cpp:
            require(not has_mod_init(raw), f'{obj.name} unexpectedly contains __DATA,__mod_init_func')
        return obj

    workers = max(1, min(args.jobs, len(tasks)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        objs = list(pool.map(compile_one, tasks))

    # 3. Archive libNabuModem.a
    archive = out / 'libNabuModem.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *(str(o) for o in objs)], check=True)

    report = {
        'build_id': build_id,
        'arch': target.ARCH,
        'objects': [o.name for o in objs],
        'archive': str(archive),
        'archive_bytes': archive.stat().st_size,
        'archive_sha256': sha(archive.read_bytes()),
    }
    (out / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'nabu-macos27-modem: built {archive} ({archive.stat().st_size} bytes, {len(objs)} objects)', flush=True)


if __name__ == '__main__':
    main()
