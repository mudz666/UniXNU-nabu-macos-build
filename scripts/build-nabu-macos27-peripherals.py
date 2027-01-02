#!/usr/bin/env python3
"""Build libNabuPeripherals.a for Xiaomi Pad 5 (nabu) on macOS 27.3 (26C5035r, arm64e, 4K).

Compiles:
  - package/GeniI2c.c            (GENI I2C FIFO core)
  - package/NabuPower.c          (SM8150 SMC PSCI PE_halt_restart shutdown/reboot)
  - package/NabuFastCharge.cpp   (PM8150B USB-PD/PPS + LN8000 33W fast charge)
  - package/NabuBacklight.cpp    (KTZ8866 @ 0x11 on GENI I2C0 -> AppleARMBacklight)
  - package/NabuBattery.cpp      (PM8150B FG Gen4 + SMB5 -> IOPMPowerSource)
  - package/NabuButtons.cpp      (PM8150 PON + GPIO6 -> IOHIDDevice Consumer Control)
  - package/NabuDpu5Probe.cpp    (read-only SM8150 DPU 5.0 + apps_smmu probe)

Validates NabuButtonsHid vtable slot-for-slot and PAC diversity against
scripts/hid-device-26C5035r.json, defers __DATA,__mod_init_func on all three C++
drivers so OSMetaClass registration runs cleanly inside preModLoad/postModLoad,
and archives build/nabu-peripherals/libNabuPeripherals.a.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(cond, why):
    if not cond:
        raise SystemExit(f'nabu-macos27-peripherals: {why}')


def load_helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def find_objcopy():
    extra = []
    tc = os.environ.get('UNIXNU_TOOLCHAIN')
    if tc:
        extra.append(str(Path(tc) / 'llvm/bin'))
    extra += ['/opt/homebrew/opt/llvm/bin', '/opt/homebrew/opt/lld/bin',
              '/usr/local/opt/llvm/bin', '/usr/local/opt/lld/bin']
    return shutil.which('llvm-objcopy', path=os.pathsep.join(extra)) or shutil.which('llvm-objcopy')


def macho(data):
    magic, cpu, _, _, count = struct.unpack_from('<5I', data)
    require(magic == 0xfeedfacf and cpu == 0x100000c, 'not an arm64/arm64e Mach-O object')
    commands, segments, offset = [], [], 32
    for _ in range(count):
        command, size = struct.unpack_from('<2I', data, offset)
        commands.append((command, offset, size))
        if command == 0x19:
            nsects = struct.unpack_from('<I', data, offset + 64)[0]
            sections = []
            for i in range(nsects):
                at = offset + 72 + 80 * i
                va, length, fileoff = struct.unpack_from('<QQI', data, at + 32)
                sections.append({
                    'name': data[at:at + 16].rstrip(b'\0').decode(),
                    'va': va, 'size': length, 'fileoff': fileoff, 'command_offset': at,
                })
            segments.append({'sections': sections})
        offset += size
    return {'commands': commands, 'segments': segments}


def object_symbols(data):
    commands = macho(data)['commands']
    st = next(p for c, p, _ in commands if c == 2)
    sy, count, strings, _ = struct.unpack_from('<4I', data, st + 8)
    found = []
    for i in range(count):
        ix, kind, _, _, va = struct.unpack_from('<IBBHQ', data, sy + i * 16)
        found.append((data[strings + ix:data.index(b'\0', strings + ix)].decode(), va, kind))
    return found


def object_text(data):
    for seg in macho(data)['segments']:
        for sec in seg['sections']:
            if sec['name'] == '__text':
                return data[sec['fileoff']:sec['fileoff'] + sec['size']]
    raise SystemExit('Object has no __text section')


def object_vtable(data, found, name, count):
    va = next(v for n, v, _ in found if n == name)
    entries = {}
    for seg in macho(data)['segments']:
        for sec in seg['sections']:
            if sec['va'] <= va < sec['va'] + sec['size']:
                ro, rc = struct.unpack_from('<2I', data, sec['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', data, ro + i * 8)
                    if (bits >> 27) & 1 and ((bits >> 25) & 3) == 3 and (bits >> 28) == 11:
                        entries[sec['va'] + offset] = (
                            found[bits & 0xffffff][0],
                            struct.unpack_from('<Q', data, sec['fileoff'] + offset)[0],
                        )
    return [entries.get(va + 16 + i * 8) for i in range(count)]


def defer_mod_init(command, cwd, source_name, obj_path, late_path, objcopy):
    init_sym = f'__GLOBAL__sub_I_{source_name}'
    if objcopy:
        subprocess.run([
            objcopy, '--remove-section=__DATA,__mod_init_func',
            f'--globalize-symbol={init_sym}', str(obj_path), str(late_path),
        ], check=True)
        require(object_text(obj_path.read_bytes()) == object_text(late_path.read_bytes()),
                f'{source_name}: deferred object changed __text')
        return late_path

    asm = obj_path.with_suffix('.s')
    asm_cmd = []
    i = 0
    while i < len(command):
        if command[i] == '-c':
            asm_cmd.append('-S')
        elif command[i] == '-o':
            asm_cmd.extend(['-o', str(asm)])
            i += 1
        else:
            asm_cmd.append(command[i])
        i += 1
    res = subprocess.run(asm_cmd, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if res.returncode:
        raise SystemExit(f'{source_name} (-S) failed:\n' + res.stdout[-6000:])
    label_re = re.compile(rf'^"?{re.escape(init_sym)}"?:(?:\s|$|;)')
    out_lines = []
    skip_mod_init = False
    globalized = False
    stripped = False
    for line in asm.read_text(encoding='utf-8').splitlines():
        s = line.strip()
        if s.startswith('.section') and '__mod_init_func' in s:
            skip_mod_init = True
            stripped = True
            continue
        if skip_mod_init:
            if s.startswith(('.section', '.subsections_via_symbols', '.text', '.data', '.const')):
                skip_mod_init = False
            else:
                continue
        if not globalized and label_re.match(s):
            out_lines.append(f'\t.globl\t{init_sym}')
            globalized = True
        out_lines.append(line)
    require(globalized and stripped, f'{asm}: failed to strip __mod_init_func or globalize {init_sym}')
    asm.write_text('\n'.join(out_lines) + '\n', encoding='utf-8')
    as_cmd = [command[0]]
    for i, tok in enumerate(command[1:], 1):
        if tok in ('-target', '-arch', '-isysroot'):
            as_cmd.extend([tok, command[i + 1]])
        elif tok.startswith(('-miphoneos-version-min=', '-mmacosx-version-min=', '-march=')):
            as_cmd.append(tok)
    as_cmd.extend(['-c', str(asm), '-o', str(late_path)])
    res2 = subprocess.run(as_cmd, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if res2.returncode:
        raise SystemExit(res2.stdout[-4000:])
    return late_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=Path.cwd())
    parser.add_argument('--device', type=Path)
    args = parser.parse_args()

    tree = args.tree.resolve()
    device = (args.device or Path(os.environ.get('UNIXNU_DEVICE') or Path(__file__).resolve().parents[1])).resolve()
    sys.path.insert(0, str(tree / 'scripts'))

    target = load_helper('periph_target', tree / 'scripts/kernel_target.py')
    build = load_helper('periph_compile', tree / 'scripts/build-sheng-source-drivers.py')

    build_id = os.environ.get('UNIXNU_IPSW_BUILD') or '26C5035r'
    macos = os.environ.get('UNIXNU_XNU_TARGET') == 'macosx'
    require(target.ARCH == 'arm64e' and macos and build_id == '26C5035r',
            f'Unsupported target: ARCH={target.ARCH} BUILD={build_id} MACOS={macos}')

    out = tree / 'build/nabu-peripherals'
    out.mkdir(parents=True, exist_ok=True)
    pkg = device / 'package'

    obj_base = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp_rec = json.loads((obj_base / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    c_rec = json.loads((obj_base / 'osfmk/DEVELOPMENT/startup.o.json').read_text().strip().rstrip(','))
    objcopy = find_objcopy()

    # 1. GeniI2c.c
    geni_src = pkg / 'GeniI2c.c'
    require(geni_src.is_file(), f'Missing {geni_src}')
    geni_obj = out / 'GeniI2c.o'
    geni_cmd = build.compile_command(c_rec, geni_src, geni_obj, ['-I', str(pkg)], [])
    res = subprocess.run(geni_cmd, cwd=c_rec['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / 'GeniI2c.log').write_text(res.stdout, encoding='utf-8')
    if res.returncode:
        raise SystemExit('GeniI2c.c failed:\n' + res.stdout[-6000:])
    target.check_object(geni_obj.read_bytes(), 'GeniI2c.c')

    # 1b. NabuPower.c (SM8150 SMC PSCI PE_halt_restart)
    pwr_src = pkg / 'NabuPower.c'
    require(pwr_src.is_file(), f'Missing {pwr_src}')
    pwr_obj = out / 'NabuPower.o'
    pwr_cmd = build.compile_command(c_rec, pwr_src, pwr_obj, ['-I', str(pkg)], ['-DXNU_TARGET_OS_OSX=1'])
    res_pwr = subprocess.run(pwr_cmd, cwd=c_rec['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / 'NabuPower.log').write_text(res_pwr.stdout, encoding='utf-8')
    if res_pwr.returncode:
        raise SystemExit('NabuPower.c failed:\n' + res_pwr.stdout[-6000:])
    target.check_object(pwr_obj.read_bytes(), 'NabuPower.c')

    # 2. NabuFastCharge.cpp (pure C++ helper, no OSMetaClass / __mod_init_func)
    common_flags = ['-DXNU_TARGET_OS_OSX=1', '-Wno-missing-designated-field-initializers']
    late_objs = [geni_obj, pwr_obj]
    fc_src = pkg / 'NabuFastCharge.cpp'
    require(fc_src.is_file(), f'Missing {fc_src}')
    fc_obj = out / 'NabuFastCharge.o'
    fc_cmd = build.compile_command(cpp_rec, fc_src, fc_obj, ['-I', str(pkg)], common_flags)
    r = subprocess.run(fc_cmd, cwd=cpp_rec['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / 'NabuFastCharge.log').write_text(r.stdout, encoding='utf-8')
    if r.returncode:
        raise SystemExit('NabuFastCharge.cpp failed:\n' + r.stdout[-6000:])
    target.check_object(fc_obj.read_bytes(), 'NabuFastCharge.cpp')
    late_objs.append(fc_obj)

    # 3. NabuBacklight.cpp & NabuBattery.cpp
    for stem in ('NabuBacklight', 'NabuBattery'):
        src = pkg / f'{stem}.cpp'
        require(src.is_file(), f'Missing {src}')
        obj = out / f'{stem}.o'
        cmd = build.compile_command(cpp_rec, src, obj, ['-I', str(pkg)], common_flags)
        r = subprocess.run(cmd, cwd=cpp_rec['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / f'{stem}.log').write_text(r.stdout, encoding='utf-8')
        if r.returncode:
            raise SystemExit(f'{stem}.cpp failed:\n' + r.stdout[-6000:])
        target.check_object(obj.read_bytes(), f'{stem}.cpp')
        late = defer_mod_init(cmd, cpp_rec['directory'], f'{stem}.cpp', obj, out / f'{stem}.late.o', objcopy)
        target.check_object(late.read_bytes(), f'{stem}.late.o')
        late_objs.append(late)

    # 3. NabuButtons.cpp (IOHIDDevice subclass validated against hid-device-26C5035r.json)
    hid_abi_path = Path(__file__).resolve().with_name(f'hid-device-{build_id}.json')
    require(hid_abi_path.is_file(), f'Missing HID ABI fixture: {hid_abi_path}')
    hid_abi = json.loads(hid_abi_path.read_text(encoding='utf-8'))
    hid_slots = [(int(t, 16), int(d, 16)) for t, d in hid_abi['slots']]

    hid_refer = (tree / 'refer/IOHIDFamily').resolve()
    require((hid_refer / 'IOHIDFamily/IOHIDDevice.h').is_file(), f'IOHIDFamily headers missing at {hid_refer}')
    hid_inc = out / 'hid-include'
    for src_dir, rel in ((hid_refer / 'IOHIDFamily', 'IOKit/hid'),
                         (hid_refer / 'IOHIDSystem/IOKit/hidsystem', 'IOKit/hidsystem')):
        dst_dir = hid_inc / rel
        dst_dir.mkdir(parents=True, exist_ok=True)
        for p in sorted(src_dir.glob('*.h')):
            shutil.copyfile(p, dst_dir / p.name)
    macsdk = subprocess.check_output(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip()
    sdk_kernel = f'{macsdk}/System/Library/Frameworks/Kernel.framework/Versions/A/Headers'

    btn_src = pkg / 'NabuButtons.cpp'
    require(btn_src.is_file(), f'Missing {btn_src}')
    btn_obj = out / 'NabuButtons.o'
    btn_cmd = build.compile_command(
        cpp_rec, btn_src, btn_obj,
        ['-I', str(pkg), '-I', str(hid_inc), '-idirafter', sdk_kernel],
        common_flags,
    )
    r = subprocess.run(btn_cmd, cwd=cpp_rec['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / 'NabuButtons.log').write_text(r.stdout, encoding='utf-8')
    if r.returncode:
        raise SystemExit('NabuButtons.cpp failed:\n' + r.stdout[-6000:])
    btn_raw = btn_obj.read_bytes()
    target.check_object(btn_raw, 'NabuButtons.cpp')

    # Validate NabuButtonsHid vtable slot-for-slot and PAC diversity against 26C5035r IOHIDDevice.
    btn_found = object_symbols(btn_raw)
    btn_vt = '__ZTV14NabuButtonsHid'
    btn_entries = object_vtable(btn_raw, btn_found, btn_vt, len(hid_slots))
    require(all(btn_entries), f'{btn_vt}: expected at least {len(hid_slots)} IOHIDDevice entries')
    for idx, (name, word) in enumerate(btn_entries):
        require((word >> 63) and ((word >> 48) & 1) and (((word >> 49) & 3) == 0) and
                (((word >> 32) & 0xffff) == hid_slots[idx][1]),
                f'{btn_vt} slot {idx} ({name}) diversity mismatch (expected {hid_slots[idx][1]:#x})')

    btn_late = defer_mod_init(btn_cmd, cpp_rec['directory'], 'NabuButtons.cpp', btn_obj, out / 'NabuButtons.late.o', objcopy)
    target.check_object(btn_late.read_bytes(), 'NabuButtons.late.o')
    late_objs.append(btn_late)

    # 3b. NabuDpu5Probe.cpp (read-only probe: no OSMetaClass, no global constructors)
    dpu_src = pkg / 'NabuDpu5Probe.cpp'
    require(dpu_src.is_file(), f'Missing {dpu_src}')
    dpu_obj = out / 'NabuDpu5Probe.o'
    dpu_cmd = build.compile_command(cpp_rec, dpu_src, dpu_obj, ['-I', str(pkg)], common_flags)
    r = subprocess.run(dpu_cmd, cwd=cpp_rec['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / 'NabuDpu5Probe.log').write_text(r.stdout, encoding='utf-8')
    if r.returncode:
        raise SystemExit('NabuDpu5Probe.cpp failed:\n' + r.stdout[-6000:])
    target.check_object(dpu_obj.read_bytes(), 'NabuDpu5Probe.cpp')
    late_objs.append(dpu_obj)

    # 4. Archive libNabuPeripherals.a
    archive = out / 'libNabuPeripherals.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *(str(o) for o in late_objs)], check=True)

    report = {
        'build_id': build_id,
        'arch': target.ARCH,
        'objects': [o.name for o in late_objs],
        'buttons_vtable': btn_vt,
        'buttons_vtable_slots': len(hid_slots),
        'objcopy': objcopy or 'asm-fallback',
        'archive': str(archive),
        'archive_bytes': archive.stat().st_size,
        'archive_sha256': sha(archive.read_bytes()),
    }
    (out / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'nabu-macos27-peripherals: built {archive} ({archive.stat().st_size} bytes, '
          f'{len(late_objs)} objects, {btn_vt} matches all {len(hid_slots)} IOHIDDevice diversities)', flush=True)


if __name__ == '__main__':
    main()
