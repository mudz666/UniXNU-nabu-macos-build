#!/usr/bin/env python3
"""Build the Adreno 640 KMD archive (libNabuAdreno.a) for Xiaomi Pad 5 (nabu) on macOS 27.3 (26C5035r, arm64e, 4K).

Generates embedded-a640-firmware.c from .cache/firmware/{a640_gmu.bin,a630_sqe.fw,a640_zap.mdt,a640_zap.b02},
compiles all A640 + gpu/nabu + gpu/upstream/{Adreno6xx,ArmSmmu4K,AdrenoPM4} + METAL_CPP translation units
with the XNU kernel compile flags (-DNABU_GPU_METAL=1 -DNABU_MACOS27_EMBEDDED_FW=1 -DXNU_TARGET_OS_OSX=1),
defers __DATA,__mod_init_func on NativeAdrenoPublish.o and NativeAdrenoAccelerator.o, emits 26C5035r arm64e
fileset bti c + branch stubs for IOGraphicsFamily's IOAccelerator base class, and archives
build/nabu-adreno/libNabuAdreno.a.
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

CPP = (
    'NativeAdrenoMemory', 'NativeAdrenoVm', 'NativeAdrenoCpu', 'NativeAdrenoKernelTime',
    'NativeAdrenoRing', 'NativeAdrenoCpInit', 'NativeAdrenoIrq', 'NativeAdrenoSmmuMemory',
    'NativeAdrenoSmmuContext', 'NativeAdrenoGmuMemory', 'NativeAdrenoGmuContext',
    'NativeAdrenoGpuContext', 'NativeAdrenoA6xxPower', 'NativeAdrenoA6xxGmu',
    'NativeAdrenoA6xxHwInit', 'NativeAdrenoA6xxSmmu', 'NativeAdrenoA6xxZap',
    'NativeAdrenoService', 'NativeAdrenoSha256', 'NativeAdrenoGpuProfile', 'NabuGpuResources',
    'NabuGpuRotateBlit',
)
METAL_CPP = (
    'NativeAdrenoSubmit', 'NativeAdrenoTimer', 'NativeAdrenoUserClient', 'NativeAdrenoClient',
    'NativeAdrenoPublish', 'NativeAdrenoAccelerator', 'NativeAdrenoScheduler',
)
LATE_CPP = {'NativeAdrenoPublish', 'NativeAdrenoAccelerator'}
SAFE_SUFFIXES = {'.cpp', '.c', '.h', '.json'}
FIRMWARE_BLOBS = (
    ('a640_gmu.bin', 'nabu_a640_gmu_fw'),
    ('a630_sqe.fw', 'nabu_a630_sqe_fw'),
    ('a640_zap.mdt', 'nabu_a640_zap_mdt'),
    ('a640_zap.b02', 'nabu_a640_zap_b02'),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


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


def macho_sections_and_symbols(data):
    magic, cpu, _, _, ncmds = struct.unpack_from('<5I', data)
    if magic != 0xfeedfacf or cpu != 0x100000c:
        raise SystemExit('Not an ARM64/ARM64e Mach-O object')
    offset = 32
    text_bytes = None
    symbols = []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<2I', data, offset)
        if cmd == 0x19:
            nsects = struct.unpack_from('<I', data, offset + 64)[0]
            for i in range(nsects):
                sec = offset + 72 + 80 * i
                name = data[sec:sec + 16].rstrip(b'\0').decode()
                if name == '__text':
                    sec_size = struct.unpack_from('<Q', data, sec + 40)[0]
                    sec_off = struct.unpack_from('<I', data, sec + 48)[0]
                    text_bytes = data[sec_off:sec_off + sec_size]
        elif cmd == 2:  # LC_SYMTAB
            symoff, nsyms, stroff, _ = struct.unpack_from('<4I', data, offset + 8)
            for i in range(nsyms):
                ix, kind, _, _, va = struct.unpack_from('<IBBHQ', data, symoff + i * 16)
                end = data.index(b'\0', stroff + ix)
                symbols.append((data[stroff + ix:end].decode(), va, kind))
        offset += size
    if text_bytes is None:
        raise SystemExit('Object has no __text section')
    return text_bytes, symbols


def compile_late_object(command, cwd, source, obj_path, late_path, objcopy):
    """Strip __DATA,__mod_init_func and globalize __GLOBAL__sub_I_<source.name>."""
    init_sym = f'__GLOBAL__sub_I_{source.name}'
    if objcopy:
        res = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        obj_path.with_suffix('.log').write_text(res.stdout, encoding='utf-8')
        if res.returncode:
            raise SystemExit(f'{source.name} failed:\n' + res.stdout[-6000:])
        subprocess.run([objcopy, '--remove-section=__DATA,__mod_init_func',
                        f'--globalize-symbol={init_sym}', str(obj_path), str(late_path)], check=True)
        plain_text, _ = macho_sections_and_symbols(obj_path.read_bytes())
        late_text, _ = macho_sections_and_symbols(late_path.read_bytes())
        if plain_text != late_text:
            raise SystemExit(f'{source.name}: deferred object changed __text')
        return late_path

    # Assembly fallback when llvm-objcopy is absent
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
    obj_path.with_suffix('.log').write_text(res.stdout, encoding='utf-8')
    if res.returncode:
        raise SystemExit(f'{source.name} (-S) failed:\n' + res.stdout[-6000:])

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
    if not globalized or not stripped:
        raise SystemExit(f'{asm}: failed to strip __mod_init_func or globalize {init_sym}')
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


def generate_embedded_firmware(fw_dir, out_c):
    lines = [
        '/* Auto-generated by build-nabu-macos27-adreno.py from .cache/firmware/ */',
        '#include <stddef.h>',
        '#include <stdint.h>',
        '',
    ]
    meta = {}
    for filename, symbol in FIRMWARE_BLOBS:
        path = fw_dir / filename
        if not path.is_file():
            raise SystemExit(f'Missing A640 firmware blob: {path}')
        blob = path.read_bytes()
        if not blob:
            raise SystemExit(f'Empty A640 firmware blob: {path}')
        digest = sha(blob)
        meta[filename] = {'symbol': symbol, 'bytes': len(blob), 'sha256': digest}
        lines.append(f'/* {filename}: {len(blob)} bytes, sha256={digest} */')
        lines.append(f'const uint8_t {symbol}[{len(blob)}] = {{')
        for off in range(0, len(blob), 16):
            chunk = ','.join(f'0x{b:02x}' for b in blob[off:off + 16])
            lines.append(f'  {chunk},')
        lines.append('};')
        lines.append(f'const size_t {symbol}_size = sizeof({symbol});')
        lines.append('')
    out_c.write_text('\n'.join(lines), encoding='utf-8')
    return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=Path.cwd())
    parser.add_argument('--device', type=Path)
    args = parser.parse_args()

    tree = args.tree.resolve()
    device = (args.device or Path(os.environ['UNIXNU_DEVICE'])).resolve()
    sys.path.insert(0, str(tree / 'scripts'))

    target = load_helper('adreno_target', tree / 'scripts/kernel_target.py')
    build = load_helper('adreno_compile', tree / 'scripts/build-sheng-source-drivers.py')

    build_id = os.environ.get('UNIXNU_IPSW_BUILD') or '26C5035r'
    macos = os.environ.get('UNIXNU_XNU_TARGET') == 'macosx'
    if target.ARCH != 'arm64e' or not macos or build_id != '26C5035r':
        raise SystemExit(f'Unsupported target: ARCH={target.ARCH} BUILD={build_id} MACOS={macos}')

    abi_path = tree / f'scripts/data/ioaccelerator-base-abi-{build_id}.json'
    if not abi_path.is_file():
        raise SystemExit(f'Missing audited IOAccelerator ABI file: {abi_path}')
    plan = json.loads(abi_path.read_text(encoding='utf-8'))
    if (plan.get('base_class') != 'IOAccelerator' or plan.get('operational_overrides') or
            plan.get('instance_bytes') != 136 or plan.get('virtual_entries') != 272):
        raise SystemExit(f'Unexpected IOAccelerator ABI shape in {abi_path}')

    out = tree / 'build/nabu-adreno'
    staged = out / 'source'
    shutil.rmtree(staged, ignore_errors=True)
    staged.mkdir(parents=True, exist_ok=True)

    # Merge sources in overlay order: upstream first, then a640 and nabu overrides.
    source_hashes = {}
    for directory in ('upstream/Adreno6xx', 'upstream/ArmSmmu4K', 'upstream/AdrenoPM4', 'a640', 'nabu'):
        src_dir = device / 'gpu' / directory
        for path in sorted(src_dir.iterdir()):
            if path.is_file() and path.suffix in SAFE_SUFFIXES:
                shutil.copyfile(path, staged / path.name)
                source_hashes[path.relative_to(device).as_posix()] = sha(path.read_bytes())

    perf = device / 'package/NabuPerf.h'
    shutil.copyfile(perf, staged / perf.name)
    source_hashes['package/NabuPerf.h'] = sha(perf.read_bytes())
    fw_c = staged / 'embedded-a640-firmware.c'
    fw_meta = generate_embedded_firmware(device / '.cache/firmware', fw_c)
    source_id = sha(json.dumps({'sources': source_hashes, 'firmware': fw_meta},
                               sort_keys=True, separators=(',', ':')).encode())
    (staged / 'NabuGpuBuild.h').write_text(f'#define NABU_GPU_SOURCE_ID "{source_id}"\n', encoding='utf-8')

    obj_base = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp_rec = json.loads((obj_base / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    c_rec = json.loads((obj_base / 'osfmk/DEVELOPMENT/startup.o.json').read_text().strip().rstrip(','))

    includes = ['-I', str(staged), '-I', str(tree / '.cache/xnu-work/osfmk')]
    common_flags = [
        '-DNABU_GPU_METAL=1',
        '-DNABU_MACOS27_EMBEDDED_FW=1',
        '-DXNU_TARGET_OS_OSX=1',
        '-Wno-unused-parameter',
        '-Wno-unnecessary-virtual-specifier',
        '-Wno-c99-designator',
        '-Wno-reorder-init-list',
        '-Wno-deprecated-enum-enum-conversion',
        '-Wno-overloaded-virtual',
    ]

    c_sources = sorted(p.name for p in (device / 'gpu/upstream/ArmSmmu4K').glob('*.c'))
    c_sources += ['AdrenoPM4.c', 'NabuGpuStart.c', 'embedded-a640-firmware.c']
    units = [(name + '.cpp', 'cpp') for name in (CPP + METAL_CPP)]
    units += [(name, 'c') for name in c_sources]

    objcopy = find_objcopy()
    print(f'nabu-macos27-adreno: compiling {len(units)} units (objcopy={objcopy or "asm-fallback"})', flush=True)

    objects = []
    accel_plain_obj = None
    for name, lang in units:
        src = staged / name
        rec = c_rec if lang == 'c' else cpp_rec
        obj = out / (src.stem + '.o')
        cmd = build.compile_command(rec, src, obj, includes, common_flags)
        if src.stem in LATE_CPP:
            late = out / (src.stem + '.late.o')
            final_obj = compile_late_object(cmd, rec['directory'], src, obj, late, objcopy)
            if src.stem == 'NativeAdrenoAccelerator':
                accel_plain_obj = obj if obj.is_file() else late
        else:
            res = subprocess.run(cmd, cwd=rec['directory'], text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (out / (src.stem + '.log')).write_text(res.stdout, encoding='utf-8')
            if res.returncode:
                raise SystemExit(f'{name} failed:\n' + res.stdout[-6000:])
            final_obj = obj
        target.check_object(final_obj.read_bytes(), name)
        objects.append(final_obj)

    # Verify undefined IOAccelerator symbols in NativeAdrenoAccelerator and emit 26C5035r fileset stubs.
    _, symbols = macho_sections_and_symbols(accel_plain_obj.read_bytes())
    mangled = '13IOAccelerator'
    bindings = {
        f'__ZN{mangled}C2EPK11OSMetaClass': int(plan['protected_compatible_constructor_aliases'][0], 16),
        f'__ZN{mangled}D2Ev': int(plan['nondeleting_destructor'], 16),
        f'__ZN{mangled}10gMetaClassE': int(plan['metaclass'], 16),
    }
    undefined = {n for n, _, k in symbols if k == 1 and mangled in n}
    extra = undefined - set(bindings)
    if extra or not (undefined & set(bindings)):
        raise SystemExit(f'Unexpected IOAccelerator imports: undefined={sorted(undefined)} extra={sorted(extra)}')

    slide = int(plan['collection_slide'], 16)
    text_s, addr_s = '.text\n.p2align 2\n', ''
    for sym, raw_va in sorted(bindings.items()):
        if sym not in undefined:
            continue
        if sym.endswith('gMetaClassE'):
            addr_s += f'.globl {sym}\n.set {sym}, {raw_va + slide:#x}\n'
        else:
            addr_s += f'.globl {sym}.original\n.set {sym}.original, {raw_va + slide:#x}\n'
            text_s += f'.globl {sym}\n{sym}:\n bti c\n b {sym}.original\n'

    (out / 'original-bindings.S').write_text(text_s, encoding='utf-8')
    (out / 'original-addresses.S').write_text(addr_s, encoding='utf-8')
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    for stem in ('original-bindings', 'original-addresses'):
        asm_obj = out / (stem + '.o')
        subprocess.run(['xcrun', 'clang', '-target', target.TRIPLE, '-isysroot', sdk,
                        '-c', str(out / (stem + '.S')), '-o', str(asm_obj)], check=True)
        target.check_object(asm_obj.read_bytes(), stem + '.S')
        objects.append(asm_obj)

    archive = out / 'libNabuAdreno.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *(str(o) for o in objects)], check=True)

    report = {
        'build_id': build_id,
        'arch': target.ARCH,
        'base_class': 'IOAccelerator',
        'source_id': source_id,
        'firmware': fw_meta,
        'bindings': {k: hex(v + slide) for k, v in bindings.items() if k in undefined},
        'archive': str(archive),
        'archive_bytes': archive.stat().st_size,
        'archive_sha256': sha(archive.read_bytes()),
    }
    (out / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'nabu-macos27-adreno: built {archive} ({archive.stat().st_size} bytes, {len(objects)} objects)', flush=True)


if __name__ == '__main__':
    main()
