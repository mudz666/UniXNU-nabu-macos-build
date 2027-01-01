#!/usr/bin/env python3
"""Build libNabuUsb.a for Xiaomi Pad 5 (nabu) on macOS 27.3 (26C5035r, arm64e, 4K).

Generates OriginalUsbXhciABI.h from scripts/usb-xhci-26C5035r.json (427 AppleUSBXHCI
vtable slots, instance_size=0xf88), compiles package/NabuUsbXhci.cpp, validates every
vtable slot and PAC diversity against 26C5035r, emits arm64e fileset bti c + branch
stubs (usb-bindings.S + usb-addresses.S), defers __DATA,__mod_init_func via
llvm-objcopy, and archives build/nabu-usb/libNabuUsb.a.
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
        raise SystemExit(f'nabu-macos27-usb: {why}')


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


def discriminator(name):
    """clang ptrauth_string_discriminator: SipHash-2-4 with the fixed key, modulo 0xffff, plus one."""
    mask = (1 << 64) - 1
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & mask  # noqa: E731
    key = bytes([0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79,
                 0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81, 0xd4])
    k0, k1 = struct.unpack('<2Q', key)
    v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1,
         0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1]

    def rounds(n):
        for _ in range(n):
            v[0] = (v[0] + v[1]) & mask
            v[1] = rotl(v[1], 13) ^ v[0]
            v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & mask
            v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask
            v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask
            v[1] = rotl(v[1], 17) ^ v[2]
            v[2] = rotl(v[2], 32)

    data = name.encode()
    full = len(data) & ~7
    for i in range(0, full, 8):
        m = struct.unpack_from('<Q', data, i)[0]
        v[3] ^= m
        rounds(2)
        v[0] ^= m
    b = (len(data) << 56) & mask
    for i, c in enumerate(data[full:]):
        b |= c << (8 * i)
    v[3] ^= b
    rounds(2)
    v[0] ^= b
    v[2] ^= 0xff
    rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]) % 0xffff + 1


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


def generate_xhci_header(xhci_abi):
    xhci_slots = [(int(t, 16), int(d, 16)) for t, d in xhci_abi['slots']]
    xhci_methods = {int(k): v for k, v in xhci_abi['methods'].items()}
    xhci_names = ({int(k): v for k, v in xhci_abi['macros'].items()} if 'macros' in xhci_abi else
                  {292: 'XHCI_DESIRED_POWER', 418: 'XHCI_READ32', 419: 'XHCI_READ64',
                   420: 'XHCI_WRITE32', 421: 'XHCI_WRITE64'})
    has_intr_hooks = {'isochronousInterrupt', 'ioInterrupt', 'ringDoorbell'} <= {
        m['name'] for m in xhci_methods.values()
    }
    base_slots = xhci_abi.get('base_slots', 272)

    lines = [
        '// Generated from scripts/usb-xhci-26C5035r.json; opaque private storage only.',
        '#pragma once',
        '#include <IOKit/IOService.h>',
        'class IOInterruptEventSource;',
    ]
    if has_intr_hooks:
        lines.append('#define QCOM_DWC3_HAS_XHCI_INTR_HOOKS 1')
    for slot, macro in sorted(xhci_names.items()):
        lines.append(f'#define {macro} {xhci_methods[slot]["name"]}')
    lines.extend([
        'class AppleUSBXHCI : public IOService {',
        ' OSDeclareAbstractStructors(AppleUSBXHCI)',
        f' unsigned char originalPrivate[{xhci_abi["instance_size"]}-sizeof(IOService)];',
        'public:',
        ' void free() override;',
        ' bool init(OSDictionary *properties=nullptr) override;',
        ' IOReturn setProperties(OSObject *) override;',
        ' bool didTerminate(IOService *,IOOptionBits,bool *) override;',
        ' void systemWillShutdown(IOOptionBits) override;',
        ' void registerService(IOOptionBits options=0) override;',
        ' bool start(IOService *) override;',
        ' void stop(IOService *) override;',
        ' bool open(IOService *,IOOptionBits options=0,void *arg=nullptr) override;',
        ' void close(IOService *,IOOptionBits options=0) override;',
        ' bool handleOpen(IOService *,IOOptionBits,void *) override;',
        ' void handleClose(IOService *,IOOptionBits) override;',
        ' bool handleIsOpen(const IOService *) const override;',
        ' bool terminate(IOOptionBits options=0) override;',
        ' bool matchPropertyTable(OSDictionary *,SInt32 *) override;',
        ' bool attach(IOService *) override;',
        ' IOWorkLoop *getWorkLoop() const override;',
        ' IOReturn message(UInt32,IOService *,void *arg=nullptr) override;',
        ' void PMstop() override;',
        ' IOReturn setPowerState(unsigned long,IOService *) override;',
        ' unsigned long maxCapabilityForDomainState(IOPMPowerFlags) override;',
        ' unsigned long initialPowerStateForDomainState(IOPMPowerFlags) override;',
        ' IOReturn powerStateWillChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;',
        ' IOReturn powerStateDidChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;',
    ])
    for i in range(base_slots, len(xhci_slots)):
        m = xhci_methods[i]
        lines.append(f' virtual {m["returns"]} {m["name"]}({m["parameters"]});')
    lines.append('};')
    lines.append(f'static_assert(sizeof(AppleUSBXHCI)=={xhci_abi["instance_size"]},"Original controller instance size");')
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=Path.cwd())
    parser.add_argument('--device', type=Path)
    args = parser.parse_args()

    tree = args.tree.resolve()
    device = (args.device or Path(os.environ.get('UNIXNU_DEVICE') or Path(__file__).resolve().parents[1])).resolve()
    sys.path.insert(0, str(tree / 'scripts'))

    target = load_helper('usb_target', tree / 'scripts/kernel_target.py')
    build = load_helper('usb_compile', tree / 'scripts/build-sheng-source-drivers.py')

    build_id = os.environ.get('UNIXNU_IPSW_BUILD') or '26C5035r'
    macos = os.environ.get('UNIXNU_XNU_TARGET') == 'macosx'
    require(target.ARCH == 'arm64e' and macos and build_id == '26C5035r',
            f'Unsupported target: ARCH={target.ARCH} BUILD={build_id} MACOS={macos}')

    abi_path = Path(__file__).resolve().with_name(f'usb-xhci-{build_id}.json')
    require(abi_path.is_file(), f'Missing USB xHCI ABI fixture: {abi_path}')
    xhci_abi = json.loads(abi_path.read_text(encoding='utf-8'))

    out = tree / 'build/nabu-usb'
    out.mkdir(parents=True, exist_ok=True)
    (out / 'OriginalUsbXhciABI.h').write_text(generate_xhci_header(xhci_abi), encoding='utf-8')

    obj_base = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp_rec = json.loads((obj_base / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))

    src = device / 'package/NabuUsbXhci.cpp'
    require(src.is_file(), f'Missing source: {src}')
    obj = out / 'NabuUsbXhci.o'
    includes = ['-I', str(out), '-I', str(device / 'usb')]
    flags = [
        '-DXNU_TARGET_OS_OSX=1',
        '-Wno-missing-designated-field-initializers',
    ]
    cmd = build.compile_command(cpp_rec, src, obj, includes, flags)
    res = subprocess.run(cmd, cwd=cpp_rec['directory'], text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / 'NabuUsbXhci.log').write_text(res.stdout, encoding='utf-8')
    if res.returncode:
        raise SystemExit('NabuUsbXhci.cpp failed:\n' + res.stdout[-6000:])
    target.check_object(obj.read_bytes(), 'NabuUsbXhci.cpp')

    # Validate vtable slot-for-slot against 26C5035r AppleUSBXHCI fixture
    slide = int(xhci_abi['collection_slide'], 16)
    xhci_slots = [(int(t, 16), int(d, 16)) for t, d in xhci_abi['slots']]
    xhci_base = xhci_abi.get('base_slots', 272)
    xhci_bindings = {n: int(v, 16) + slide for n, v in xhci_abi['bindings'].items()}
    usb_raw = obj.read_bytes()
    usb_found = object_symbols(usb_raw)

    cls = 'NabuUsbXhci'
    vt = f'__ZTV{len(cls)}{cls}'
    own = (f'__ZN{len(cls)}{cls}', f'__ZNK{len(cls)}{cls}')
    entries = object_vtable(usb_raw, usb_found, vt, len(xhci_slots))
    require(all(entries), f'{vt}: expected at least {len(xhci_slots)} AppleUSBXHCI entries')

    for i, (name, word) in enumerate(entries):
        require((word >> 63) and ((word >> 48) & 1) and (((word >> 49) & 3) == 0) and
                (((word >> 32) & 0xffff) == xhci_slots[i][1]),
                f'{vt} slot {i} ({name}) diversity mismatch (expected {xhci_slots[i][1]:#x})')
        if '12AppleUSBXHCI' in name:
            require(xhci_bindings.setdefault(name, xhci_slots[i][0] + slide) == xhci_slots[i][0] + slide,
                    f'{vt} slot {i} ({name}): original address mismatch')
        elif not name.startswith(own):
            require(i < xhci_base, f'{vt} slot {i} ({name}) is outside IOService slots ({xhci_base})')

    kernel_text = (range(*(int(x, 16) for x in xhci_abi['kernel_text']))
                   if 'kernel_text' in xhci_abi else range(0xfffffe000b000000, 1 << 64))
    xhci_io = {i for i, (t, _) in enumerate(xhci_slots[:xhci_base])
               if t not in kernel_text and i not in (0, 1, 7)}
    for i in sorted(xhci_io):
        require('12AppleUSBXHCI' in entries[i][0] or cls in entries[i][0],
                f'{vt} slot {i} ({entries[i][0]}) must reach original override')

    xhci_slot_by_diversity = {d: i for i, (_, d) in enumerate(xhci_slots)}
    for name in sorted({n for n, _, k in usb_found if k == 1 and '12AppleUSBXHCI' in n} - set(xhci_bindings)):
        slot = xhci_slot_by_diversity.get(discriminator(name[1:]))
        require(slot is not None, f'{name}: not a concrete AppleUSBXHCI slot')
        xhci_bindings[name] = xhci_slots[slot][0] + slide

    usb_data = {'__ZN12AppleUSBXHCI10gMetaClassE', '__ZTV12AppleUSBXHCI'}
    usb_text, usb_addresses = '.text\n.p2align 2\n', ''
    for name, va in sorted(xhci_bindings.items()):
        if name in usb_data:
            usb_addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            usb_addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            usb_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    (out / 'usb-bindings.S').write_text(usb_text, encoding='utf-8')
    (out / 'usb-addresses.S').write_text(usb_addresses, encoding='utf-8')

    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    stub_objs = []
    for stem in ('usb-bindings', 'usb-addresses'):
        asm_obj = out / (stem + '.o')
        subprocess.run(['xcrun', 'clang', '-target', target.TRIPLE, '-isysroot', sdk,
                        '-c', str(out / (stem + '.S')), '-o', str(asm_obj)], check=True)
        target.check_object(asm_obj.read_bytes(), stem + '.S')
        stub_objs.append(asm_obj)

    objcopy = find_objcopy()
    late = defer_mod_init(cmd, cpp_rec['directory'], 'NabuUsbXhci.cpp', obj, out / 'NabuUsbXhci.late.o', objcopy)
    target.check_object(late.read_bytes(), 'NabuUsbXhci.late.o')

    # The console producer is in XNU. This object owns the shared RAM ring
    # and drains it only when the diagnostic device role is requested.
    cdc = device / 'usb/NabuUsbCaptureCdc.cpp'
    cdc_obj = out / 'NabuUsbCaptureCdc.o'
    cdc_cmd = build.compile_command(cpp_rec, cdc, cdc_obj, includes,
                                    [*flags, '-DNABU_LOG_IMPLEMENTATION=1',
                                     '-DNABU_MACOS_CDC=1'])
    subprocess.run(cdc_cmd, cwd=cpp_rec['directory'], check=True)
    target.check_object(cdc_obj.read_bytes(), cdc.name)
    objects = [late, cdc_obj, *stub_objs]
    archive = out / 'libNabuUsb.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *(str(o) for o in objects)], check=True)

    report = {
        'build_id': build_id,
        'arch': target.ARCH,
        'class': cls,
        'base_class': 'AppleUSBXHCI',
        'vtable': vt,
        'vtable_slots': len(xhci_slots),
        'bindings_count': len(xhci_bindings),
        'objcopy': objcopy or 'asm-fallback',
        'archive': str(archive),
        'archive_bytes': archive.stat().st_size,
        'archive_sha256': sha(archive.read_bytes()),
    }
    (out / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'nabu-macos27-usb: built {archive} ({archive.stat().st_size} bytes, '
          f'{len(xhci_bindings)} original bindings, {vt} matches {len(xhci_slots)} diversities)', flush=True)


if __name__ == '__main__':
    main()
