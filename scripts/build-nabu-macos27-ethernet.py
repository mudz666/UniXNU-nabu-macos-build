#!/usr/bin/env python3
"""Build libNabuEthernet.a for Xiaomi Pad 5 (nabu) on macOS 27.3 (26C5035r, arm64e, 4K).

Compiles package/NabuEthernet.cpp against IONetworkingFamily-188 headers and validates
NabuEthernet's vtable slot-for-slot against scripts/net-ether-26C5035r.json, emits 26C5035r
arm64e fileset bti c + branch stubs for IONetworkingFamily's IOEthernetController base class,
defers __DATA,__mod_init_func via llvm-objcopy, and archives build/nabu-ethernet/libNabuEthernet.a.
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
        raise SystemExit(f'nabu-macos27-ethernet: {why}')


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

    target = load_helper('eth_target', tree / 'scripts/kernel_target.py')
    build = load_helper('eth_compile', tree / 'scripts/build-sheng-source-drivers.py')

    build_id = os.environ.get('UNIXNU_IPSW_BUILD') or '26C5035r'
    macos = os.environ.get('UNIXNU_XNU_TARGET') == 'macosx'
    require(target.ARCH == 'arm64e' and macos and build_id == '26C5035r',
            f'Unsupported target: ARCH={target.ARCH} BUILD={build_id} MACOS={macos}')

    abi_path = Path(__file__).resolve().with_name(f'net-ether-{build_id}.json')
    require(abi_path.is_file(), f'Missing Ethernet ABI fixture: {abi_path}')
    eth_abi = json.loads(abi_path.read_text(encoding='utf-8'))

    # Ensure IONetworkingFamily-188 headers are available
    ionet = device / '.cache/IONetworkingFamily-188'
    if not (ionet / 'IONetworkController.h').is_file():
        ionet.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            'git', 'clone', '-q', '--depth', '1', '--branch', 'IONetworkingFamily-188',
            'https://github.com/apple-oss-distributions/IONetworkingFamily.git', str(ionet),
        ], check=True)

    out = tree / 'build/nabu-ethernet'
    out.mkdir(parents=True, exist_ok=True)
    ionet_include = out / 'include/IOKit'
    ionet_include.mkdir(parents=True, exist_ok=True)
    net_link = ionet_include / 'network'
    if net_link.is_symlink() or net_link.exists():
        if not (net_link.is_symlink() and net_link.resolve() == ionet.resolve()):
            if net_link.is_symlink() or net_link.is_file():
                net_link.unlink()
            else:
                shutil.rmtree(net_link)
            net_link.symlink_to(ionet)
    else:
        net_link.symlink_to(ionet)

    obj_base = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp_rec = json.loads((obj_base / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))

    src = device / 'package/NabuEthernet.cpp'
    require(src.is_file(), f'Missing source: {src}')
    obj = out / 'NabuEthernet.o'
    includes = ['-I', str(out / 'include')]
    flags = [
        '-DXNU_TARGET_OS_OSX=1',
        f'-DNABU_ETHERNET_CONTROLLER_SIZE={eth_abi["instance_size"]}',
        f'-DNABU_ETHERNET_INTERFACE_SIZE={eth_abi["interface_instance_size"]}',
        '-Wno-deprecated-anon-enum-enum-conversion',
        '-Wno-missing-designated-field-initializers',
    ]
    cmd = build.compile_command(cpp_rec, src, obj, includes, flags)
    res = subprocess.run(cmd, cwd=cpp_rec['directory'], text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / 'NabuEthernet.log').write_text(res.stdout, encoding='utf-8')
    if res.returncode:
        raise SystemExit(f'NabuEthernet.cpp failed:\n' + res.stdout[-6000:])
    target.check_object(obj.read_bytes(), 'NabuEthernet.cpp')

    # Validate vtables against 26C5035r IOEthernetController and IOEthernetInterface slots & diversities
    slide = int(eth_abi['collection_slide'], 16)
    eth_raw = obj.read_bytes()
    eth_found = object_symbols(eth_raw)
    eth_pure = int(eth_abi['pure_target'], 16)
    eth_slots = [(int(t, 16), int(d, 16)) for t, d in eth_abi['slots']]
    interface_slots = [(int(t, 16), int(d, 16)) for t, d in eth_abi['interface_slots']]
    eth_bindings = {n: int(v, 16) + slide for n, v in eth_abi['bindings'].items()}
    family = tuple(f'{len(c)}{c}' for c in (
        'IONetworkController', 'IOEthernetController', 'IONetworkMedium',
        'IONetworkInterface', 'IOEthernetInterface', 'IOOutputQueue',
    ))
    eth_used = {n for n, _, k in eth_found if k == 1 and any(c in n for c in family)}
    base_slots = eth_abi.get('base_slots', 272)

    def check_family_vtable(cls, base, slots):
        vt = f'__ZTV{len(cls)}{cls}'
        own = (f'__ZN{len(cls)}{cls}', f'__ZNK{len(cls)}{cls}')
        entries = object_vtable(eth_raw, eth_found, vt, len(slots) + 1)
        require(all(entries[:len(slots)]) and not entries[len(slots)],
                f'{vt}: expected exactly {len(slots)} {base} entries')
        override_slot = {}
        for i, (name, word) in enumerate(entries[:len(slots)]):
            require((word >> 63) and ((word >> 48) & 1) and (((word >> 49) & 3) == 0) and
                    (((word >> 32) & 0xffff) == slots[i][1]),
                    f'{vt} slot {i} ({name}) diversity mismatch (expected {slots[i][1]:#x})')
            if name.startswith(own):
                prefix = own[0] if name.startswith(own[0]) else own[1]
                override_slot[name[len(prefix):]] = i
            elif any(c in name for c in family):
                require(slots[i][0] != eth_pure, f'{vt} slot {i} ({name}): abstract slot unimplemented')
                require(eth_bindings.setdefault(name, slots[i][0] + slide) == slots[i][0] + slide,
                        f'{vt} slot {i} ({name}): original address mismatch')
            else:
                require(i < base_slots, f'{vt} slot {i} ({name}) outside IOService slots ({base_slots})')

        for name in sorted(eth_used - set(eth_bindings)):
            tail = next((name[len(q):] for q in (f'__ZN{len(base)}{base}', f'__ZNK{len(base)}{base}')
                         if name.startswith(q)), None)
            if tail in override_slot:
                eth_bindings[name] = slots[override_slot[tail]][0] + slide

        eth_used.update(
            e[0] for e in entries[:len(slots)]
            if not e[0].startswith(own) and any(c in e[0] for c in family)
        )
        return vt

    cls = 'NabuEthernet'
    base = 'IOEthernetController'
    vt = check_family_vtable('NabuEthernet', 'IOEthernetController', eth_slots)
    iface_vt = check_family_vtable('NabuWifiInterface', 'IOEthernetInterface', interface_slots)
    unbound = sorted(eth_used - set(eth_bindings))
    require(not unbound, f'Unbound IONetworkingFamily imports: {unbound}')

    # Emit 26C5035r arm64e fileset stubs
    eth_text, eth_addresses = '.text\n.p2align 2\n', ''
    for name in sorted(eth_used):
        va = eth_bindings[name]
        if name.endswith('10gMetaClassE') or name.startswith('__ZTV'):
            eth_addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            eth_addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            eth_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    (out / 'eth-bindings.S').write_text(eth_text, encoding='utf-8')
    (out / 'eth-addresses.S').write_text(eth_addresses, encoding='utf-8')

    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    stub_objs = []
    for stem in ('eth-bindings', 'eth-addresses'):
        asm_obj = out / (stem + '.o')
        subprocess.run(['xcrun', 'clang', '-target', target.TRIPLE, '-isysroot', sdk,
                        '-c', str(out / (stem + '.S')), '-o', str(asm_obj)], check=True)
        target.check_object(asm_obj.read_bytes(), stem + '.S')
        stub_objs.append(asm_obj)

    objcopy = find_objcopy()
    late = defer_mod_init(cmd, cpp_rec['directory'], 'NabuEthernet.cpp', obj, out / 'NabuEthernet.late.o', objcopy)
    target.check_object(late.read_bytes(), 'NabuEthernet.late.o')

    objects = [late, *stub_objs]
    archive = out / 'libNabuEthernet.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *(str(o) for o in objects)], check=True)

    report = {
        'build_id': build_id,
        'arch': target.ARCH,
        'class': cls,
        'base_class': base,
        'vtable': vt,
        'vtable_slots': len(eth_slots),
        'interface_vtable': iface_vt,
        'interface_vtable_slots': len(interface_slots),
        'bindings_count': len(eth_used),
        'objcopy': objcopy or 'asm-fallback',
        'archive': str(archive),
        'archive_bytes': archive.stat().st_size,
        'archive_sha256': sha(archive.read_bytes()),
    }
    (out / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'nabu-macos27-ethernet: built {archive} ({archive.stat().st_size} bytes, '
          f'{len(eth_used)} original bindings, {vt} matches {len(eth_slots)} diversities, '
          f'{iface_vt} matches {len(interface_slots)})', flush=True)


if __name__ == '__main__':
    main()
