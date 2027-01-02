"""Build a second UniXNU entry without changing the original kernel or Data seed."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import tomllib
import zlib

from nabu_macos_gpu import identity, replace_once

ADDON = 'kernel.macho.gpuaddon'
TRUST = 'kernel.macho.trustcache'
MENU = 'unixnu.toml'
ANCHOR = "    (stage / 'EFI/UniXNU/unixnu.toml').write_text(config)\n"


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def check_addon(path, *, native=True):
    """Validate the macOS NGPUADD2 framing before pairing a native addon."""
    if not 24 <= path.stat().st_size <= 256 << 20:
        raise ValueError('invalid addon size')
    data = path.read_bytes()
    magic, count, flags, size = struct.unpack_from('<8sIIQ', data)
    if magic != b'NGPUADD2' or size != len(data) or flags or not 0 < count <= 4096:
        raise ValueError('invalid NGPUADD2 header')
    pos, names, budget = 24, set(), 512 << 20
    for _ in range(count):
        if pos + 24 > size:
            raise ValueError('truncated record')
        n, mode, raw, packed = struct.unpack_from('<IIQQ', data, pos)
        pos += 24
        start = pos + ((n + 7) & ~7)
        end = start + ((packed + 7) & ~7)
        if not 2 <= n <= 1024 or end > size or data[pos+n-1] or raw > budget:
            raise ValueError('invalid record bounds')
        name = data[pos:pos+n-1].decode()
        if name in names or '\0' in name or '\\' in name or any(
                part in ('', '.', '..') for part in name.split('/')):
            raise ValueError('unsafe or duplicate path')
        names.add(name)
        decoder = zlib.decompressobj()
        body = decoder.decompress(data[start:start+packed], raw + 1)
        if len(body) != raw or not decoder.eof or decoder.unused_data:
            raise ValueError('invalid compressed record')
        budget -= raw
        pos = end
        if name == 'GPUBundles/NativeAdrenoMetal.publish' and body != b'1\n':
            raise ValueError('Metal publication disabled')
        if name == 'GPUBundles/NativeAdrenoMetal.bundle/Contents/MacOS/NativeAdrenoMetal':
            if mode != 0o755 or len(body) < 32 or body[:8] != bytes.fromhex('cffaedfe0c000001'):
                raise ValueError('expected executable arm64 Mach-O')
    if pos != size or not {'GPUBundles/NativeAdrenoMetal.publish',
                           'GPUBundles/NativeAdrenoMetal.bundle/Contents/MacOS/NativeAdrenoMetal'} <= names:
        raise ValueError('missing native Metal plugin or publication marker')
    has_turnip = 'GPUBundles/NativeAdrenoMetal.bundle/Contents/MacOS/libvulkan_freedreno.dylib' in names
    if has_turnip == native:
        raise ValueError('unexpected Turnip dependency for selected backend')


def pair_identity(folder, kernel):
    if not kernel.stat().st_size or not (folder / TRUST).stat().st_size:
        raise ValueError('empty kernel or trust cache')
    return dict(identity(4096), backend='hackios', kernel_sha256=digest(kernel),
                addon_sha256=digest(folder / ADDON), trust_sha256=digest(folder / TRUST))


def write_manifest(folder, kernel, header):
    contents = pair_identity(folder, kernel)
    if digest(header) != contents['abi_sha256']:
        raise ValueError('plugin build header differs from the nabu A640 ABI')
    check_addon(folder / ADDON)
    manifest = folder / 'nabu-abi.json'
    with manifest.open('x', encoding='utf-8', newline='\n') as out:
        out.write(json.dumps(contents, sort_keys=True) + '\n')
    return digest(manifest)


def check_pair(folder, base):
    manifest = json.loads((folder / 'nabu-abi.json').read_text())
    if manifest != pair_identity(folder, base / 'kernel.macho'):
        raise ValueError('HakiOS kernel, ABI, page size or sidecar mismatch')
    check_addon(folder / ADDON)


def stage_menu(root, folder, requested, size_mib=None):
    if requested not in ('m2v', 'hackios'):
        raise ValueError('unknown GPU backend')
    base = root / 'Payloads'
    menu = root / MENU
    original = menu.read_text()
    spec = tomllib.loads(original)
    xnu = next(e for e in spec['entry'] if e['id'] == 'xnu')
    if xnu['path'] != 'Payloads/kernel.macho' or spec['boot']['default'] != 'xnu':
        raise ValueError('unexpected primary boot entry')
    for name in ('kernel.macho', 'kernel.macho.adt', ADDON, TRUST):
        if not (base / name).is_file() or not (base / name).stat().st_size:
            raise ValueError('incomplete m2vk base: ' + name)
    check_addon(base / ADDON, native=False)
    try:
        check_pair(folder, base)
        if size_mib is not None:
            used = sum(p.stat().st_size for p in root.parent.parent.rglob('*') if p.is_file())
            extra_bytes = sum(p.stat().st_size for p in base.glob('kernel.macho*')
                              if p.name not in (ADDON, TRUST))
            extra_bytes += sum((folder / name).stat().st_size for name in (ADDON, TRUST))
            # Leave room for FAT metadata and the extra menu entry.
            if used + extra_bytes + (4 << 20) > size_mib << 20:
                raise ValueError('insufficient payload space for two boot entries')
    except (ValueError, OSError, zlib.error) as exc:
        print(f'Nabu GPU requested={requested} selected=m2v reason={exc}', flush=True)
        return 'm2v'
    # Preserve the exact sealed arguments, driver path and shared initrd.
    entry = dict(xnu, id='hackios', title='macOS 27.3 - HakiOS A640',
                 path='HakiOS/kernel.macho')
    extra = '[[entry]]\n' + ''.join(f'{k} = {json.dumps(v)}\n' for k, v in entry.items())
    config = replace_once(original, '[[entry]]\nid = "reset"', extra + '[[entry]]\nid = "reset"')
    if requested == 'hackios':
        config = replace_once(config, 'default = "xnu"', 'default = "hackios"')
    ids = [e['id'] for e in tomllib.loads(config)['entry']]
    if len(ids) != len(set(ids)):
        raise ValueError('duplicate menu IDs')
    target = root / 'HakiOS'
    if target.exists():
        raise ValueError('refusing to overwrite existing HakiOS payload')
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        staged = Path(tmp) / 'HakiOS'
        staged.mkdir()
        for file in base.glob('kernel.macho*'):
            if file.name not in (ADDON, TRUST):
                shutil.copyfile(file, staged / file.name)
        for name in (ADDON, TRUST):
            shutil.copyfile(folder / name, staged / name)
        new_menu = Path(tmp) / MENU
        new_menu.write_text(config)
        staged.rename(target)
        new_menu.replace(menu)
    print(f'Nabu GPU requested={requested} selected={requested} entries=m2v,hackios')
    return requested


def hook(path):
    code = path.read_text()
    call = ("    import subprocess as _nabu_sp, sys as _nabu_sys, os as _nabu_os\n"
            "    _nabu_sp.run([_nabu_sys.executable, _nabu_os.environ['NABU_GPU_MENU'], "
            "'stage', str(stage / 'EFI/UniXNU'), '--size-mib', str(spec.get('size_mib', 192))], check=True)\n")
    if call not in code:
        path.write_text(replace_once(code, ANCHOR, ANCHOR + call))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('hook', 'stage', 'manifest'))
    parser.add_argument('path', type=Path)
    parser.add_argument('--size-mib', type=int)
    parser.add_argument('--kernel', type=Path, help='exact sealed kernel paired with the native plugin')
    parser.add_argument('--plugin-abi', type=Path, help='NativeAdrenoABI.h used by the plugin build')
    args = parser.parse_args()
    if args.action == 'hook':
        hook(args.path)
    elif args.action == 'manifest':
        if args.kernel is None or args.plugin_abi is None:
            parser.error('manifest requires --kernel and --plugin-abi')
        print(write_manifest(args.path, args.kernel, args.plugin_abi))
    else:
        stage_menu(args.path, Path(os.environ['NABU_HAKIOS_DIR']), os.environ['NABU_GPU_DEFAULT'],
                   args.size_mib)
