"""Configure the disposable CI checkout and bind the A640 kernel/plugin ABI."""
import argparse
import hashlib
import json
from pathlib import Path

DEVICE = Path(__file__).resolve().parents[1]
ABI = DEVICE / 'gpu/upstream/Adreno6xx/NativeAdrenoABI.h'
PROFILE = 'macos-27.3-26C5035r'


def replace_once(src, old, new):
    if src.count(old) != 1:
        raise ValueError(f'Review changed build input: {old}')
    return src.replace(old, new)


def configure(src, mode, diagnostics):
    import tomllib
    # Only change the macOS profile. The iPadOS profile shares boot-arg names.
    marker = f'[os_overrides."{PROFILE}".payload]'
    head, body = src.split(marker)
    if mode == 'cpu':
        for key in ('nabu-gpu', 'native-adreno-metal', 'gpu-addon', 'gpu-owned-coherent'):
            body = replace_once(body, f'"{key}=1"', f'"{key}=0"')
        body = replace_once(body, 'gpu_addon = true', 'gpu_addon = false')
    if mode != 'handoff' and '"fb-gpu=1"' in body:
        body = replace_once(body, '"fb-gpu=1"', '"fb-gpu=0"')
    if mode == 'cpu' and '"dpu-vblank=1"' in body:
        body = replace_once(body, '"dpu-vblank=1"', '"dpu-vblank=0"')
    if mode == 'cpu' and '"nabu-hw-cursor=1"' in body:
        body = replace_once(body, '"nabu-hw-cursor=1"', '"nabu-hw-cursor=0"')
    if diagnostics:
        body = replace_once(body, '"nabu-ramoops=0"', '"nabu-ramoops=1"')
        body = replace_once(body, '"nabu-usb=1", "nabu-usb-vbus=2"',
                            '"nabu-usb=0", "nabu-usb-vbus=0", "nabu-usb-cdc-log=1", '
                            '"nabu-usb-cdc-log-init=1", "nabu-usb-cdc-log-smmu=1"')
    result = head + marker + body
    payload = tomllib.loads(result)['os_overrides'][PROFILE]['payload']
    runtime = payload['runtime']
    if runtime['gpu_backend'] != 'm2v' or runtime['gpu_addon'] != (mode != 'cpu'):
        raise ValueError('Inconsistent GPU backend')
    return result


def bind_kernel(src):
    # UniXNU normally records this hash only for the built-in Adreno740.
    old = "adreno_abi_sha256(ctx) if config.get('XNU_NATIVE_ADRENO') and"
    new = ("adreno_abi_sha256(ctx) if (config.get('XNU_NATIVE_ADRENO') or "
           "'libNabuAdreno.a' in str(config.get('XNU_EXTRA_LD_ARCHIVES', ''))) and")
    return replace_once(src, old, new)


def identity(pagesize):
    return dict(backend='m2v', target='macos27', page_size=pagesize,
                abi_sha256=hashlib.sha256(ABI.read_bytes()).hexdigest())


def verify(folder):
    if json.loads((folder / 'nabu-abi.json').read_text()) != identity(4096):
        raise ValueError('Rebuild the Metal plugin with the current A640 ABI and 4K pages')
    for name in ('trust.json', 'NativeAdrenoMetal.bundle/Contents/MacOS/NativeAdrenoMetal',
                 'NativeAdrenoMetal.bundle/Contents/MacOS/libvulkan_freedreno.dylib'):
        if not (folder / name).is_file():
            raise ValueError(f'Missing GPU artifact: {name}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('configure', 'kernel', 'plugin', 'stamp', 'verify'))
    parser.add_argument('path', type=Path)
    parser.add_argument('--mode', choices=('cpu', 'desktop', 'handoff'), default='desktop')
    parser.add_argument('--diagnostics', action='store_true')
    parser.add_argument('--pagesize', type=int, choices=(4096, 16384), default=4096)
    args = parser.parse_args()
    path = args.path
    if args.action == 'configure':
        path.write_text(configure(path.read_text(), args.mode, args.diagnostics))
    elif args.action in ('plugin', 'kernel'):
        dest = path / 'drivers/Adreno740'
        if dest.is_symlink() or (dest / ABI.name).is_symlink():
            raise ValueError('Expected a real ABI staging directory')
        dest.mkdir(parents=True, exist_ok=True)
        (dest / ABI.name).write_bytes(ABI.read_bytes())
        if args.action == 'kernel':
            script = Path('scripts/unixnu/kernel.py')
            script.write_text(bind_kernel(script.read_text()))
    elif args.action == 'stamp':
        (path / 'nabu-abi.json').write_text(json.dumps(identity(args.pagesize)) + '\n')
    else:
        verify(path)


if __name__ == '__main__':
    main()
