import json
from pathlib import Path
import struct
import tempfile
import tomllib
import unittest
import zlib

import nabu_gpu_menu as menu


def addon(extra=()):
    records = [
        ('NativeAdrenoMetal.publish', b'1\n'),
        ('NativeAdrenoMetal.bundle/Contents/MacOS/NativeAdrenoMetal',
         bytes.fromhex('cffaedfe0c000001') + bytes(24)),
        *extra,
    ]
    body = bytearray()
    for name, data in records:
        key = b'GPUBundles/' + name.encode() + b'\0'
        blob = zlib.compress(data)
        body.extend(struct.pack('<IIQQ', len(key), 0o755, len(data), len(blob)))
        for field in (key, blob):
            body.extend(field + bytes(-len(field) % 8))
    return struct.pack('<8sIIQ', b'NGPUADD2', len(records), 0, 24 + len(body)) + body


class MenuTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / 'EFI' / 'UniXNU'
        self.root.mkdir(parents=True)
        self.base = self.root / 'Payloads'
        self.haki = self.root / 'input'
        self.base.mkdir()
        self.haki.mkdir()
        for name in ('kernel.macho', 'kernel.macho.adt', 'kernel.macho.vroot', menu.TRUST, menu.ADDON):
            (self.base / name).write_bytes(b'base')
        (self.haki / menu.TRUST).write_bytes(b'new')
        (self.base / menu.ADDON).write_bytes(addon([
            ('NativeAdrenoMetal.bundle/Contents/MacOS/libvulkan_freedreno.dylib', b'turnip')]))
        (self.haki / menu.ADDON).write_bytes(addon())
        self.manifest = self.haki / 'nabu-abi.json'
        self.meta = dict(menu.identity(4096), backend='hackios',
                         kernel_sha256=menu.digest(self.base / 'kernel.macho'),
                         trust_sha256=menu.digest(self.haki / menu.TRUST),
                         addon_sha256=menu.digest(self.haki / menu.ADDON))
        self.manifest.write_text(json.dumps(self.meta))
        self.config = self.root / menu.MENU
        self.orig = ('version = 1\n[boot]\ndefault = "xnu"\n[[entry]]\nid = "xnu"\n'
                     'type = "xnu"\npath = "Payloads/kernel.macho"\nargs = "gpu-addon=1"\n'
                     'initrd = "Payloads/scratch-data.img"\n[[entry]]\nid = "reset"\n')
        self.config.write_text(self.orig)

    def test_haki(self):
        menu.stage_menu(self.root, self.haki, 'hackios')
        spec = tomllib.loads(self.config.read_text())
        self.assertEqual(spec['boot']['default'], 'hackios')
        first, second, reset = spec['entry']
        self.assertEqual(first['args'], second['args'])
        self.assertEqual(first['initrd'], second['initrd'])
        self.assertEqual(reset['id'], 'reset')
        self.assertEqual((self.root / second['path']).read_bytes(), b'base')
        self.assertEqual((self.root / 'HakiOS/kernel.macho.vroot').read_bytes(), b'base')
        self.assertEqual((self.root / 'HakiOS' / menu.TRUST).read_bytes(), b'new')
        self.assertEqual((self.base / menu.TRUST).read_bytes(), b'base')

    def test_m2v_default(self):
        menu.stage_menu(self.root, self.haki, 'm2v')
        self.assertEqual(tomllib.loads(self.config.read_text())['boot']['default'], 'xnu')

    def test_mismatches(self):
        for key in self.meta:
            with self.subTest(key=key):
                self.manifest.write_text(json.dumps({**self.meta, key: 'wrong'}))
                self.assertEqual(menu.stage_menu(self.root, self.haki, 'hackios'), 'm2v')
                self.assertEqual(self.config.read_text(), self.orig)
                self.assertFalse((self.root / 'HakiOS').exists())

    def test_missing(self):
        (self.haki / menu.TRUST).unlink()
        self.assertEqual(menu.stage_menu(self.root, self.haki, 'hackios'), 'm2v')
        (self.base / menu.ADDON).unlink()
        with self.assertRaises(ValueError):
            menu.stage_menu(self.root, self.haki, 'hackios')

    def test_corrupt_or_wrong_addon(self):
        for data in (addon()[:-2], addon([('../escape', b'x')]),
                     addon([('NativeAdrenoMetal.bundle/Contents/MacOS/libvulkan_freedreno.dylib', b'x')])):
            (self.haki / menu.ADDON).write_bytes(data)
            with self.assertRaises(ValueError):
                menu.check_addon(self.haki / menu.ADDON)

    def test_volume_limit(self):
        self.assertEqual(menu.stage_menu(self.root, self.haki, 'hackios', 4), 'm2v')
        self.assertEqual(self.config.read_text(), self.orig)
        self.assertFalse((self.root / 'HakiOS').exists())

    def test_plugin_build_abi(self):
        from nabu_macos_gpu import ABI
        self.manifest.unlink()
        kernel = self.base / 'kernel.macho'
        with self.assertRaises(ValueError):
            menu.write_manifest(self.haki, kernel, self.haki / menu.TRUST)
        self.assertFalse(self.manifest.exists())
        self.assertEqual(menu.write_manifest(self.haki, kernel, ABI), menu.digest(self.manifest))
        menu.check_pair(self.haki, self.base)

    def test_hook(self):
        target = self.root / 'payload.py'
        target.write_text('def build(stage,config):\n' + menu.ANCHOR)
        menu.hook(target)
        menu.hook(target)
        self.assertEqual(target.read_text().count('NABU_GPU_MENU'), 1)
        compile(target.read_text(), str(target), 'exec')


if __name__ == '__main__':
    unittest.main()
