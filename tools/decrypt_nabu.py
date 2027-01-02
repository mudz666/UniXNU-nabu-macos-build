"""Decrypt a nabu-usb.cms build with the current Windows user's DPAPI-protected PFX."""
import argparse
import ctypes as ct
from ctypes import wintypes
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def load_recipient(path):
    from cryptography.hazmat.primitives.serialization import pkcs12

    class Blob(ct.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ct.c_void_p)]

    encrypted = path.read_bytes()
    raw = ct.create_string_buffer(encrypted)
    source = Blob(len(encrypted), ct.addressof(raw))
    clear = Blob()
    unprotect = ct.WinDLL('crypt32', use_last_error=True).CryptUnprotectData
    unprotect.argtypes = [ct.POINTER(Blob), ct.c_void_p, ct.c_void_p, ct.c_void_p,
                          ct.c_void_p, wintypes.DWORD, ct.POINTER(Blob)]
    unprotect.restype = wintypes.BOOL
    if not unprotect(ct.byref(source), None, None, None, None, 1, ct.byref(clear)):
        raise ct.WinError(ct.get_last_error())
    try:
        key, cert, _ = pkcs12.load_key_and_certificates(ct.string_at(clear.data, clear.size), b'')
        if key is None or cert is None:
            raise ValueError('No private key and certificate in recipient file')
        return key, cert
    finally:
        ct.memset(clear.data, 0, clear.size)
        ct.windll.kernel32.LocalFree(ct.c_void_p(clear.data))


def check(data, expected, label):
    if hashlib.sha256(data).hexdigest() != expected.lower():
        raise ValueError(f'{label} SHA-256 mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cms', type=Path)
    parser.add_argument('cms_sha256')
    parser.add_argument('bundle_sha256')
    parser.add_argument('--key', type=Path, default=ROOT / '.nabu-stage' /
                        'usb-private-mudz666.dpapi')
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    if sys.platform != 'win32':
        parser.error('Run under the Windows account that protected the key')
    if not all(re.fullmatch('[0-9a-fA-F]{64}', h) for h in (args.cms_sha256, args.bundle_sha256)):
        parser.error('Supply the two SHA-256 values from the build log')
    from cryptography.hazmat.primitives.serialization import pkcs7
    encrypted = args.cms.read_bytes()
    check(encrypted, args.cms_sha256, 'CMS')
    key, cert = load_recipient(args.key)
    plain = pkcs7.pkcs7_decrypt_der(encrypted, cert, key, [])
    check(plain, args.bundle_sha256, 'Bundle')
    if not plain.startswith(b'\x1f\x8b'):
        raise ValueError('Expected a gzip bundle')
    print('CMS and decrypted bundle SHA-256 verified')
    if not args.verify_only:
        target = args.cms.with_suffix('.tar.gz')
        with target.open('xb') as f:
            f.write(plain)
        print(target)


if __name__ == '__main__':
    main()
