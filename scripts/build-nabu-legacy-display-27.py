#!/usr/bin/env python3
"""Build libNativeLegacyDisplay.late.a for Xiaomi Pad 5 (nabu) on macOS 27.3 (26C5035r, arm64e, 4K).

Bundles:
  1. GOP Legacy Display (NativeLegacyDisplay + NativeGOPPresenter) against legacy-display-26C5035r.json
  2. AppleKeyStoreState (NativeKeyStoreEvents + NabuKeyStoreProbe27)
  3. SoftwareAES (NativeAES + NabuSoftwareAesProbe27) against software-aes-26C5035r.json
  4. NT36523 Touchscreen (NabuTouch) against IOHIDFamily-2238.120.5 + hid-device-26C5035r.json

Uses llvm-objcopy when present, and falls back to assembly-level __mod_init_func stripping +
.globl __GLOBAL__sub_I_* emission when llvm-objcopy is unavailable (e.g. macos-26-intel).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys


def run(cmd, **kw):
    return subprocess.check_output([str(x) for x in cmd], timeout=300, **kw)


def require(v, why):
    if not v:
        raise SystemExit(why)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def find_objcopy():
    extra = ('/opt/homebrew/opt/llvm/bin', '/opt/homebrew/opt/lld/bin',
             '/usr/local/opt/llvm/bin', '/usr/local/opt/lld/bin')
    return shutil.which('llvm-objcopy') or shutil.which('llvm-objcopy', path=os.pathsep.join(extra))


def discriminator(name):
    """clang ptrauth_string_discriminator: SipHash-2-4 with fixed key, modulo 0xffff, plus one."""
    mask = (1 << 64) - 1
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & mask  # noqa: E731
    key = bytes([0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79, 0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81, 0xd4])
    k0, k1 = struct.unpack('<2Q', key)
    v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1, 0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1]

    def rounds(n):
        for _ in range(n):
            v[0] = (v[0] + v[1]) & mask; v[1] = rotl(v[1], 13) ^ v[0]; v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & mask; v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask; v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask; v[1] = rotl(v[1], 17) ^ v[2]; v[2] = rotl(v[2], 32)

    data = name.encode()
    full = len(data) & ~7
    for i in range(0, full, 8):
        m = struct.unpack_from('<Q', data, i)[0]
        v[3] ^= m; rounds(2); v[0] ^= m
    b = len(data) << 56 & mask
    for i, c in enumerate(data[full:]):
        b |= c << (8 * i)
    v[3] ^= b; rounds(2); v[0] ^= b; v[2] ^= 0xff; rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]) % 0xffff + 1


def macho(data):
    """Load commands, segments and sections of an arm64e relocatable Mach-O object."""
    magic, cpu, _, _, count = struct.unpack_from('<5I', data)
    require(magic == 0xfeedfacf and cpu == 0x100000c, 'arm64 Mach-O object')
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
                sections.append({'name': data[at:at + 16].rstrip(b'\0').decode(), 'va': va, 'size': length,
                                 'fileoff': fileoff, 'command_offset': at})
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


def object_vtable(data, found, name, count):
    """[(symbol, signed word)] of the first count entries of vtable name (authenticated pointer relocations)."""
    va = next(v for n, v, _ in found if n == name)
    entries = {}
    for segment in macho(data)['segments']:
        for sec in segment['sections']:
            if sec['va'] <= va < sec['va'] + sec['size']:
                ro, rc = struct.unpack_from('<2I', data, sec['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', data, ro + i * 8)
                    if bits >> 27 & 1 and bits >> 25 & 3 == 3 and bits >> 28 == 11:
                        entries[sec['va'] + offset] = (found[bits & 0xffffff][0],
                                                       struct.unpack_from('<Q', data, sec['fileoff'] + offset)[0])
    return [entries.get(va + 16 + i * 8) for i in range(count)]


def make_late_object(command, cwd, source_name, obj_path, late_path, objcopy):
    """Strip __DATA,__mod_init_func and globalize __GLOBAL__sub_I_<source_name>."""
    init_sym = f'__GLOBAL__sub_I_{source_name}'
    if objcopy:
        run([objcopy, '--remove-section=__DATA,__mod_init_func',
             f'--globalize-symbol={init_sym}', obj_path, late_path])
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
        elif command[i] in ('-MF', '-MT', '-MQ', '-MJ'):
            i += 1
        elif command[i] in ('-MD', '-MMD', '-MP'):
            pass
        else:
            asm_cmd.append(command[i])
        i += 1
    res = subprocess.run(asm_cmd, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if res.returncode:
        raise SystemExit(res.stdout[-6000:])

    # init_sym ("__GLOBAL__sub_I_<name>") already carries Mach-O's leading underscore.
    label_re = re.compile(rf'^"?{re.escape(init_sym)}"?:(?:\s|$|;)')
    lines = asm.read_text(encoding='utf-8').splitlines()
    out_lines = []
    skip_mod_init = False
    globalized = False
    stripped = False
    for line in lines:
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
    if not globalized:
        matches = [l.strip() for l in lines if 'GLOBAL__sub_I' in l][:10]
        raise SystemExit(f'{asm}: failed to locate {init_sym}: (saw: {matches})')
    if not stripped:
        raise SystemExit(f'{asm}: failed to locate __DATA,__mod_init_func section')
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


def presenter_source(source):
    # The regular GOP client abandons a pending swap on detach. The A640
    # connection must do the same before releasing exclusive presenter ownership.
    anchor = '    void abandonSwap();'
    require(source.count(anchor) == 1, 'Unexpected NativeGOPPresenter close ABI')
    return source.replace(anchor, anchor + '''
public:
    void closeHandoff(IOService *client) {
        if (isOpen(client)) {
            abandonSwap();
            close(client);
        }
    }
private:''') + '''
extern "C" void nabu_gop_close(IOService *service, IOService *client) {
    if (NativeGOPPresenter *p=OSDynamicCast(NativeGOPPresenter,service))
        p->closeHandoff(client);
}
'''


def patch_nabu_dpu5(source):
    """Specialize the disposable GopFramebuffer tree, never the vendor checkout."""
    marker = '// nabu: DPU5 backend owns CTL and VIG programming'
    if marker in source:
        require('0x15018' not in source and 'mdp[kCtlFlush' not in source,
                'Incomplete nabu DPU5 patch')
        return source

    def change(old, new, count=1):
        nonlocal source
        require(source.count(old) == count, f'Review changed GopFramebuffer anchor: {old[:90]}')
        source = source.replace(old, new)

    change('static constexpr uint32_t kVig[2]={0x4000,0x6000},kCtlFlush=0x15018,kBootIova=0xb8000000U,kBootStride=0x2fa0;',
           marker + '\n    static constexpr uint32_t kVig[2]={0x4000,0x6000},kBootIova=0x9c000000U,kBootStride=6400;')
    change('!(native_ufs_dpu_state>>31)', 'native_ufs_dpu_state!=0x80000002U', 2)
    change('if(ops->start && ops->start(ops->context,w,h,',
           'if(ops->present && ops->pollLatched && ops->start && ops->start(ops->context,w,h,')
    change('        // Multi-layer gating: requires active backend',
           '''        if(!backendActive) {
            loop->removeEventSource(latchTimer);
            loop->removeEventSource(fenceTimer);
            OSSafeReleaseNULL(mdpMap);OSSafeReleaseNULL(latchTimer);OSSafeReleaseNULL(fenceTimer);
            mdp=nullptr;
            publishOneLayer();removeProperty("IOMFBDisableFlip");return;
        }
        // Multi-layer gating: requires active backend''')
    # Never consult SM8550 CTL before calling pollLatched, even for a trace field.
    change('''        const uint32_t flush=mdp[kCtlFlush/4];
        bool pending=(flush&0x3)!=0;''',
           '''        bool pending=true;''')
    change('traceId(latchRequest),flush,ns,shownSlot,pendingSlot',
           'traceId(latchRequest),pending?3u:0u,ns,shownSlot,pendingSlot')
    # An unsuccessful backend submission must not touch legacy MMIO or arm a latch.
    change('        shownStride=effStride;', '')
    change('                        lastBackendLayout=fl;', '                        shownStride=effStride;lastBackendLayout=fl;')
    change('void flip(uint32_t iova,uint32_t stride,const DirectSlot *slot=nullptr)',
           'bool flip(uint32_t iova,uint32_t stride,const DirectSlot *slot=nullptr)')
    change('''                        return;
                    }
                    hasBackendLayout=false;''',
           '''                        return true;
                    }
                    hasBackendLayout=false;''')
    start = source.index('        if(ubwc.active) {\n            // Never scan out compressed UBWC pixels')
    stop = source.index('    // Multi-layer DPU backend flip:', start)
    require('mdp[kCtlFlush/4]=0x3;' in source[start:stop], 'Missing legacy flip fallback')
    source = source[:start] + '''        return false;
    }
    void rejectNabuFlip(const OriginalLegacySwapRequest *request) {
        native_legacy_direct[7]=native_legacy_direct[7]+1;
        native_legacy_transfer_observed(kIOReturnNotReady,request,0);
        transferred=true;
        finishTransfer(request,true,mach_absolute_time());
    }
''' + source[stop:]
    for stride in ('stride', 'uint32_t(sourceStride)'):
        call = f'flip(directSlots[slot].iova,{stride},&directSlots[slot])'
        change(call + ';directBoot=false;',
               'if(!' + call + ') {rejectNabuFlip(request);return;}\n' +
               ('        ' if stride == 'stride' else '                ') + 'directBoot=false;')
    change('        flip(bootIova,bootStride);', '        if(!flip(bootIova,bootStride))return;')
    require('0x15018' not in source and 'kCtlFlush' not in source,
            'Unexpected SM8550 CTL reference after nabu adaptation')
    return source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=Path.cwd())
    parser.add_argument('--pagesize', default=os.environ.get('UNIXNU_PAGE_SIZE') or '4096')
    args, _ = parser.parse_known_args()

    PAGE_SIZE = int(args.pagesize)
    require(PAGE_SIZE in (4096, 16384), f'Unsupported --pagesize {PAGE_SIZE}')

    ROOT = args.tree.resolve()
    DEVICE = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(ROOT / 'scripts'))
    from kernel_target import ARCH, IOS_VERSION, TRIPLE

    BUILD = os.environ.get('UNIXNU_IPSW_BUILD') or '26C5035r'
    MACOS = os.environ.get('UNIXNU_XNU_TARGET') == 'macosx'
    require(ARCH == 'arm64e' and IOS_VERSION.split('.')[0] == '27' and (BUILD, MACOS) == ('26C5035r', True),
            f'Unsupported target: ARCH={ARCH} IOS={IOS_VERSION} BUILD={BUILD} MACOS={MACOS}')

    OUT = ROOT / 'build/native-legacy-display'
    OUT.mkdir(parents=True, exist_ok=True)
    objcopy = find_objcopy()
    print(f'nabu-legacy-display-27: pagesize={PAGE_SIZE} objcopy={objcopy or "asm-fallback"}', flush=True)

    # 1. Generate OriginalLegacyFramebufferABI.h from legacy-display-26C5035r.json
    ABI_PATH = Path(__file__).resolve().with_name(f'legacy-display-{BUILD}.json')
    abi = json.loads(ABI_PATH.read_text())
    BASE = abi.get('base_slots', 168)
    slide = int(abi['collection_slide'], 16)
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    D, R, N = abi['display'], abi['request'], abi.get('notify', {})
    PROTOTYPES = abi['prototypes']
    by_slot = {slot: name for name, slot in abi['methods'].items()}
    PURE_TARGET = int(abi['pure_target'], 16)
    pure = {i for i, (t, _) in enumerate(slots) if t == PURE_TARGET}

    renames = []
    for base, (name, suffix) in abi['names'].items():
        mangled = f'_ZN25IOMobileFramebufferLegacy{len(name)}{name}{suffix}'
        slot = abi['methods'].get(base) or int(base[len('opaque'):])
        require(discriminator(mangled) == slots[slot][1], f'Reviewed name {name} diversity mismatch at slot {slot}')
        renames.append(f'#define {base} {name}\n')
    leaves = ' '.join(f'LEAF({i})' for i in abi['leaves'])
    macos_constants = (
        '#define NATIVE_LEGACY_MACOS 1\n'
        f"static constexpr unsigned kLegacyCurrentSwap={D['current']};\n"
        f"static constexpr unsigned kRequestDropReasons={R.get('drop_reasons', 0)},kRequestSwapInfoA={R.get('swap_info_a', 0)},kRequestSwapInfoB={R.get('swap_info_b', 0)};\n"
        f"static constexpr unsigned kLegacySwapInfoTime={D.get('swap_info_time', 0)},kLegacySwapInfoHeld={D.get('swap_info_held', 0)};\n"
        f"static constexpr unsigned kNotifyAsyncReference={N.get('async_reference', 0)},kNotifyMask={N.get('mask', 0)},kNotifyLastTime={N.get('last_time', 0)};\n"
    )
    protection_define = '#define NATIVE_LEGACY_PROTECTION_BITS 1\n' if 'protectionBits' in abi['methods'] else ''
    cancel_define = '#define NATIVE_LEGACY_CLEAR_SWAP_QUEUE 1\n' if 'clear_up_swap_queue_gated' in abi['methods'] else '#define NATIVE_LEGACY_CANCEL_SWAPS 1\n'
    header = f'''// SPDX-License-Identifier: BSD-2-Clause-Patent
// Generated from {ABI_PATH.name} for nabu macOS 27.3 ({BUILD}, arm64e, {PAGE_SIZE}B pages).
#pragma once
#include <IOKit/IOService.h>
#include <libkern/libkern.h>
extern "C" OSObject *native_legacy_default_surface_create(OSObject *,uint32_t,uint32_t);
struct OriginalLegacySwapRequest;
struct OriginalLegacyStateRequest {{uint32_t skipRequested,requested,skipPowered,powered;uint8_t changed;uint8_t pad[11];}};
static constexpr unsigned kLegacyVsyncClients={D['vsync_clients']};
static constexpr unsigned kRequestRect0={R['rect0']},kRequestRect1={R['rect1']},kRequestMasks={R['masks']},kRequestOptions={R['options']},kRequestDims={R['dims']},kRequestSurfaces={R['surfaces']},kRequestNext={R['next']};
#define NATIVE_LEGACY_LEAVES(LEAF) {leaves}
#define NATIVE_LEGACY_DEFAULT_SURFACE 1
{cancel_define}{protection_define}{macos_constants}static constexpr unsigned kLegacyDefaultSurface={D['default_surface']};
{''.join(renames)}class IOMobileFramebufferLegacy : public IOService {{
 OSDeclareAbstractStructors(IOMobileFramebufferLegacy)
 unsigned char originalPrivate[{abi['instance_size']}-sizeof(IOService)];
public:
 bool installDefaultSurface(uint32_t width,uint32_t height) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  OSObject *root=nullptr,*surface=nullptr;
  memcpy(&surface,self+kLegacyDefaultSurface,sizeof(surface));
  if(surface)return true;
  memcpy(&root,self+{D['surface_root']},sizeof(root));
  if(!root)return false;
  surface=native_legacy_default_surface_create(root,width,height);
  if(!surface)return false;
  memcpy(self+kLegacyDefaultSurface,&surface,sizeof(surface));
  return true;
 }}
 void installBootDimensions(uint32_t width,uint32_t height) {{
  memcpy(reinterpret_cast<unsigned char *>(this)+{D['width']},&width,4);memcpy(reinterpret_cast<unsigned char *>(this)+{D['height']},&height,4);
 }}
 const OriginalLegacySwapRequest *pendingSwapRequest() const {{
  const OriginalLegacySwapRequest *request=nullptr;
  memcpy(&request,reinterpret_cast<const unsigned char *>(this)+{D['head']},sizeof(request));return request;
 }}
 const OriginalLegacySwapRequest *queuedAfter(const OriginalLegacySwapRequest *request) const {{
  if(!request)return nullptr;
  const OriginalLegacySwapRequest *next=nullptr;
  memcpy(&next,reinterpret_cast<const unsigned char *>(request)+kRequestNext,sizeof(next));return next;
 }}
 bool activateOnlyPendingSwap(const OriginalLegacySwapRequest *request) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  auto bytes=reinterpret_cast<const unsigned char *>(request);
  const void *current=nullptr,*head=nullptr,*tail=nullptr,*next=nullptr,*previous=nullptr;
  memcpy(&current,self+{D['current']},8);memcpy(&head,self+{D['head']},8);memcpy(&tail,self+{D['tail']},8);
  if(!request || current || head!=request)return false;
  memcpy(&next,bytes+{R['next']},8);memcpy(&previous,bytes+{R['prev']},8);
  if(previous!=self+{D['head']})return false;
  if(next) {{
   const void *link=self+{D['head']};
   memcpy(const_cast<unsigned char *>(reinterpret_cast<const unsigned char *>(next))+{R['prev']},&link,8);
  }} else if(tail!=bytes+{R['next']})return false;
  memcpy(self+{D['current']},&request,8);
  if(next) {{memcpy(self+{D['head']},&next,8);}}
  else {{const void *empty=nullptr,*emptyTail=self+{D['head']};memcpy(self+{D['head']},&empty,8);memcpy(self+{D['tail']},&emptyTail,8);}}
  return true;
 }}
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 void systemWillShutdown(IOOptionBits) override;
 IOService *probe(IOService *,SInt32 *) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn newUserClient(task_t,void *,UInt32,IOUserClient **) override;
 IOReturn setPowerState(unsigned long,IOService *) override;
'''
    for i in range(BASE, len(slots)):
        if i in by_slot:
            header += f' virtual {PROTOTYPES[by_slot[i]]};\n'
        elif i in pure:
            header += f' virtual __attribute__((noreturn)) void opaque{i}()=0;\n'
        else:
            header += f' virtual __attribute__((deprecated("Unclassified ABI: never call from source"))) void opaque{i}();\n'
    header += f'}};\nstatic_assert(sizeof(IOMobileFramebufferLegacy)=={abi["instance_size"]},"Actual original instance extent");\n'
    (OUT / 'OriginalLegacyFramebufferABI.h').write_text(header)

    # Compile NativeLegacyDisplay with nabu-legacy-display-macos27.patch applied
    # (SM8150 DPU5 3-buffer scanout, 120Hz HW VBlank, DMA2 HW cursor, A2D 270deg rotation).
    legacy_dir = ROOT / 'drivers/GopFramebuffer'
    legacy = legacy_dir / 'NativeLegacyDisplay.cpp'
    display_patch = DEVICE / 'patches/display/nabu-legacy-display-macos27.patch'
    require(display_patch.is_file(), f'Missing {display_patch}')
    applied_display_patch = False
    if subprocess.run(['git', '-C', str(legacy_dir), 'apply', '--reverse', '--check', str(display_patch)],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        run(['git', '-C', str(legacy_dir), 'apply', '--check', str(display_patch)])
        run(['git', '-C', str(legacy_dir), 'apply', str(display_patch)])
        applied_display_patch = True
    patched = legacy.read_text(encoding='utf-8')
    print('nabu: applied nabu-legacy-display-macos27.patch for DPU5 3-buf/VBlank/cursor/rotation', flush=True)
    try:
        print(run(['python3', ROOT / 'scripts/build-arm-driver.py', 'NativeLegacyDisplay'], text=True), end='')
    finally:
        if applied_display_patch:
            subprocess.run(['git', '-C', str(legacy_dir), 'apply', '--reverse', str(display_patch)], check=False)
    obj = OUT / 'NativeLegacyDisplay.o'
    raw = obj.read_bytes()
    symbols = object_symbols(raw)
    compiled = object_vtable(raw, symbols, '__ZTV19NativeLegacyDisplay', len(slots) + 1)
    require(all(compiled[:len(slots)]) and compiled[len(slots)] is None, f'Exact owned {len(slots)}-entry vtable')
    for i, (name, word) in enumerate(compiled[:len(slots)]):
        require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == slots[i][1],
                f'Slot {i} ({name}) PAC diversity mismatch (expected {slots[i][1]:#x})')
    legacy_family = range(*(int(x, 16) for x in abi['family_text']))
    bindings = {name: int(va, 16) + slide for name, va in abi['bindings'].items()}
    owned, native = [], []
    for i, (name, _) in enumerate(compiled[:len(slots)]):
        if name.startswith(('__ZN19NativeLegacyDisplay', '__ZNK19NativeLegacyDisplay')):
            owned.append(i)
        elif '25IOMobileFramebufferLegacy' in name:
            require(i not in pure, f'Unresolved original abstract target at slot {i}')
            require(bindings.get(name, slots[i][0] + slide) == slots[i][0] + slide, 'One original address per name')
            bindings[name] = slots[i][0] + slide
        else:
            require(i < BASE and slots[i][0] not in legacy_family, f'Slot {i} ({name}) inherited unchanged')
            native.append(i)
    require(pure <= set(owned), 'Every original abstract slot is implemented')
    undefined = {n for n, _, k in symbols if k == 1 and 'IOMobileFramebufferLegacy' in n}
    require(undefined <= set(bindings), 'Unbound original-class imports: ' + ', '.join(sorted(undefined - set(bindings))))

    r = json.loads((ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    sdk = run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    macsdk = run(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip()

    def cpp_cmd(src, dst, extra=()):
        cmd, argv, i = [], r['arguments'], 0
        while i < len(argv):
            value = argv[i]
            if value == r['file']:
                cmd.append(str(src))
            elif value == '-o':
                cmd += ['-o', str(dst)]
                i += 1
            elif value in ('-MF', '-MT', '-MJ'):
                i += 1
            elif value == '-Xclang' and argv[i + 1].startswith('-W'):
                i += 1
            elif not value.startswith('-W'):
                cmd.append(value)
            i += 1
        cmd += ['-Os', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-Wno-unnecessary-virtual-specifier',
                '-Wno-c99-designator', '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',
                '-I', str(ROOT / '.cache/xnu-work/osfmk'), *extra]
        return cmd

    def compile_cpp(src, dst, extra=()):
        cmd = cpp_cmd(src, dst, extra)
        run(cmd, cwd=r['directory'])
        return cmd

    late = make_late_object(json.loads((OUT / 'compile-command.json').read_text()),
                            r['directory'], 'NativeLegacyDisplay.cpp', obj, OUT / 'NativeLegacyDisplay.late.o', objcopy)

    # 2. NativeGOPPresenter + NativeKeyStoreEvents
    gop_dir = ROOT / 'build/native-gop-presenter'
    gop_dir.mkdir(parents=True, exist_ok=True)
    gop_src = ROOT / 'drivers/GopFramebuffer/NativeGOPPresenter.cpp'
    staged = gop_dir / gop_src.name
    staged.write_text(presenter_source(gop_src.read_text(encoding='utf-8')), encoding='utf-8')
    gop_cmd = compile_cpp(staged, gop_dir / 'NativeGOPPresenter.o', ('-I', str(gop_src.parent)))
    (gop_dir / 'compile-command.json').write_text(json.dumps(gop_cmd, indent=2))
    gop_late = make_late_object(gop_cmd,
                                r['directory'], 'NativeGOPPresenter.cpp',
                                gop_dir / 'NativeGOPPresenter.o', gop_dir / 'NativeGOPPresenter.late.o', objcopy)

    print(run(['python3', ROOT / 'scripts/build-arm-driver.py', 'NativeKeyStoreEvents'], text=True), end='')
    aks_dir = ROOT / 'build/apple-key-store-state'
    keyevents_late = make_late_object(json.loads((aks_dir / 'compile-command.json').read_text()),
                                      r['directory'], 'NativeKeyStoreEvents.cpp',
                                      aks_dir / 'NativeKeyStoreEvents.o', aks_dir / 'NativeKeyStoreEvents.late.o', objcopy)

    # 3. Board probes & strong stubs (no undefined weak_import -> no chained-fixup imports)
    probe_src = DEVICE / 'package/NabuLegacyDisplayProbe27.cpp'
    compile_cpp(probe_src, OUT / 'NabuLegacyDisplayProbe27.o')

    dpu_vblank_src = DEVICE / 'package/NabuDpuVblank.cpp'
    compile_cpp(dpu_vblank_src, OUT / 'NabuDpuVblank.o', ('-mgeneral-regs-only',))

    cpufreq_src = DEVICE / 'package/NabuCpuFreq.cpp'
    compile_cpp(cpufreq_src, OUT / 'NabuCpuFreq.o')

    ks_probe_src = DEVICE / 'package/NabuKeyStoreProbe27.cpp'
    compile_cpp(ks_probe_src, OUT / 'NabuKeyStoreProbe27.o', ('-I', str(DEVICE / 'package'), '-I', str(ROOT / 'drivers/AppleKeyStoreState')))

    support = OUT / 'LegacyDisplaySupport27.cpp'
    support.write_text('''// SPDX-License-Identifier: BSD-2-Clause-Patent
// Generated by build-nabu-legacy-display-27.py.
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
extern "C" IOMemoryDescriptor *native_legacy_surface_descriptor(OSObject *);
extern "C" OSObject *native_legacy_surface_create(OSObject *,void *,OSDictionary *);
extern "C" IOReturn native_legacy_surface_allocate(OSObject *);
extern "C" uint64_t native_legacy_surface_width(OSObject *),native_legacy_surface_height(OSObject *);
extern "C" uint64_t native_legacy_surface_stride(OSObject *);
extern "C" uint32_t native_legacy_surface_format(OSObject *),native_legacy_surface_planes(OSObject *);
extern "C" OSObject *native_legacy_default_surface_create(OSObject *root,uint32_t width,uint32_t height) {
    if(!root || !width || !height || width>16384 || height>16384)return nullptr;
    const uint64_t stride=(uint64_t(width)*4+127)&~uint64_t(127);
    const uint64_t bytes=(stride*height+16383)&~uint64_t(16383);
    OSDictionary *properties=OSDictionary::withCapacity(6);
    if(!properties)return nullptr;
    const char *keys[]={"IOSurfaceWidth","IOSurfaceHeight","IOSurfaceBytesPerRow",
                        "IOSurfaceBytesPerElement","IOSurfacePixelFormat","IOSurfaceAllocSize"};
    const uint64_t values[]={width,height,stride,4,0x42475241,bytes};
    bool valid=true;
    for(unsigned i=0;i<6 && valid;++i) {
        OSNumber *number=OSNumber::withNumber(values[i],64);
        valid=number && properties->setObject(keys[i],number);
        if(number)number->release();
    }
    OSObject *surface=valid?native_legacy_surface_create(root,nullptr,properties):nullptr;
    properties->release();
    if(!surface){printf("nabu-fb: default surface factory failed\\n");return nullptr;}
    IOReturn status=native_legacy_surface_allocate(surface);
    IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);
    valid=status==kIOReturnSuccess && memory && memory->getLength()>=bytes &&
          native_legacy_surface_width(surface)==width && native_legacy_surface_height(surface)==height &&
          native_legacy_surface_stride(surface)==stride && native_legacy_surface_format(surface)==0x42475241 &&
          native_legacy_surface_planes(surface)==0;
    printf("nabu-fb: default surface %p status 0x%x valid %u %ux%u stride %llu bytes %llu\\n",
           surface,status,valid,width,height,stride,bytes);
    if(!valid){surface->release();return nullptr;}
    return surface;
}
extern "C" uint64_t native_legacy_surface_allocation(OSObject *surface) {
    IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);return memory?memory->getLength():0;
}
extern "C" {char boot_progress_ext[8][48];}
extern "C" int boot_progress_prepare_scanout(void) {return 1;}
extern "C" void boot_progress_cancel_scanout(void) {}
extern "C" void boot_progress_stage(const char *) {}
extern "C" int boot_progress_pulse_anchor(uintptr_t,uint64_t,unsigned,unsigned,unsigned) {return 0;}
extern "C" IOReturn sheng_backlight_set_level(int32_t);
extern "C" IOReturn qcom_dsi_backlight_set_level(int32_t level_q16) {return sheng_backlight_set_level(level_q16);}
extern "C" IOReturn qcom_dsi_backlight_set_nits(int32_t) {return kIOReturnUnsupported;}
// Strong no-op stubs for optional Adreno/DPU9 hooks referenced by GopFramebuffer/NativeLegacyDisplay.cpp
// (static arm64e kernel links reject undefined weak_import chained-fixup imports).
// Prototypes match GopFramebuffer/NativeLegacyDisplay.cpp and NativeGpuTrace.h exactly.
extern "C" void native_adreno_arm_display_watch(uint32_t, uint32_t, uint32_t, bool) {}
extern "C" bool native_adreno_both_rings_fences(uint32_t *r0_sub, uint32_t *r0_hw, uint32_t *r1_sub, uint32_t *r1_hw) {
    if (r0_sub) *r0_sub = 0;
    if (r0_hw) *r0_hw = 0;
    if (r1_sub) *r1_sub = 0;
    if (r1_hw) *r1_hw = 0;
    return false;
}
extern "C" void native_adreno_disarm_display_watch(void) {}
// The single-ring fence implementation lives in NabuLegacyDisplayProbe27.cpp.
extern "C" void native_adreno_register_display_wake(void (*)(void *), void *) {}
extern "C" bool native_adreno_ring_done_lockfree(uint32_t ring_done[2], uint32_t *recovery_epoch) {
    if (ring_done) { ring_done[0] = 0; ring_done[1] = 0; }
    if (recovery_epoch) *recovery_epoch = 0;
    return false;
}
extern "C" void native_adreno_scanout_released(void) {}
// No lock-free per-surface tracking on A640.
extern "C" bool native_dpu_query_ubwc_surface(uint64_t, uint32_t *, uint32_t *, uint32_t *, uint32_t *) {return false;}
extern "C" bool native_dpu_retain_ubwc_companion(uint64_t, IOMemoryDescriptor **, uint32_t *, uint32_t *, uint32_t *, uint32_t *) {return false;}
extern "C" void native_dpu_set_scanout_slot(unsigned, uint64_t) {}
extern "C" bool native_dpu_ubwc_companion_matches(uint64_t, const IOMemoryDescriptor *, bool) {return false;}
extern "C" bool native_dpu_ubwc_ready(void) {return false;}
extern "C" int native_gpu_trace_enabled(void) {return 0;}
extern "C" void native_gpu_trace_record(uint32_t, uint32_t, const uint64_t *, uint32_t) {}
extern "C" void sheng_display_standby_notify(bool) {}
extern "C" void sheng_display_standby_wait_awake(void) {}
extern "C" void sheng_gpu_note_display_wait(void) {}
''' + ('''extern "C" uint64_t native_legacy_surface_plane_offset(OSObject *,uint32_t) {return 0;}
extern "C" uint64_t native_legacy_surface_plane_stride(OSObject *,uint32_t) {return 0;}
extern "C" uint64_t native_legacy_surface_plane_width(OSObject *,uint32_t) {return 0;}
extern "C" uint64_t native_legacy_surface_plane_height(OSObject *,uint32_t) {return 0;}
extern "C" uint64_t native_legacy_surface_plane_element(OSObject *,uint32_t) {return 0;}
extern "C" uint64_t native_legacy_surface_plane_size(OSObject *,uint32_t) {return 0;}
extern "C" OSObject *native_legacy_surface_copy_value(OSObject *,const char *,uint32_t *) {return nullptr;}
''' if '_native_legacy_surface_plane_offset' not in abi['bindings'] else ''))
    compile_cpp(support, OUT / 'LegacyDisplaySupport27.o')

    # Emit IOMobileFramebufferLegacy bindings
    DATA = {'__ZN25IOMobileFramebufferLegacy10gMetaClassE', '__ZTV25IOMobileFramebufferLegacy'}
    text, addresses = '.text\n.p2align 2\n', ''
    for name, va in sorted(bindings.items()):
        if name in DATA:
            addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    (OUT / 'original-bindings.S').write_text(text)
    (OUT / 'original-addresses.S').write_text(addresses)
    for stem in ('original-bindings', 'original-addresses'):
        run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', OUT / (stem + '.S'), '-o', OUT / (stem + '.o')])

    # 4. SoftwareAES (NativeAES + NabuSoftwareAesProbe27)
    AES_OUT = OUT / 'software-aes'
    AES_OUT.mkdir(parents=True, exist_ok=True)
    AES_ABI_PATH = Path(__file__).resolve().with_name(f'software-aes-{BUILD}.json')
    aes_abi = json.loads(AES_ABI_PATH.read_text())
    require(aes_abi['kernelcache_sha256'] == abi['kernelcache_sha256'], 'AES fixture kernelcache_sha256 mismatch')
    require(int(aes_abi['instance_size'], 16) == 0x120, 'IOAESAccelerator instance size mismatch')
    aes_cmd = compile_cpp(ROOT / 'drivers/SoftwareAES/NativeAES.cpp', AES_OUT / 'NativeAES.o', ('-DNATIVE_AES_DARWIN26=1',))
    aes_raw = (AES_OUT / 'NativeAES.o').read_bytes()
    aes_found = object_symbols(aes_raw)
    aes_slots = [(int(t, 16), int(d, 16)) for t, d in aes_abi['slots']]
    aes_pure = int(aes_abi['pure_target'], 16)
    aes_bindings = {n: int(v, 16) + slide for n, v in aes_abi['bindings'].items()}
    aes_vt = '__ZTV9NativeAES'
    aes_family = ('19IOCryptoAccelerator', '16IOAESAccelerator')
    aes_entries = object_vtable(aes_raw, aes_found, aes_vt, len(aes_slots) + 1)
    require(all(aes_entries[:len(aes_slots)]) and not aes_entries[len(aes_slots)], f'{aes_vt}: exact {len(aes_slots)} entries')
    aes_own = ('__ZN9NativeAES', '__ZNK9NativeAES')
    for i, (name, word) in enumerate(aes_entries[:len(aes_slots)]):
        require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == aes_slots[i][1],
                f'{aes_vt} slot {i} ({name}) diversity mismatch')
        if name.startswith(aes_own):
            continue
        if any(c in name for c in aes_family):
            require(aes_slots[i][0] != aes_pure, f'{aes_vt} slot {i}: abstract slot not implemented')
            require(aes_bindings.setdefault(name, aes_slots[i][0] + slide) == aes_slots[i][0] + slide, f'{name} address mismatch')
        else:
            require(i < BASE, f'{aes_vt} slot {i} ({name}) outside IOService slots')
    aes_used = {n for n, _, k in aes_found if k == 1 and any(c in n for c in aes_family)}
    require(not (aes_used - set(aes_bindings)), f'Unbound AES imports: {sorted(aes_used - set(aes_bindings))}')
    aes_used |= {e[0] for e in aes_entries[:len(aes_slots)] if not e[0].startswith(aes_own) and any(c in e[0] for c in aes_family)}
    aes_text, aes_addresses = '.text\n.p2align 2\n', ''
    for name in sorted(aes_used):
        va = aes_bindings[name]
        if name.endswith('10gMetaClassE') or name.startswith('__ZTV'):
            aes_addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            aes_addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            aes_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    (AES_OUT / 'aes-bindings.S').write_text(aes_text)
    (AES_OUT / 'aes-addresses.S').write_text(aes_addresses)
    for stem in ('aes-bindings', 'aes-addresses'):
        run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', AES_OUT / (stem + '.S'), '-o', AES_OUT / (stem + '.o')])
    aes_late = make_late_object(aes_cmd, r['directory'], 'NativeAES.cpp',
                                AES_OUT / 'NativeAES.o', AES_OUT / 'NativeAES.late.o', objcopy)
    aes_probe_src = DEVICE / 'package/NabuSoftwareAesProbe27.cpp'
    compile_cpp(aes_probe_src, AES_OUT / 'NabuSoftwareAesProbe27.o')
    print(f'AES: {len(aes_used)} original bindings, {aes_vt} matches all {len(aes_slots)} diversities', flush=True)

    # 5. NT36523 Touchscreen (NabuTouch.cpp) against public IOHIDFamily-2238.120.5 + hid-device-26C5035r.json
    HID_OUT = OUT / 'nabu-touch'
    HID_OUT.mkdir(parents=True, exist_ok=True)
    HID_ABI_PATH = Path(__file__).resolve().with_name(f'hid-device-{BUILD}.json')
    hid_abi = json.loads(HID_ABI_PATH.read_text())
    require(hid_abi['kernelcache_sha256'] == abi['kernelcache_sha256'], 'HID fixture kernelcache_sha256 mismatch')
    hid_slots = [(int(t, 16), int(d, 16)) for t, d in hid_abi['slots']]
    hid_pure = {i for i, (t, _) in enumerate(hid_slots) if t == PURE_TARGET}

    hid_refer = (ROOT / 'refer/IOHIDFamily').resolve()
    require((hid_refer / 'IOHIDFamily/IOHIDDevice.h').is_file(), f'IOHIDFamily headers missing at {hid_refer}')
    hid_inc = HID_OUT / 'include'
    for src_dir, rel in ((hid_refer / 'IOHIDFamily', 'IOKit/hid'),
                         (hid_refer / 'IOHIDSystem/IOKit/hidsystem', 'IOKit/hidsystem')):
        dst_dir = hid_inc / rel
        dst_dir.mkdir(parents=True, exist_ok=True)
        for p in sorted(src_dir.glob('*.h')):
            shutil.copyfile(p, dst_dir / p.name)
    sdk_kernel = f'{macsdk}/System/Library/Frameworks/Kernel.framework/Versions/A/Headers'
    touch_src = DEVICE / 'platform/NabuTouch.cpp'
    touch_cmd = compile_cpp(touch_src, HID_OUT / 'NabuTouch.o',
                            ('-DNABU_TOUCH_SOURCE_API=1', '-I', str(hid_inc), '-idirafter', sdk_kernel))
    touch_raw = (HID_OUT / 'NabuTouch.o').read_bytes()
    touch_found = object_symbols(touch_raw)
    touch_vt = '__ZTV12NabuTouchHid'
    hid_bindings = {n: int(v, 16) + slide for n, v in hid_abi['bindings'].items()}
    by_div = {}
    for idx, (_, d) in enumerate(hid_slots):
        by_div.setdefault(d, []).append(idx)
    slot_of = {}
    touch_entries = object_vtable(touch_raw, touch_found, touch_vt, len(hid_slots))
    require(all(touch_entries), f'{touch_vt}: at least {len(hid_slots)} IOHIDDevice entries')
    for idx, entry in enumerate(touch_entries):
        if entry and '11IOHIDDevice' in entry[0]:
            require(slot_of.setdefault(entry[0], idx) == idx, f'{entry[0]}: one slot in {touch_vt}')
    for name in sorted({n for n, _, k in touch_found if k == 1 and '11IOHIDDevice' in n} - set(hid_bindings)):
        if name in slot_of:
            slot = slot_of[name]
        else:
            matches = by_div.get(discriminator(name[1:]), [])
            require(len(matches) == 1, f'{name}: one original IOHIDDevice slot with its discriminator')
            slot = matches[0]
        require(slot not in hid_pure, f'{name}: abstract original slot')
        hid_bindings[name] = hid_slots[slot][0] + slide
    for idx, (name, word) in enumerate(touch_entries):
        require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == hid_slots[idx][1],
                f'{touch_vt} slot {idx} ({name}) diversity mismatch (expected {hid_slots[idx][1]:#x})')
        if '11IOHIDDevice' in name:
            require(hid_bindings.get(name) == hid_slots[idx][0] + slide, f'{touch_vt} slot {idx} ({name}) address mismatch')
    HID_DATA = {'__ZN11IOHIDDevice10gMetaClassE', '__ZTV11IOHIDDevice'}
    hid_text, hid_addresses = '.text\n.p2align 2\n', ''
    for name, va in sorted(hid_bindings.items()):
        if name in HID_DATA:
            hid_addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            hid_addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            hid_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    (HID_OUT / 'hid-bindings.S').write_text(hid_text)
    (HID_OUT / 'hid-addresses.S').write_text(hid_addresses)
    for stem in ('hid-bindings', 'hid-addresses'):
        run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', HID_OUT / (stem + '.S'), '-o', HID_OUT / (stem + '.o')])
    touch_late = make_late_object(touch_cmd, r['directory'], 'NabuTouch.cpp',
                                  HID_OUT / 'NabuTouch.o', HID_OUT / 'NabuTouch.late.o', objcopy)
    print(f'HID: {len(hid_bindings)} original IOHIDDevice bindings, {touch_vt} matches all {len(hid_slots)} diversities', flush=True)

    # 6. Pack libNativeLegacyDisplay.late.a & write build-report.json
    archive = OUT / 'libNativeLegacyDisplay.late.a'
    archive.unlink(missing_ok=True)
    objects = [
        late, OUT / 'original-bindings.o', OUT / 'original-addresses.o',
        OUT / 'NabuLegacyDisplayProbe27.o', OUT / 'NabuDpuVblank.o', OUT / 'NabuCpuFreq.o', OUT / 'LegacyDisplaySupport27.o',
        gop_late, OUT / 'NabuKeyStoreProbe27.o', keyevents_late,
        aes_late, AES_OUT / 'aes-bindings.o', AES_OUT / 'aes-addresses.o', AES_OUT / 'NabuSoftwareAesProbe27.o',
        touch_late, HID_OUT / 'hid-bindings.o', HID_OUT / 'hid-addresses.o',
    ]
    run(['xcrun', 'ar', 'rcs', archive, *objects])

    sources = [
        ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplay.cpp',
        ROOT / 'drivers/GopFramebuffer/NativeLegacyRequest.h',
        gop_src, staged,
        ROOT / 'drivers/GopFramebuffer/NativeGOPWire.h',
        ROOT / 'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp',
        ROOT / 'drivers/SoftwareAES/NativeAES.cpp',
        ROOT / 'drivers/SoftwareAES/OriginalAESABI.h',
        probe_src, dpu_vblank_src, display_patch, DEVICE / 'package/NabuGopFence.h', cpufreq_src, ks_probe_src, DEVICE / 'package/AksDiagExport.h',
        aes_probe_src, touch_src, DEVICE / "package/NabuPerf.h",
        ABI_PATH, AES_ABI_PATH, HID_ABI_PATH,
    ]

    def source_name(path):
        try:
            return str(path.resolve().relative_to(ROOT))
        except ValueError:
            return str(path.resolve())

    (OUT / 'build-report.json').write_text(json.dumps(dict(
        page_size=PAGE_SIZE,
        source_sha256={source_name(p): sha(p) for p in sources},
        compiled_display_source_sha256=hashlib.sha256(patched.encode()).hexdigest(),
        generated_abi_sha256=sha(OUT / 'OriginalLegacyFramebufferABI.h'),
        kernelcache_sha256=abi['kernelcache_sha256'],
        compiled_object_sha256=sha(obj),
        archive_sha256=sha(archive),
        bindings={n: hex(v) for n, v in bindings.items()},
        virtual_entries=len(slots),
        owned_entries=owned,
        inherited_native_entries=native,
        original_bindings='fixed-collection-addresses',
        original_instructions_modified=False,
    ), indent=2) + '\n')
    print(f'nabu-legacy-display-27: built {archive} ({archive.stat().st_size} bytes, {len(owned)} owned, {len(native)} native, {len(bindings)} display bindings)', flush=True)


if __name__ == '__main__':
    main()
