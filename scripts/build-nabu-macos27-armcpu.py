#!/usr/bin/env python3
"""Build ArmCpu for SM8150 (Xiaomi Pad 5, nabu) on macOS 27.3 (arm64e).

SM8150 wires the ARM architected virtual timer PPI to GIC INTID 19 (verified on
hardware and recorded in sm8150.dtsi as unixnu,virtual-timer-intid = <19>),
whereas upstream ArmCpu hardcodes PPI 27. Without enabling and dispatching
INTID 19, no rtclock_intr() timer ticks fire on nabu, causing IOSleep/IODelay
and NativeUfs's ordered root window publisher (SystemOS -> App -> OS) to hang.

This builder patches a staging copy of drivers/ArmCpu/ArmCpu.cpp to:
  - Default gVirtualTimerPpi to 19 (SM8150), with optional override from
    /arm-io/intc/virtual-timer-intid (u32 in [16, 31]) or boot-arg
    armcpu-timer-intid=<N>.
  - Compute ISENABLER0 (1U | (1U << gVirtualTimerPpi)) and the GICR_IPRIORITYR
    word (priority 0x60 for the virtual timer PPI, 0x80 for others) dynamically.
  - Dispatch gVirtualTimerPpi in ArmCpu::interrupt() and platform sleep wait.
  - Emit a one-line printf breadcrumb showing the active timer INTID.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys


def replace_exact(text, old, new, label, count=1):
    actual = text.count(old)
    if actual != count:
        raise SystemExit(f'{label}: expected {count} occurrence(s), found {actual}: {old[:90]!r}')
    return text.replace(old, new)


def patch_sm8150_armcpu(text):
    text = replace_exact(
        text,
        'static const uint32_t kVirtualTimerPpi = 27;\n',
        'static uint32_t gVirtualTimerPpi = 19;\n',
        'ArmCpu.cpp gVirtualTimerPpi',
    )
    text = replace_exact(
        text,
        '// Redistributor ISENABLER0: the kernel\'s SGI 0 and virtual timer PPI 27.\n'
        'static const uint32_t kSgiPpiEnable = 1U | (1U << 27);\n',
        '// Redistributor ISENABLER0: the kernel\'s SGI 0 and virtual timer PPI (SM8150 default 19).\n'
        'static uint32_t kSgiPpiEnable = 1U | (1U << 19);\n'
        'static inline uint32_t armcpuTimerPriorityWord (unsigned offset)\n'
        '{\n'
        '  const unsigned wordOff = 0x400U + ((gVirtualTimerPpi & ~3U));\n'
        '  if (offset != wordOff) return 0x80808080U;\n'
        '  const unsigned shift = (gVirtualTimerPpi & 3U) * 8U;\n'
        '  return (0x80808080U & ~(0xffU << shift)) | (0x60U << shift);\n'
        '}\n',
        'ArmCpu.cpp kSgiPpiEnable + priority helper',
    )
    text = replace_exact(
        text,
        '  armcpu_gic_stride = static_cast<uint32_t> (gRedistStride);\n',
        '  {\n'
        '    uint32_t timerIntid = 19;\n'
        '    OSData *timerProp = OSDynamicCast (OSData, gic->getProperty ("virtual-timer-intid"));\n'
        '    if (timerProp != nullptr && timerProp->getLength () == sizeof (uint32_t)) {\n'
        '      uint32_t propVal = 0;\n'
        '      memcpy (&propVal, timerProp->getBytesNoCopy (), sizeof (propVal));\n'
        '      if (propVal >= 16U && propVal < 32U) timerIntid = propVal;\n'
        '    }\n'
        '    uint32_t argVal = 0;\n'
        '    if (PE_parse_boot_argn ("armcpu-timer-intid", &argVal, sizeof (argVal)) &&\n'
        '        argVal >= 16U && argVal < 32U) {\n'
        '      timerIntid = argVal;\n'
        '    }\n'
        '    gVirtualTimerPpi = timerIntid;\n'
        '    kSgiPpiEnable = 1U | (1U << timerIntid);\n'
        '    printf ("ArmCpu: SM8150 virtual timer INTID=%u (ISENABLER0=%08x)\\n",\n'
        '            gVirtualTimerPpi, kSgiPpiEnable);\n'
        '  }\n'
        '  armcpu_gic_stride = static_cast<uint32_t> (gRedistStride);\n',
        'ArmCpu.cpp mapGic timer INTID',
    )
    text = replace_exact(
        text,
        '    write32 (sgi, offset, offset == 0x418 ? 0x60808080U : 0x80808080U);\n',
        '    write32 (sgi, offset, armcpuTimerPriorityWord (offset));\n',
        'ArmCpu.cpp wakeRedistributor priority',
    )
    text = replace_exact(
        text,
        '        write32 (sgi, off, off == 0x418 ? 0x60808080U : 0x80808080U);\n',
        '        write32 (sgi, off, armcpuTimerPriorityWord (off));\n',
        'ArmCpu.cpp restoreGicAfterPowerdown priority',
    )
    text = replace_exact(
        text,
        '    if ((id & 0xffffff) == 27) {\n',
        '    if ((id & 0xffffff) == gVirtualTimerPpi) {\n',
        'ArmCpu.cpp interrupt dispatch',
    )
    text = replace_exact(
        text,
        '    if (intid == kVirtualTimerPpi) {\n',
        '    if (intid == gVirtualTimerPpi) {\n',
        'ArmCpu.cpp sleep timer dispatch',
    )
    text = replace_exact(
        text,
        'extern "C" char LowResetVectorBase[], LowResetVectorEnd[], ResetHandlerData[], const_boot_args[];\n',
        'extern "C" char LowResetVectorBase[], LowResetVectorEnd[], ResetHandlerData[], const_boot_args[], CpuDataEntries[];\n'
        'extern "C" uint64_t cpu_ttep;\n',
        'ArmCpu.cpp CpuDataEntries/cpu_ttep externs',
    )
    text = replace_exact(
        text,
        '  cleanToMemory (LowResetVectorBase, 0x10000);   // reset vector, start_cpu and the code up to the MMU enable\n'
        '  cleanToMemory (ResetHandlerData, 0x1000);\n'
        '  cleanToMemory (const_boot_args, 0x1000);\n',
        '  cleanToMemory (LowResetVectorBase, 0x10000);   // reset vector, start_cpu and the code up to the MMU enable\n'
        '  cleanToMemory (ResetHandlerData, 0x1000);\n'
        '  cleanToMemory (const_boot_args, 0x1000);\n'
        '  cleanToMemory (&cpu_ttep, sizeof (cpu_ttep));\n'
        '  cleanToMemory (CpuDataEntries, 0x1000);\n',
        'ArmCpu.cpp startCPU cache clean',
    )
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=Path.cwd())
    args = parser.parse_args()

    tree = args.tree.resolve()
    sys.path.insert(0, str(tree / 'scripts'))
    from kernel_target import TRIPLE, check_object

    upstream = tree / 'drivers/ArmCpu'
    if not (upstream / 'ArmCpu.cpp').is_file():
        raise SystemExit(f'ArmCpu source not found at {upstream}')

    out = tree / 'build/armcpu'
    src_dir = out / 'src'
    shutil.rmtree(src_dir, ignore_errors=True)
    src_dir.mkdir(parents=True, exist_ok=True)
    for name in ('ArmCpuSleep.h', 'ArmCpuPsciIdle.h'):
        src_hdr = upstream / name
        if src_hdr.is_file():
            shutil.copyfile(src_hdr, src_dir / name)

    source = src_dir / 'ArmCpu.cpp'
    source.write_text(patch_sm8150_armcpu((upstream / 'ArmCpu.cpp').read_text(encoding='utf-8')), encoding='utf-8')

    recipe = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    record = json.loads(recipe.read_text(encoding='utf-8').strip().rstrip(','))
    destination = out / 'ArmCpu.o'

    arguments = record['arguments']
    command = []
    index = 0
    while index < len(arguments):
        value = arguments[index]
        if value == record['file']:
            command.append(str(source))
        elif value == '-o':
            command.extend(['-o', str(destination)])
            index += 1
        elif value == '-Xclang' and arguments[index + 1].startswith('-W'):
            index += 1
        elif not value.startswith('-W'):
            command.append(value)
        index += 1
    command.extend([
        '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
        '-Wno-c99-designator', '-Wno-reorder-init-list',
        '-Wno-deprecated-enum-enum-conversion', '-Wno-unnecessary-virtual-specifier',
        '-I', str(src_dir),
        '-I', str(tree / '.cache/xnu-work/osfmk'),
    ])
    (out / 'compile-command.json').write_text(json.dumps(command, indent=2) + '\n', encoding='utf-8')
    result = subprocess.run(command, cwd=record['directory'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (out / 'compile.log').write_text(result.stdout, encoding='utf-8')
    if result.returncode:
        raise SystemExit(result.stdout[-4000:])

    check_object(destination.read_bytes(), 'ArmCpu')
    archive = out / 'libArmCpu.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), str(destination)], check=True)
    print(f'ArmCpu (SM8150 INTID=19): -Werror build and {TRIPLE} object audit passed', flush=True)


if __name__ == '__main__':
    main()
