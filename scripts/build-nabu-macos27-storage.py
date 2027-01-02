#!/usr/bin/env python3
"""Build the arm64e SM8150 (nabu) source UFS + VerifiedRoot + RamBlock archive for macOS 27.3.

Reuses UniXNU's upstream IOStorageFamily, ShengUfs (31f953f4), RamBlock (847e7207),
and VerifiedRoot (974f043d), applying clean SM8150 board adaptations:
  - Compatible: qcom,sm8150-ufshc / qcom,ufshc
  - GCC UFS offsets: SM8150 (gcc-sm8150.c; no separate memphy GDSC at 0x9e000)
  - SMMUv2: apps_smmu@0x15000000 size 0x100000, stream ID 0x300, firmware bypass reuse
  - GPT target partition is nabu_system. Android userdata is excluded.
  - Optional Data persistence and bounded nabu-ufs-log snapshots. Generic logMode stays off.
  - Deferred metaclass registration with pure-assembly fallback when llvm-objcopy is absent.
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


def load_helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def replace_exact(text, old, new, label, count=1):
    actual = text.count(old)
    if actual != count:
        raise SystemExit(f'{label}: expected {count} occurrence(s) of anchor, found {actual}: {old[:80]!r}')
    return text.replace(old, new)


SM8150_GCC_UFS_H = """// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8150 (nabu) GCC registers used by UFS, from Linux gcc-sm8150.c. Read-only.
#ifndef NATIVE_UFS_GCC_UFS_H
#define NATIVE_UFS_GCC_UFS_H

#define GCC_BASE                       0x00100000ULL
#define UFS_HC_BASE                    0x01d84000ULL
#define UFS_HC_SIZE                    0x3000ULL

#define GCC_UFS_PHY_GDSCR              0x77004
#define GCC_UFS_PHY_AXI_ENABLE         0x77010
#define GCC_UFS_PHY_AHB_ENABLE         0x77014
#define GCC_UFS_PHY_TX_SYMBOL0_ENABLE  0x77018
#define GCC_UFS_PHY_RX_SYMBOL0_ENABLE  0x7701c
#define GCC_UFS_PHY_UNIPRO_CORE_ENABLE 0x77058
#define GCC_UFS_PHY_ICE_CORE_ENABLE    0x7705c
#define GCC_UFS_PHY_PHY_AUX_ENABLE     0x77090
#define GCC_UFS_PHY_RX_SYMBOL1_ENABLE  0x770ac
#define GCC_AGGRE_UFS_PHY_AXI_ENABLE   0x770c0

#define GCC_UFS_BRANCH_ENABLE_BIT      0x1U
#endif
"""


def patch_sm8150_ufs(src_dir):
    """Apply SM8150 (nabu) hardware constants and GPT partition 'macos' targeting."""
    # 1. GccUfs.h -> SM8150 offsets
    (src_dir / 'GccUfs.h').write_text(SM8150_GCC_UFS_H, encoding='utf-8')

    # 2. SmmuTakeover.h -> 0x100000 SMMU window + firmware bypass bank reuse for SM8150
    smmu_path = src_dir / 'SmmuTakeover.h'
    smmu = smmu_path.read_text(encoding='utf-8')
    smmu = replace_exact(
        smmu,
        '(p.pages + banks) * 4096 > 0xd0000',
        '(p.pages + banks) * 4096 > 0x100000',
        'SmmuTakeover.h map size',
    )
    smmu = replace_exact(
        smmu,
        'const bool leftover = p.reuse && (sctlr || read(0x1000 + 4 * p.bank) != 0x10000 || (read(0x1800 + 4 * p.bank) & ~1U));',
        'const uint32_t cbar = read(0x1000 + 4 * p.bank), cba2r = read(0x1800 + 4 * p.bank);\n'
        '  const bool bypassReuse = !(sctlr & 1U) && (((cbar >> 16) & 3U) == 1U) && (cba2r & 1U);\n'
        '  const bool leftover = p.reuse && !bypassReuse;',
        'SmmuTakeover.h bypass reuse',
    )
    smmu = replace_exact(
        smmu,
        '  UfsSmmuPlan first = planUfsSmmuBank(stream, dma, bytes, read, startFromTop);\n'
        '  if (!first.error) return first;\n',
        '  UfsSmmuPlan first = planUfsSmmuBank(stream, dma, bytes, read, startFromTop);\n'
        '  if (!first.error) return first;\n'
        '  // SM8150 firmware can place stream 0x300 on a lower bank below the top search window.\n'
        '  if (!__builtin_strcmp(first.error, "conflicting UFS stream mapping") &&\n'
        '      (first.smr & 0x80000000U) && !((first.smr >> 16) & 0x7fffU) &&\n'
        '      ((first.s2cr >> 16) & 3U) == 0) {\n'
        '    unsigned banks = read(0x24) & 255U;\n'
        '    unsigned existingBank = first.s2cr & 255U;\n'
        '    if (existingBank > 0 && existingBank < banks) {\n'
        '      UfsSmmuPlan existing = planUfsSmmuBank(stream, dma, bytes, read, banks - 1 - existingBank);\n'
        '      if (!existing.error) return existing;\n'
        '    }\n'
        '  }\n',
        'SmmuTakeover.h existing bank lookup',
    )
    smmu = replace_exact(
        smmu,
        '  if (!p.reuse) write(cb, 0);\n'
        '  if (read(cb) != 0) return "SMMU bypass disable readback";\n'
        '  // Set VA64 before exposing a newly allocated stream. Repair an exclusive\n'
        '  // existing 32-bit bypass too; do not silently reuse the faulty state.\n'
        '  if (read(0x1800 + 4 * p.bank) != 1) write(0x1800 + 4 * p.bank, 1);\n'
        '  if (!p.reuse) write(0x1000 + 4 * p.bank, 0x10000);\n'
        '  if (read(0x1800 + 4 * p.bank) != 1 || read(0x1000 + 4 * p.bank) != 0x10000 || read(cb) != 0)\n'
        '    return "SMMU VA64 bypass readback";',
        '  if (!p.reuse) {\n'
        '    write(cb, 0);\n'
        '    if (read(cb) != 0) return "SMMU bypass disable readback";\n'
        '    if (read(0x1800 + 4 * p.bank) != 1) write(0x1800 + 4 * p.bank, 1);\n'
        '    write(0x1000 + 4 * p.bank, 0x10000);\n'
        '    if (read(0x1800 + 4 * p.bank) != 1 || read(0x1000 + 4 * p.bank) != 0x10000 || read(cb) != 0)\n'
        '      return "SMMU VA64 bypass readback";\n'
        '  } else {\n'
        '    // SM8150 firmware bypass bank reuse: preserve firmware-owned fields, verify bypass contract.\n'
        '    if ((read(cb) & 1U) ||\n'
        '        ((read(0x1000 + 4 * p.bank) >> 16) & 3U) != 1U ||\n'
        '        !(read(0x1800 + 4 * p.bank) & 1U))\n'
        '      return "SMMU reused bypass changed";\n'
        '  }',
        'SmmuTakeover.h configureUfsSmmu bypass reuse',
    )
    smmu_path.write_text(smmu, encoding='utf-8')

    # 2b. TransferPoll.h -> add hard poll bound so transfers always terminate even without timer IRQs
    poll_path = src_dir / 'TransferPoll.h'
    poll = poll_path.read_text(encoding='utf-8')
    poll = replace_exact(
        poll,
        'static constexpr uint32_t kUfsFatalStatus = 0x71880U;\n',
        'static constexpr uint32_t kUfsFatalStatus = 0x71880U;\n'
        'static constexpr uint32_t kUfsMaxPolls = 4000000U;\n',
        'TransferPoll.h kUfsMaxPolls',
    )
    poll = replace_exact(
        poll,
        '    ++state.polls;\n',
        '    ++state.polls;\n'
        '    if (state.polls >= kUfsMaxPolls) return UfsTransferEnd::Timeout;\n',
        'TransferPoll.h poll bound',
    )
    poll_path.write_text(poll, encoding='utf-8')

    # 2c. RootQueue.h -> replace blocking IODelay(10) in hostWaitRegister with counter-bounded nabuBusyWaitUs(10)
    queue_path = src_dir / 'RootQueue.h'
    queue = queue_path.read_text(encoding='utf-8')
    queue = replace_exact(
        queue,
        '  uint64_t deadline;\n'
        '  clock_interval_to_deadline (100, kMillisecondScale, &deadline);\n'
        '  do {\n'
        '    if ((read32 (gHost.hc, offset) & mask) == value) return true;\n'
        '    IODelay (10);\n'
        '  } while (mach_absolute_time () < deadline);\n'
        '  return false;\n',
        '  uint64_t deadline;\n'
        '  clock_interval_to_deadline (100, kMillisecondScale, &deadline);\n'
        '  for (unsigned spins = 0; spins < 20000; ++spins) {\n'
        '    if ((read32 (gHost.hc, offset) & mask) == value) return true;\n'
        '    if (mach_absolute_time () >= deadline) break;\n'
        '    nabuBusyWaitUs (10);\n'
        '  }\n'
        '  return false;\n',
        'RootQueue.h busy wait',
    )
    queue_path.write_text(queue, encoding='utf-8')

    # 2d. RootCommands.h -> replace blocking IODelay in panic-slot and BUSY retry with nabuBusyWaitUs,
    # and build scatter-gather PRDT entries for non-contiguous 4K bounce buffers (dataBytes > 4096).
    cmds_path = src_dir / 'RootCommands.h'
    cmds = cmds_path.read_text(encoding='utf-8')
    cmds = replace_exact(
        cmds,
        '  const unsigned entries = dataBytes ? (prds ? prds : 1U) : 0U;\n'
        '  words[7] = entries | ((kPrdtOffset >> 2) << 16);\n'
        '  if (dataBytes) {\n'
        '    uint32_t *table = reinterpret_cast<uint32_t *> (slot.ucd + kPrdtOffset);\n'
        '    uint64_t sum = 0;\n'
        '    for (unsigned i = 0; i < entries; ++i) {\n'
        '      const uint64_t address = prds ? prd[i].addr : slot.dataPhys;\n'
        '      const uint32_t bytes = prds ? prd[i].bytes : dataBytes;\n'
        '      if (!bytes || bytes > kPrdMax || (bytes & 3) || (address & 3)) return kIOReturnBadArgument;\n'
        '      table[4 * i] = static_cast<uint32_t> (address);\n'
        '      table[4 * i + 1] = static_cast<uint32_t> (address >> 32);\n'
        '      table[4 * i + 2] = 0;\n'
        '      table[4 * i + 3] = bytes - 1;\n'
        '      sum += bytes;\n'
        '    }\n'
        '    if (sum != dataBytes) return kIOReturnBadArgument;\n'
        '  }',
        '  const UfsPrd *effPrd = prd;\n'
        '  unsigned effPrds = prds;\n'
        '  UfsPrd stagedPrd[kMaxPrds];\n'
        '  if (dataBytes > 4096U && !effPrds) {\n'
        '    // slot.data may span non-contiguous 4K pages; build scatter-gather PRDT via ml_vtophys.\n'
        '    unsigned sc = 0;\n'
        '    for (uint32_t at = 0; at < dataBytes; ) {\n'
        '      const uintptr_t va = reinterpret_cast<uintptr_t> (slot.data) + at;\n'
        '      const uint32_t pageOff = static_cast<uint32_t> (va & 4095U);\n'
        '      uint32_t chunk = 4096U - pageOff;\n'
        '      if (chunk > dataBytes - at) chunk = dataBytes - at;\n'
        '      const uint64_t pagePa = hostDmaAddress (reinterpret_cast<const void *> (va & ~uintptr_t (4095)));\n'
        '      if (!pagePa || (pagePa & 4095)) return kIOReturnBadArgument;\n'
        '      const uint64_t addr = pagePa + pageOff;\n'
        '      if (sc && stagedPrd[sc - 1].addr + stagedPrd[sc - 1].bytes == addr && stagedPrd[sc - 1].bytes + chunk <= kPrdMax) {\n'
        '        stagedPrd[sc - 1].bytes += chunk;\n'
        '      } else {\n'
        '        if (sc == kMaxPrds) return kIOReturnBadArgument;\n'
        '        stagedPrd[sc].addr = addr;\n'
        '        stagedPrd[sc].bytes = chunk;\n'
        '        ++sc;\n'
        '      }\n'
        '      at += chunk;\n'
        '    }\n'
        '    effPrd = stagedPrd;\n'
        '    effPrds = sc;\n'
        '  }\n'
        '  const unsigned entries = dataBytes ? (effPrds ? effPrds : 1U) : 0U;\n'
        '  words[7] = entries | ((kPrdtOffset >> 2) << 16);\n'
        '  if (dataBytes) {\n'
        '    uint32_t *table = reinterpret_cast<uint32_t *> (slot.ucd + kPrdtOffset);\n'
        '    uint64_t sum = 0;\n'
        '    for (unsigned i = 0; i < entries; ++i) {\n'
        '      const uint64_t address = effPrds ? effPrd[i].addr : slot.dataPhys;\n'
        '      const uint32_t bytes = effPrds ? effPrd[i].bytes : dataBytes;\n'
        '      if (!bytes || bytes > kPrdMax || (bytes & 3) || (address & 3)) return kIOReturnBadArgument;\n'
        '      table[4 * i] = static_cast<uint32_t> (address);\n'
        '      table[4 * i + 1] = static_cast<uint32_t> (address >> 32);\n'
        '      table[4 * i + 2] = 0;\n'
        '      table[4 * i + 3] = bytes - 1;\n'
        '      sum += bytes;\n'
        '    }\n'
        '    if (sum != dataBytes) return kIOReturnBadArgument;\n'
        '  }',
        'RootCommands.h scatter-gather PRDT for non-contiguous bounce buffer',
    )
    cmds = replace_exact(
        cmds,
        '      IODelay (1);\n',
        '      nabuBusyWaitUs (1);\n',
        'RootCommands.h hostSlotTake busy wait',
    )
    cmds = replace_exact(
        cmds,
        '  IODelay (attempt < 4 ? 50U << attempt : 1000U);\n',
        '  nabuBusyWaitUs (attempt < 4 ? 50U << attempt : 1000U);\n',
        'RootCommands.h hostRetryable busy wait',
    )
    cmds = replace_exact(
        cmds,
        '  __atomic_store_n (&gSlotIssuedAt[slot.index], 0, __ATOMIC_RELAXED);\n',
        '  if (NabuPerf::active ()) {\n'
        '    const uint64_t issued = __atomic_load_n (&gSlotIssuedAt[slot.index], __ATOMIC_RELAXED);\n'
        '    if (end == UfsTransferEnd::Completed && state.ocs == 0) {\n'
        '      const auto metric = !dataBytes ? NabuPerf::Other : direction == 2 ? NabuPerf::Read :\n'
        '                          direction == 1 ? NabuPerf::Write : NabuPerf::Other;\n'
        '      NabuPerf::elapsed (metric, issued, mach_absolute_time ());\n'
        '    } else NabuPerf::error (NabuPerf::stats.ioError);\n'
        '  }\n'
        '  __atomic_store_n (&gSlotIssuedAt[slot.index], 0, __ATOMIC_RELAXED);\n',
        'RootCommands.h doorbell to completion timing',
    )
    cmds_path.write_text(cmds, encoding='utf-8')

    # 3. RootLayout.h -> target GPT partition "nabu_system" and log discovered GPT partitions
    layout_path = src_dir / 'RootLayout.h'
    layout = layout_path.read_text(encoding='utf-8')
    layout = replace_exact(
        layout,
        'static const char wanted[] = "userdata";',
        'static const char wanted[] = "nabu_system";',
        'RootLayout.h target partition',
    )
    layout = replace_exact(
        layout,
        '    bool match = true;\n'
        '    for (unsigned c = 0; c < sizeof (wanted); c++) {',
        '    char pname[37];\n'
        '    unsigned plen = 0;\n'
        '    for (; plen < 36; ++plen) {\n'
        '      uint16_t ch = uint16_t (entry[56 + 2 * plen]) | (uint16_t (entry[57 + 2 * plen]) << 8);\n'
        '      if (!ch) break;\n'
        '      pname[plen] = (ch >= 0x20 && ch <= 0x7e) ? static_cast<char> (ch) : \'?\';\n'
        '    }\n'
        '    pname[plen] = 0;\n'
        '    if (!strcmp (pname, "esp") || !strcmp (pname, "nabu_esp") || !strcmp (pname, "nabu_system") || !strcmp (pname, "macos") || !strcmp (pname, "userdata") || index >= 28) {\n'
        '      IOLog ("NativeUfs: GPT[%u] name=%s lba=%llu..%llu (%llu MiB)\\n",\n'
        '             index, pname, static_cast<unsigned long long> (entryFirst),\n'
        '             static_cast<unsigned long long> (entryLast),\n'
        '             static_cast<unsigned long long> (((entryLast - entryFirst + 1) * 4096ULL) >> 20));\n'
        '    }\n'
        '    bool match = true;\n'
        '    for (unsigned c = 0; c < sizeof (wanted); c++) {',
        'RootLayout.h GPT logging',
    )
    layout = replace_exact(
        layout,
        '*why = "no userdata partition";',
        '*why = "no nabu_system partition";',
        'RootLayout.h missing partition error',
    )
    layout_path.write_text(layout, encoding='utf-8')

    # 4. NativeUfs.cpp -> SM8150 compatible, stream 0x300, SMMU 0x100000, no 0x9e000, read-only, bring-up log
    cpp_path = src_dir / 'NativeUfs.cpp'
    cpp = cpp_path.read_text(encoding='utf-8')
    # Define counter-bounded nabuBusyWaitUs() once in global namespace (before dpuEnable() and before
    # anonymous namespace blocks) so every caller resolves the single internal-linkage definition.
    cpp = replace_exact(
        cpp,
        '#include "WriteBooster.h"\n',
        '#include "WriteBooster.h"\n'
        '#include <kern/clock.h>\n'
        '#include "NabuPerf.h"\n'
        'static void nabuBusyWaitUs (uint32_t usec)\n'
        '{\n'
        '  uint64_t deadline = 0;\n'
        '  uint64_t maxSpins = uint64_t (usec) * 1000ULL;\n'
        '  if (maxSpins > 2000000ULL) maxSpins = 2000000ULL;\n'
        '  clock_interval_to_deadline (usec, kMicrosecondScale, &deadline);\n'
        '  for (uint64_t spins = 0; spins < maxSpins; ++spins) {\n'
        '    if (mach_absolute_time () >= deadline) break;\n'
        '    __asm__ __volatile__ ("yield");\n'
        '  }\n'
        '}\n',
        'NativeUfs.cpp nabuBusyWaitUs global helper',
    )
    # In polling mode (!hostInterruptMode()), pause with nabuBusyWaitUs(2) instead of IODelay(2)
    # so early bring-up commands (NOP OUT, power query, TUR, GPT/manifest reads) never block on a timer.
    cpp = replace_exact(
        cpp,
        'static void hostWaitCompletion (unsigned slot, uint32_t seen, uint64_t started)\n'
        '{\n'
        '  const uint32_t spinUs = *static_cast<volatile uint32_t *> (&gSpinUs);\n'
        '  if (spinUs != gSpinTicksUs) { nanoseconds_to_absolutetime (uint64_t (spinUs) * 1000, &gSpinTicks); gSpinTicksUs = spinUs; }\n'
        '  const uint64_t now = mach_absolute_time ();\n'
        '  const bool canBlock = preemption_enabled ();   // interrupts on and preemption level 0\n'
        '  // A stale read after a migration only moves the switch to sleeping by one pause.\n'
        '  const bool preemptPending = canBlock && (*ast_pending () & AST_PREEMPTION) != 0;\n'
        '  const uint64_t effSpin = ufsAdaptiveSpinTicks (gSpinTicks, __atomic_load_n (&gSlotsBusy, __ATOMIC_RELAXED));\n'
        '  const UfsWaitStep step = ufsWaitStep (gWaitMode, hostInterruptMode (), canBlock, preemptPending, now - started, effSpin);\n'
        '  if (step == UfsWaitStep::Spin) {\n'
        '    __builtin_arm_wfe ();\n'
        '    UfsSlotSpin &spin = gSlotSpin[slot];\n'
        '    spin.pauses = spin.pauses + 1;\n'
        '    spin.ticks = spin.ticks + (mach_absolute_time () - now);\n'
        '    return;\n'
        '  }\n'
        '  if (step == UfsWaitStep::Pause) {\n'
        '    IODelay (2);\n'
        '    __atomic_fetch_add (&gWaitPauses, 1, __ATOMIC_RELAXED);\n'
        '    __atomic_fetch_add (&gWaitPauseTicks, mach_absolute_time () - now, __ATOMIC_RELAXED);\n'
        '    return;\n'
        '  }',
        'static void hostWaitCompletion (unsigned slot, uint32_t seen, uint64_t started)\n'
        '{\n'
        '  const uint64_t now = mach_absolute_time ();\n'
        '  if (!hostInterruptMode ()) {\n'
        '    nabuBusyWaitUs (2);\n'
        '    __atomic_fetch_add (&gWaitPauses, 1, __ATOMIC_RELAXED);\n'
        '    __atomic_fetch_add (&gWaitPauseTicks, mach_absolute_time () - now, __ATOMIC_RELAXED);\n'
        '    return;\n'
        '  }\n'
        '  const uint32_t spinUs = *static_cast<volatile uint32_t *> (&gSpinUs);\n'
        '  if (spinUs != gSpinTicksUs) { nanoseconds_to_absolutetime (uint64_t (spinUs) * 1000, &gSpinTicks); gSpinTicksUs = spinUs; }\n'
        '  const bool canBlock = preemption_enabled ();   // interrupts on and preemption level 0\n'
        '  // A stale read after a migration only moves the switch to sleeping by one pause.\n'
        '  const bool preemptPending = canBlock && (*ast_pending () & AST_PREEMPTION) != 0;\n'
        '  const uint64_t effSpin = ufsAdaptiveSpinTicks (gSpinTicks, __atomic_load_n (&gSlotsBusy, __ATOMIC_RELAXED));\n'
        '  const UfsWaitStep step = ufsWaitStep (gWaitMode, true, canBlock, preemptPending, now - started, effSpin);\n'
        '  if (step == UfsWaitStep::Spin) {\n'
        '    __builtin_arm_wfe ();\n'
        '    UfsSlotSpin &spin = gSlotSpin[slot];\n'
        '    spin.pauses = spin.pauses + 1;\n'
        '    spin.ticks = spin.ticks + (mach_absolute_time () - now);\n'
        '    return;\n'
        '  }\n'
        '  if (step == UfsWaitStep::Pause) {\n'
        '    nabuBusyWaitUs (2);\n'
        '    __atomic_fetch_add (&gWaitPauses, 1, __ATOMIC_RELAXED);\n'
        '    __atomic_fetch_add (&gWaitPauseTicks, mach_absolute_time () - now, __ATOMIC_RELAXED);\n'
        '    return;\n'
        '  }',
        'NativeUfs.cpp hostWaitCompletion non-blocking busy wait',
    )
    # Keep IRQ completion mode opt-in via native-ufs-irq=1 during SM8150 Phase 2A bring-up.
    cpp = replace_exact(
        cpp,
        'static void hostEnableInterrupt (void)\n'
        '{\n'
        '  if (gIrqMode || !&armcpu_spi_attach || !&armcpu_spi_mask) return;',
        'static void hostEnableInterrupt (void)\n'
        '{\n'
        '  uint32_t irqWanted = 0;\n'
        '  PE_parse_boot_argn ("native-ufs-irq", &irqWanted, sizeof (irqWanted));\n'
        '  if (irqWanted != 1) return;\n'
        '  if (gIrqMode || !&armcpu_spi_attach || !&armcpu_spi_mask) return;',
        'NativeUfs.cpp hostEnableInterrupt opt-in on SM8150',
    )
    # Replace early bring-up IOSleep calls with nabuBusyWaitUs so bring-up cannot hang on timer wakeups.
    cpp = replace_exact(cpp, '    IOSleep (50);\n', '    nabuBusyWaitUs (50000);\n', 'NativeUfs.cpp wake busy wait')
    cpp = replace_exact(cpp, '    IOSleep (10);\n', '    nabuBusyWaitUs (10000);\n', 'NativeUfs.cpp TUR retry busy wait')
    cpp = replace_exact(
        cpp,
        'match = text && contains (text, data->getLength (), "qcom,sm8550-ufshc");',
        'match = text && (contains (text, data->getLength (), "qcom,sm8150-ufshc") ||\n'
        '                     contains (text, data->getLength (), "qcom,ufshc"));',
        'NativeUfs.cpp compatible data',
    )
    cpp = replace_exact(
        cpp,
        'match = text && contains (text, string->getLength (), "qcom,sm8550-ufshc");',
        'match = text && (contains (text, string->getLength (), "qcom,sm8150-ufshc") ||\n'
        '                     contains (text, string->getLength (), "qcom,ufshc"));',
        'NativeUfs.cpp compatible string',
    )
    cpp = replace_exact(
        cpp,
        '  OSSharedPtr<IOMemoryMap> gccMap, memPhyMap, hcMap;\n'
        '  uintptr_t gcc = mapPhys (GCC_BASE + 0x77000, 0x1000, gccMap);\n'
        '  uintptr_t memPhy = mapPhys (GCC_BASE + 0x9e000, 0x1000, memPhyMap);\n'
        '  if (!gcc || !memPhy) {\n'
        '    panic ("NATIVE_UFS inspect: GCC map failed gcc=%p memphy=%p", (void *) gcc, (void *) memPhy);\n'
        '  }',
        '  OSSharedPtr<IOMemoryMap> gccMap, hcMap;\n'
        '  uintptr_t gcc = mapPhys (GCC_BASE + 0x77000, 0x1000, gccMap);\n'
        '  if (!gcc) {\n'
        '    panic ("NATIVE_UFS inspect: GCC map failed gcc=%p", (void *) gcc);\n'
        '  }',
        'NativeUfs.cpp inspect gccMap',
    )
    cpp = replace_exact(
        cpp,
        '  uint32_t memGdsc = read32 (memPhy, 0);',
        '  uint32_t memGdsc = 0;',
        'NativeUfs.cpp inspect memGdsc',
    )
    # Replace all 0xd0000 SMMU window sizes with 0x100000 (without touching 0xd0000000ULL ATOS probe addr)
    cpp = replace_exact(cpp, '0xd0000,', '0x100000,', 'NativeUfs.cpp SMMU mapPhys size', count=2)
    cpp = replace_exact(cpp, '> 0xd0000)', '> 0x100000)', 'NativeUfs.cpp SMMU cb geometry size', count=1)
    cpp = replace_exact(cpp, '<= 0xd0000)', '<= 0x100000)', 'NativeUfs.cpp SMMU extra bank size', count=1)
    # Replace SM8550 stream ID 0x60 with SM8150 stream ID 0x300
    cpp = replace_exact(cpp, 'smmuBypassStream (0x60,', 'smmuBypassStream (0x300,', 'NativeUfs.cpp stream ID', count=2)
    cpp = replace_exact(cpp, '(smr ^ 0x60U)', '(smr ^ 0x300U)', 'NativeUfs.cpp inspectSmmu stream ID', count=1)
    # Allow data-persist (0/1/2) on Part 32 ("macos"); keep logMode() closed.
    cpp = replace_exact(
        cpp,
        'static unsigned logMode (void)\n'
        '{\n'
        '  static int cached = -1;\n'
        '  if (cached < 0) {\n'
        '    uint32_t value = 0;\n'
        '    if (!PE_parse_boot_argn ("log", &value, sizeof (value)) || value > 1) value = 0;\n'
        '    cached = static_cast<int> (value);\n'
        '  }\n'
        '  return static_cast<unsigned> (cached);\n'
        '}',
        'static unsigned logMode (void) { return 0; }',
        'NativeUfs.cpp logMode read-only',
    )
    # SM8150 UFS is not hardware dma-coherent; keep Stage-1 coherence probe off unless native-ufs-coherent=1
    cpp = replace_exact(
        cpp,
        'static bool ufsCoherenceWanted (void)\n'
        '{\n'
        '  uint32_t wanted = 1;\n'
        '  if (PE_parse_boot_argn ("native-ufs-coherent", &wanted, sizeof (wanted)) && wanted == 0) return false;\n'
        '  return true;\n'
        '}',
        'static bool ufsCoherenceWanted (void)\n'
        '{\n'
        '  uint32_t wanted = 0;\n'
        '  PE_parse_boot_argn ("native-ufs-coherent", &wanted, sizeof (wanted));\n'
        '  return wanted == 1;\n'
        '}',
        'NativeUfs.cpp ufsCoherenceWanted default off on SM8150',
    )
    # Keep WriteBooster flag mutation off by default during read-only bring-up (enable via native-ufs-wb=1)
    cpp = replace_exact(
        cpp,
        '  uint32_t wbWanted = 1;\n'
        '  PE_parse_boot_argn ("native-ufs-wb", &wbWanted, sizeof (wbWanted));',
        '  uint32_t wbWanted = 0;\n'
        '  PE_parse_boot_argn ("native-ufs-wb", &wbWanted, sizeof (wbWanted));',
        'NativeUfs.cpp hostConfigureWriteBooster default off',
    )
    # Check SM8150 GCC UFS power/bus clocks before touching UFS_HC_BASE, and emit printf breadcrumbs
    cpp = replace_exact(
        cpp,
        '  gRootDiagnostic.stage = "controller map";\n'
        '  gHost.hc = mapPhys (UFS_HC_BASE, UFS_HC_SIZE, gHost.hcMap);\n'
        '  if (!gHost.hc) {\n'
        '    *why = "controller map";\n'
        '    return false;\n'
        '  }',
        '  gRootDiagnostic.stage = "GCC clock check";\n'
        '  {\n'
        '    OSSharedPtr<IOMemoryMap> gccMap;\n'
        '    uintptr_t gcc = mapPhys (GCC_BASE + 0x77000, 0x1000, gccMap);\n'
        '    if (!gcc) {\n'
        '      printf ("NativeUfs: GCC map failed\\n");\n'
        '      *why = "GCC map";\n'
        '      return false;\n'
        '    }\n'
        '    uint32_t gdsc = read32 (gcc, GCC_UFS_PHY_GDSCR - 0x77000);\n'
        '    uint32_t axi = read32 (gcc, GCC_UFS_PHY_AXI_ENABLE - 0x77000);\n'
        '    uint32_t ahb = read32 (gcc, GCC_UFS_PHY_AHB_ENABLE - 0x77000);\n'
        '    printf ("NativeUfs: SM8150 GCC gdsc=%08x axi=%08x ahb=%08x\\n", gdsc, axi, ahb);\n'
        '    if (!(gdsc & 0x80000000U) || !(axi & 1U) || !(ahb & 1U)) {\n'
        '      *why = "UFS GCC clocks unavailable";\n'
        '      return false;\n'
        '    }\n'
        '  }\n'
        '  gRootDiagnostic.stage = "controller map";\n'
        '  gHost.hc = mapPhys (UFS_HC_BASE, UFS_HC_SIZE, gHost.hcMap);\n'
        '  if (!gHost.hc) {\n'
        '    *why = "controller map";\n'
        '    return false;\n'
        '  }\n'
        '  printf ("NativeUfs: HC mapped cap=%08x ver=%08x hcs=%08x hce=%08x\\n",\n'
        '          read32 (gHost.hc, 0x00), read32 (gHost.hc, 0x08),\n'
        '          read32 (gHost.hc, 0x30), read32 (gHost.hc, 0x34));',
        'NativeUfs.cpp SM8150 GCC guard and HC log',
    )
    # Use split 4K-safe DMA allocations (1-page UTRL + 1-page UCD + 128 KiB scatter-gather data)
    # WITHOUT kIOMemoryPhysicallyContiguous so IOBufferMemoryDescriptor goes straight to
    # kernel_memory_allocate() and NEVER invokes cpm_allocate()/vm_page_find_contiguous()/mutex_pause(0),
    # which hangs during early bsd_init() when >1000 4K pages are scanned before timer wakeups are active.
    cpp = replace_exact(
        cpp,
        '  // Smaller regions keep the same layout for their first slots: 16, then 8, then 1.\n'
        '  const uint32_t sizes[3] = { uint32_t (kDmaBytes), uint32_t (kDmaBytesEightSlots), uint32_t (kDmaBytesOneSlot) };\n'
        '  const unsigned counts[3] = { kRegionSlots, 8, 1 };\n'
        '  for (unsigned attempt = 0; attempt < 3 && !gHost.virt; ++attempt) {\n'
        '    const uint32_t bytes = sizes[attempt];\n'
        '    if (counts[attempt] > slots && counts[attempt] > 1) continue;\n'
        '    const vm_size_t allocBytes = round_page (static_cast<vm_size_t> (bytes));\n'
        '    IOBufferMemoryDescriptor *dma = IOBufferMemoryDescriptor::inTaskWithOptions (\n'
        '      kernel_task, static_cast<IOOptionBits> (kIODirectionInOut) | static_cast<IOOptionBits> (kIOMemoryPhysicallyContiguous) |\n'
        '      static_cast<IOOptionBits> (kIOMemoryMapperNone),\n'
        '      allocBytes, PAGE_SIZE);\n'
        '    if (!dma) continue;\n'
        '    uint8_t *virt = static_cast<uint8_t *> (dma->getBytesNoCopy ());\n'
        '    IOByteCount contiguous = 0;\n'
        '    uint64_t phys = dma->getPhysicalSegment (0, &contiguous, kIOMemoryMapperNone);\n'
        '    gRootDiagnostic.dma = phys;\n'
        '    gRootDiagnostic.contiguous = contiguous;\n'
        '    if (!virt || !phys || (phys & (PAGE_SIZE - 1)) || contiguous < allocBytes || (!wide && phys + allocBytes > 0x100000000ULL)) {\n'
        '      dma->release ();\n'
        '      continue;\n'
        '    }\n'
        '    gHost.dma = dma; gHost.virt = virt; gHost.phys = phys; gHost.dmaBytes = bytes;\n'
        '  }\n'
        '  if (!gHost.virt || !gHost.lock) {\n'
        '    *why = !gHost.lock ? "dma buffer" : "DMA address/contiguity";\n'
        '    return false;\n'
        '  }\n'
        '  const unsigned regionSlots = gHost.dmaBytes == kDmaBytes ? slots : gHost.dmaBytes == kDmaBytesEightSlots ? (slots < 8 ? slots : 8) : 1;\n'
        '  hostSlotGeometryRegionA (regionSlots);\n'
        '  hostSlotsInit (regionSlots, gHost.lock);\n'
        '  native_ufs_slots = gSlotCount;\n'
        '  bzero (gHost.virt, gHost.dmaBytes);\n'
        '  cacheCivac (gHost.virt, gHost.dmaBytes);',
        '  // Split 4K-safe DMA allocation: 1-page UTRL + 1-page UCD + 128 KiB non-contiguous bounce buffer.\n'
        '  // Avoids kIOMemoryPhysicallyContiguous -> cpm_allocate() -> vm_page_find_contiguous() -> mutex_pause(0)\n'
        '  // timer-block hangs during early bsd_init() on 4K-page SM8150.\n'
        '  static IOBufferMemoryDescriptor *__attribute__ ((unused)) gUcdDma = nullptr, *__attribute__ ((unused)) gDataDma = nullptr;\n'
        '  const IOOptionBits pageOpts = static_cast<IOOptionBits> (kIODirectionInOut) | static_cast<IOOptionBits> (kIOMemoryMapperNone);\n'
        '  printf ("NativeUfs: alloc split 4K DMA (wide=%d slots=%u)\\n", static_cast<int> (wide), slots);\n'
        '  IOBufferMemoryDescriptor *utrlDma = IOBufferMemoryDescriptor::inTaskWithOptions (kernel_task, pageOpts, PAGE_SIZE, PAGE_SIZE);\n'
        '  IOBufferMemoryDescriptor *ucdDma = IOBufferMemoryDescriptor::inTaskWithOptions (kernel_task, pageOpts, PAGE_SIZE, PAGE_SIZE);\n'
        '  IOBufferMemoryDescriptor *dataDma = IOBufferMemoryDescriptor::inTaskWithOptions (kernel_task, pageOpts, kDataMax, PAGE_SIZE);\n'
        '  if (!utrlDma || !ucdDma || !dataDma || !gHost.lock) {\n'
        '    printf ("NativeUfs: split 4K DMA alloc failed utrl=%p ucd=%p data=%p lock=%p\\n", utrlDma, ucdDma, dataDma, gHost.lock);\n'
        '    if (utrlDma) utrlDma->release ();\n'
        '    if (ucdDma) ucdDma->release ();\n'
        '    if (dataDma) dataDma->release ();\n'
        '    *why = "dma buffer";\n'
        '    return false;\n'
        '  }\n'
        '  uint8_t *utrlVirt = static_cast<uint8_t *> (utrlDma->getBytesNoCopy ());\n'
        '  uint8_t *ucdVirt = static_cast<uint8_t *> (ucdDma->getBytesNoCopy ());\n'
        '  uint8_t *dataVirt = static_cast<uint8_t *> (dataDma->getBytesNoCopy ());\n'
        '  IOByteCount utrlContig = 0, ucdContig = 0, dataContig = 0;\n'
        '  const uint64_t utrlPhys = utrlDma->getPhysicalSegment (0, &utrlContig, kIOMemoryMapperNone);\n'
        '  const uint64_t ucdPhys = ucdDma->getPhysicalSegment (0, &ucdContig, kIOMemoryMapperNone);\n'
        '  const uint64_t dataPhys = dataDma->getPhysicalSegment (0, &dataContig, kIOMemoryMapperNone);\n'
        '  gRootDiagnostic.dma = utrlPhys;\n'
        '  gRootDiagnostic.contiguous = utrlContig;\n'
        '  printf ("NativeUfs: split 4K DMA ok utrl=%llx(%llu) ucd=%llx(%llu) data=%llx(%llu)\\n",\n'
        '          static_cast<unsigned long long> (utrlPhys), static_cast<unsigned long long> (utrlContig),\n'
        '          static_cast<unsigned long long> (ucdPhys), static_cast<unsigned long long> (ucdContig),\n'
        '          static_cast<unsigned long long> (dataPhys), static_cast<unsigned long long> (dataContig));\n'
        '  if (!utrlVirt || !ucdVirt || !dataVirt || !utrlPhys || !ucdPhys || !dataPhys ||\n'
        '      (utrlPhys & (PAGE_SIZE - 1)) || (ucdPhys & (PAGE_SIZE - 1)) || (dataPhys & (PAGE_SIZE - 1)) ||\n'
        '      utrlContig < PAGE_SIZE || ucdContig < PAGE_SIZE || dataContig < PAGE_SIZE ||\n'
        '      (!wide && (utrlPhys + PAGE_SIZE > 0x100000000ULL || ucdPhys + PAGE_SIZE > 0x100000000ULL || dataPhys + PAGE_SIZE > 0x100000000ULL))) {\n'
        '    utrlDma->release ();\n'
        '    ucdDma->release ();\n'
        '    dataDma->release ();\n'
        '    *why = "DMA address/contiguity";\n'
        '    return false;\n'
        '  }\n'
        '  gHost.dma = utrlDma; gHost.virt = utrlVirt; gHost.phys = utrlPhys; gHost.dmaBytes = PAGE_SIZE;\n'
        '  gUcdDma = ucdDma; gDataDma = dataDma;\n'
        '  bzero (utrlVirt, PAGE_SIZE); cacheCivac (utrlVirt, PAGE_SIZE);\n'
        '  bzero (ucdVirt, PAGE_SIZE); cacheCivac (ucdVirt, PAGE_SIZE);\n'
        '  bzero (dataVirt, kDataMax); cacheCivac (dataVirt, kDataMax);\n'
        '  const unsigned regionSlots = 1;\n'
        '  for (unsigned e = 0; e < 32; ++e) gEntrySlot[e] = -1;\n'
        '  gListUncached = false;\n'
        '  hostSlotGeometry (0, utrlVirt, 0, ucdVirt, ucdPhys, dataVirt, dataPhys);\n'
        '  hostSlotsInit (1, gHost.lock);\n'
        '  native_ufs_slots = gSlotCount;',
        'NativeUfs.cpp split 4K-safe DMA allocation without cpm_allocate',
    )
    cpp = replace_exact(
        cpp,
        '  UfsSmmuPlan plan = planUfsSmmu (stream, dma, bytes, [smmu](unsigned offset) { return read32 (smmu, offset); }, startFromTop);\n'
        '  gRootDiagnostic.smmuId1 = read32 (smmu, 0x24);',
        '  UfsSmmuPlan plan = planUfsSmmu (stream, dma, bytes, [smmu](unsigned offset) { return read32 (smmu, offset); }, startFromTop);\n'
        '  printf ("NativeUfs: SMMU plan sid=%x slot=%u bank=%u reuse=%d move=%d smr=%08x s2cr=%08x err=%s\\n",\n'
        '          static_cast<unsigned> (stream), plan.slot, plan.bank,\n'
        '          static_cast<int> (plan.reuse), static_cast<int> (plan.move),\n'
        '          plan.smr, plan.s2cr, plan.error ? plan.error : "none");\n'
        '  gRootDiagnostic.smmuId1 = read32 (smmu, 0x24);',
        'NativeUfs.cpp smmuBypassStream plan breadcrumb',
    )
    cpp = replace_exact(
        cpp,
        '  if (!hostStopQueue (why)) return false;\n'
        '  // Reserve top context bank (banks - 1) exclusively for SmmuBypass.h shared bypass streams\n'
        '  // (TouchProbe, AudioProbe, BluetoothProbe); UFS and Wi-Fi take dedicated Stage-1 banks from banks - 2 downward.\n'
        '  smmuBypassStream (0x300, gHost.smmuMap, report, gHost.phys, gHost.dmaBytes, 1);',
        '  printf ("NativeUfs: DMA phys=%llx bytes=%u, stopping queue + SMMU\\n",\n'
        '          static_cast<unsigned long long> (gHost.phys), gHost.dmaBytes);\n'
        '  if (!hostStopQueue (why)) return false;\n'
        '  // Reserve top context bank (banks - 1) exclusively for SmmuBypass.h shared bypass streams\n'
        '  // (TouchProbe, AudioProbe, BluetoothProbe); UFS and Wi-Fi take dedicated Stage-1 banks from banks - 2 downward.\n'
        '  smmuBypassStream (0x300, gHost.smmuMap, report, gHost.phys, gHost.dmaBytes, 1);\n'
        '  printf ("NativeUfs: SMMU ok bank=%u slot=%u\\n", report[0] >> 16, report[0] & 0xffffU);',
        'NativeUfs.cpp SMMU breadcrumbs',
    )
    cpp = replace_exact(
        cpp,
        '  if (!hostStartQueue (why)) return false;\n'
        '  gRootDiagnostic.stage = "NOP OUT";',
        '  if (!hostStartQueue (why)) return false;\n'
        '  printf ("NativeUfs: queue started, sending NOP OUT\\n");\n'
        '  gRootDiagnostic.stage = "NOP OUT";',
        'NativeUfs.cpp queue started breadcrumb',
    )
    cpp = replace_exact(
        cpp,
        '  if (hostNop () != kIOReturnSuccess) {\n'
        '    gHost.ready = false;\n'
        '    *why = "NOP OUT";\n'
        '    return false;\n'
        '  }',
        '  {\n'
        '    IOReturn nopStatus = hostNop ();\n'
        '    if (nopStatus != kIOReturnSuccess) {\n'
        '      printf ("NativeUfs: NOP OUT failed res=%08x ocs=%x polls=%u db=%08x is=%08x cur_db=%08x cur_is=%08x fsr=%08x gfsr=%08x\\n",\n'
        '              static_cast<unsigned> (nopStatus), gRootDiagnostic.ocs, gRootDiagnostic.polls,\n'
        '              gRootDiagnostic.dbSeen, gRootDiagnostic.isSeen,\n'
        '              read32 (gHost.hc, 0x58), read32 (gHost.hc, 0x20),\n'
        '              gHost.cb ? read32 (gHost.cb, 0x58) : 0U, gHost.smmu ? read32 (gHost.smmu, 0x48) : 0U);\n'
        '      gHost.ready = false;\n'
        '      *why = "NOP OUT";\n'
        '      return false;\n'
        '    }\n'
        '  }\n'
        '  printf ("NativeUfs: NOP OUT ok (polls=%u is=%08x)\\n", gRootDiagnostic.polls, gRootDiagnostic.isSeen);',
        'NativeUfs.cpp NOP OUT breadcrumb',
    )
    cpp = replace_exact(
        cpp,
        '  PE_parse_boot_argn ("native-ufs-probe", &probe, sizeof (probe));\n'
        '  PE_parse_boot_argn ("native-ufs-root", &rootMode, sizeof (rootMode));\n'
        '  native_ufs_probe_requested = probe != 0;',
        '  PE_parse_boot_argn ("native-ufs-probe", &probe, sizeof (probe));\n'
        '  PE_parse_boot_argn ("native-ufs-root", &rootMode, sizeof (rootMode));\n'
        '  native_ufs_probe_requested = probe != 0;\n'
        '  printf ("NativeUfs: start provider=%p probe=%u root=%u\\n", provider, probe, rootMode);',
        'NativeUfs.cpp start breadcrumb',
    )
    # Log SM8150 host bring-up summary + LUN 0 capacity
    cpp = replace_exact(
        cpp,
        '      hostEnableInterrupt ();\n'
        '      hostConfigureAutoHibern8 ();\n'
        '      hostConfigureWriteBooster ();\n'
        '      return true;',
        '      printf ("NativeUfs: LUN0 ready, enabling IRQ/AH8/WB\\n");\n'
        '      hostEnableInterrupt ();\n'
        '      hostConfigureAutoHibern8 ();\n'
        '      hostConfigureWriteBooster ();\n'
        '      printf ("NativeUfs: SM8150 host ready cap=%08x ver=%08x hcs=%08x slots=%u smmu_bank=%u smmu_slot=%u coherent=%d irq_mode=%u\\n",\n'
        '              read32 (gHost.hc, 0x00), read32 (gHost.hc, 0x08), read32 (gHost.hc, 0x30),\n'
        '              native_ufs_slots, gUfsSmmuBank, gRootDiagnostic.smmuSlot,\n'
        '              static_cast<int> (gUfsCoherentProbed), native_ufs_irq_mode);\n'
        '      return true;',
        'NativeUfs.cpp host ready log',
    )
    cpp = replace_exact(
        cpp,
        'IOLog ("NativeUfs: no valid root manifest in userdata (status %u, magic %08x %08x)\\n",',
        'IOLog ("NativeUfs: no valid root manifest in macos (status %u, magic %08x %08x, lba %llu..%llu)\\n",\n'
        '           layout->manifestStatus, layout->magic0, layout->magic1,\n'
        '           static_cast<unsigned long long> (layout->userdataFirst),\n'
        '           static_cast<unsigned long long> (layout->userdataLast));\n'
        '    if (false) IOLog ("%u %x %x",',
        'NativeUfs.cpp macos manifest log',
    )
    # SM8150 DPU 5.0 apps_smmu CB2 takeover (SIDs 0x800/0xc00, ACTLR 0x103, TCR walk 0x400,
    # polled CFRE without CFIE, skip +0x000 sCR0 read which hangs SM8150 apps_smmu).
    cpp = replace_exact(
        cpp,
        '    native_ufs_dpu_smmu[1] = read32 (s, 0x0);',
        '    native_ufs_dpu_smmu[1] = 0;',
        'NativeUfs.cpp skip apps_smmu sCR0 read',
    )
    cpp = replace_exact(
        cpp,
        '((smr ^ (0x1c00U + 2 * k)) & 0x7fff & ~mask)',
        '((smr ^ (k == 0 ? 0x800U : 0xc00U)) & 0x7fff & ~mask)',
        'NativeUfs.cpp SM8150 display SIDs',
    )
    cpp = replace_exact(
        cpp,
        '  const uint32_t old[5] = {read32 (cb, 0x20), read32 (cb, 0x24), read32 (cb, 0x10), read32 (cb, 0x30), read32 (cb, 0x38)};\n'
        '  gDpuLiveCb = cb;\n'
        '  const uint32_t tcr2Val = (outputSize < 5U ? outputSize : 5U) | (7U << 15);\n'
        '  write32 (cb, 0x20, static_cast<uint32_t> (pa)); write32 (cb, 0x24, static_cast<uint32_t> (pa >> 32));\n'
        '  // TCR2 (PASIZE bits 2:0, SEP bits 17:15): SEP=7 zero-extends upstream 32-bit addresses so 0x80000000..0xffffffff\n'
        '  // stay in TTBR0\'s 32-bit range (avoiding level-0 sign-extension faults on splash fetches).\n'
        '  write32 (cb, 0x10, tcr2Val);\n'
        '  write32 (cb, 0x30, 32U | (1U << 23));               // T0SZ 32, non-cacheable walks, 4 KiB granule, no TTBR1\n'
        '  write32 (cb, 0x38, 0x44);                           // MAIR attribute 0: normal non-cacheable\n'
        '  __asm__ volatile ("dsb sy" ::: "memory");\n'
        '  volatile uint32_t *c = native_ufs_dpu_check;\n'
        '  c[0] = read32 (cb, 0x20); c[1] = read32 (cb, 0x30); c[2] = read32 (cb, 0x58);\n'
        '  const auto undo = [&] (uint32_t why) {\n'
        '    write32 (cb, 0x0, oldSctlr);\n'
        '    __asm__ volatile ("dsb sy; isb" ::: "memory");\n'
        '    write32 (cb, 0x20, old[0]); write32 (cb, 0x24, old[1]); write32 (cb, 0x10, old[2]); write32 (cb, 0x30, old[3]); write32 (cb, 0x38, old[4]);\n'
        '    const uint32_t fsr = read32 (cb, 0x58);\n'
        '    if (fsr & (1U << 30)) write32 (cb, 0x8, 1);        // RESUME: terminate a stalled transaction\n'
        '    if (fsr & kDpuFaults) write32 (cb, 0x58, fsr);     // write one to clear\n'
        '    dpuTlbFlush (cb);\n'
        '    native_ufs_dpu_state = why;\n'
        '  };\n'
        '  if (c[0] != static_cast<uint32_t> (pa) || c[1] != (32U | (1U << 23))) {undo (0xdead0003U); return;}   // the bank ignores our writes\n'
        '  if (!dpuTlbFlush (cb)) {undo (0xdead0004U); return;}\n'
        '  write32 (cb, 0x0, 1U | (1U << 5) | (1U << 6));      // SCTLR: M, CFRE, CFIE; a fault terminates instead of stalling the display\n'
        '  __asm__ volatile ("dsb sy; isb" ::: "memory");\n'
        '  // No check translation here (i563: IDR0 bit 26 ATOSNS, the SMMU has no ATOS), so watch the display\'s own fetches for 50 ms (6 frames\n'
        '  // at 120 Hz) and turn translation off again at the first fault.\n'
        '  uint32_t fsr = 0, us = 0;\n'
        '  for (; us < 50000; us += 500) {\n'
        '    fsr = read32 (cb, 0x58);\n'
        '    if (fsr & kDpuFaults) break;\n'
        '    IODelay (500);\n'
        '  }',
        '  const uint32_t old[5] = {read32 (cb, 0x20), read32 (cb, 0x24), read32 (cb, 0x10), read32 (cb, 0x30), read32 (cb, 0x38)};\n'
        '  const uint32_t oldActlr = read32 (cb, 0x4);\n'
        '  const uint32_t oldCbar = read32 (smmu, 0x1008);\n'
        '  write32 (smmu, 0x1008, kNabuCbar);\n'
        '  gDpuLiveCb = cb;\n'
        '  const uint32_t tcr2Val = (outputSize < 5U ? outputSize : 5U) | (7U << 15);\n'
        '  write32 (cb, 0x4, 0x103U);                          // SM8150 QSMMUv500 display ACTLR\n'
        '  write32 (cb, 0x20, static_cast<uint32_t> (pa)); write32 (cb, 0x24, static_cast<uint32_t> (pa >> 32));\n'
        '  // TCR2 (PASIZE bits 2:0, SEP bits 17:15): SEP=7 zero-extends upstream 32-bit addresses so 0x80000000..0xffffffff\n'
        '  // stay in TTBR0\'s 32-bit range (avoiding level-0 sign-extension faults on splash fetches).\n'
        '  write32 (cb, 0x10, tcr2Val);\n'
        '  write32 (cb, 0x30, kNabuTcr);\n'
        '  write32 (cb, 0x38, kNabuMair);\n'
        '  __asm__ volatile ("dsb sy" ::: "memory");\n'
        '  volatile uint32_t *c = native_ufs_dpu_check;\n'
        '  c[0] = read32 (cb, 0x20); c[1] = read32 (cb, 0x30); c[2] = read32 (cb, 0x58);\n'
        '  const auto undo = [&] (uint32_t why) {\n'
        '    write32 (cb, 0x0, oldSctlr);\n'
        '    __asm__ volatile ("dsb sy; isb" ::: "memory");\n'
        '    write32 (smmu, 0x1008, oldCbar);\n'
        '    write32 (cb, 0x4, oldActlr);\n'
        '    write32 (cb, 0x20, old[0]); write32 (cb, 0x24, old[1]); write32 (cb, 0x10, old[2]); write32 (cb, 0x30, old[3]); write32 (cb, 0x38, old[4]);\n'
        '    const uint32_t fsr = read32 (cb, 0x58);\n'
        '    if (fsr & (1U << 30)) write32 (cb, 0x8, 1);        // RESUME: terminate a stalled transaction\n'
        '    if (fsr & kDpuFaults) write32 (cb, 0x58, fsr);     // write one to clear\n'
        '    dpuTlbFlush (cb);\n'
        '    native_ufs_dpu_state = why;\n'
        '  };\n'
        '  if (c[0] != static_cast<uint32_t> (pa) || c[1] != kNabuTcr ||\n'
        '      read32 (smmu, 0x1008) != kNabuCbar || read32 (cb, 0x38) != kNabuMair) {undo (0xdead0003U); return;}   // the bank ignores our writes\n'
        '  if (!dpuTlbFlush (cb)) {undo (0xdead0004U); return;}\n'
        '  write32 (cb, 0x0, kNabuSctlr);\n'
        '  __asm__ volatile ("dsb sy; isb" ::: "memory");\n'
        '  if (!nabuDpuEnabled (read32 (cb, 0))) {undo (0x5ead0007U); return;}\n'
        '  // No check translation here (i563: IDR0 bit 26 ATOSNS, the SMMU has no ATOS), so watch the display\'s own fetches for 50 ms (6 frames\n'
        '  // at 120 Hz) and turn translation off again at the first fault.\n'
        '  uint32_t fsr = 0, us = 0;\n'
        '  for (; us < 50000; us += 500) {\n'
        '    fsr = read32 (cb, 0x58);\n'
        '    if (fsr & kDpuFaults) break;\n'
        '    nabuBusyWaitUs (500);\n'
        '  }',
        'NativeUfs.cpp SM8150 dpuEnable ACTLR/TCR/CFRE/busywait',
    )
    cpp = replace_exact(
        cpp,
        '    write32 (gDpuCb, 0x30, 32U | (1U << 23));\n'
        '    write32 (gDpuCb, 0x38, 0x44U);\n'
        '    __asm__ volatile ("dsb sy" ::: "memory");\n'
        '    const uint32_t fsr = read32 (gDpuCb, 0x58);\n'
        '    if (fsr & (1U << 30)) write32 (gDpuCb, 0x8, 1U);\n'
        '    if (fsr & kDpuFaults) write32 (gDpuCb, 0x58, fsr);\n'
        '    (void) dpuTlbFlush (gDpuCb);\n'
        '    write32 (gDpuCb, 0x0, 1U | (1U << 5) | (1U << 6));',
        '    write32 (gDpuCb, 0x4, 0x103U);\n'
        '    write32 (gDpuCb, 0x30, kNabuTcr);\n'
        '    write32 (gDpuCb, 0x38, kNabuMair);\n'
        '    __asm__ volatile ("dsb sy" ::: "memory");\n'
        '    const uint32_t fsr = read32 (gDpuCb, 0x58);\n'
        '    if (fsr & (1U << 30)) write32 (gDpuCb, 0x8, 1U);\n'
        '    if (fsr & kDpuFaults) write32 (gDpuCb, 0x58, fsr);\n'
        '    if (!dpuTlbFlush (gDpuCb) || !imageMatches ()) {IOLockUnlock (gDpuLock); return false;}\n'
        '    write32 (gDpuCb, 0x0, kNabuSctlr);',
        'NativeUfs.cpp SM8150 rearm ACTLR/TCR/CFRE',
    )
    cpp = replace_exact(
        cpp,
        '    } else if (scanout) {\n'
        '      native_ufs_dpu_state = 0xdead0001U;\n'
        '    }',
        '    } else if (scanout) {\n'
        '      native_ufs_dpu_state = 0xdead0001U;\n'
        '    }\n'
        '    printf ("NativeUfs: DPU SMMU found=%08x smr=%08x s2cr=%08x cbar=%08x cba2r=%08x sctlr=%08x state=%08x fsr=%08x\\n",\n'
        '            static_cast<unsigned> (found), static_cast<unsigned> (native_ufs_dpu_smmu[5]),\n'
        '            static_cast<unsigned> (native_ufs_dpu_smmu[6]), static_cast<unsigned> (native_ufs_dpu_smmu[7]),\n'
        '            static_cast<unsigned> (native_ufs_dpu_smmu[8]), static_cast<unsigned> (native_ufs_dpu_smmu[9]),\n'
        '            static_cast<unsigned> (native_ufs_dpu_state), static_cast<unsigned> (native_ufs_dpu_check[3]));',
        'NativeUfs.cpp DPU SMMU breadcrumb',
    )
    # Also ensure SM8150 CBA2R VA64 bit is enabled on the existing bank before dpuEnable(),
    # and add dynamic SMR/bank allocation (SID 0x800, mask 0x420 covering 0x800/0x820/0xc00/0xc20)
    # if firmware ever left SID 0x800 unbound or in bypass.
    cpp = replace_exact(
        cpp,
        '    unsigned valid = 0;\n'
        '    for (unsigned k = 0; k < 2; ++k) native_ufs_dpu_smmu[4 + 9 * k] = 0xffffffffU;\n'
        '    for (unsigned i = 0; i < groups; ++i) {\n'
        '      const uint32_t smr = read32 (s, 0x800 + 4 * i);\n'
        '      if (!(smr & 0x80000000U)) continue;\n'
        '      ++valid;\n'
        '      const uint32_t mask = (smr >> 16) & 0x7fff;\n'
        '      for (unsigned k = 0; k < 2; ++k) {\n'
        '        volatile uint32_t *r = &native_ufs_dpu_smmu[4 + 9 * k];\n'
        '        if (r[0] != 0xffffffffU || ((smr ^ (k == 0 ? 0x800U : 0xc00U)) & 0x7fff & ~mask)) continue;\n'
        '        const uint32_t s2cr = read32 (s, 0xc00 + 4 * i), bank = s2cr & 255;\n',
        '    unsigned valid = 0;\n'
        '    uint64_t usedBanks[2] = { 0, 0 };\n'
        '    const uint32_t ufsBank = report[0] >> 16;\n'
        '    if (ufsBank < 128U) usedBanks[ufsBank / 64U] |= 1ULL << (ufsBank % 64U);\n'
        '    if (banks > 0 && (banks - 1U) < 128U) usedBanks[(banks - 1U) / 64U] |= 1ULL << ((banks - 1U) % 64U);\n'
        '    uint32_t freeSmrSlot = 0xffffffffU;\n'
        '    for (unsigned k = 0; k < 2; ++k) native_ufs_dpu_smmu[4 + 9 * k] = 0xffffffffU;\n'
        '    for (unsigned i = 0; i < groups; ++i) {\n'
        '      const uint32_t smr = read32 (s, 0x800 + 4 * i);\n'
        '      if (!(smr & 0x80000000U)) {\n'
        '        if (freeSmrSlot == 0xffffffffU) freeSmrSlot = i;\n'
        '        continue;\n'
        '      }\n'
        '      ++valid;\n'
        '      const uint32_t s2cr = read32 (s, 0xc00 + 4 * i), bank = s2cr & 255;\n'
        '      if (((s2cr >> 16) & 3) == 0 && bank < 128U) usedBanks[bank / 64U] |= 1ULL << (bank % 64U);\n'
        '      const uint32_t mask = (smr >> 16) & 0x7fff;\n'
        '      for (unsigned k = 0; k < 2; ++k) {\n'
        '        volatile uint32_t *r = &native_ufs_dpu_smmu[4 + 9 * k];\n'
        '        if (r[0] != 0xffffffffU || ((smr ^ (k == 0 ? 0x800U : 0xc00U)) & 0x7fff & ~mask)) continue;\n',
        'NativeUfs.cpp SM8150 usedBanks/freeSmrSlot scan',
    )
    cpp = replace_exact(
        cpp,
        '    const uint32_t found = native_ufs_dpu_smmu[4], smrSlot = found & 0xffffU, bank = found >> 16;\n'
        '    if (scanout && found != 0xffffffffU && bank < banks && ((native_ufs_dpu_smmu[6] >> 16) & 3) == 0 && !(native_ufs_dpu_smmu[9] & 1) &&\n'
        '        ((native_ufs_dpu_smmu[7] >> 16) & 3) == 1) {\n'
        '      dpuEnable (s, s + (pages + bank) * 4096, bank, smrSlot, native_ufs_dpu_smmu[5], native_ufs_dpu_smmu[9]);\n'
        '    } else if (scanout) {\n'
        '      native_ufs_dpu_state = 0xdead0001U;\n'
        '    }',
        '    const uint32_t found = native_ufs_dpu_smmu[4], smrSlot = found & 0xffffU, bank = found >> 16;\n'
        '    if (scanout && found != 0xffffffffU && bank < banks && bank != ufsBank &&\n'
        '        ((native_ufs_dpu_smmu[6] >> 16) & 3) == 0 && !(native_ufs_dpu_smmu[9] & 1) &&\n'
        '        ((native_ufs_dpu_smmu[7] >> 16) & 3) == 1) {\n'
        '      if (!(read32 (s, 0x1800 + 4 * bank) & 1U)) write32 (s, 0x1800 + 4 * bank, 1U);\n'
        '      dpuEnable (s, s + (pages + bank) * 4096, bank, smrSlot, native_ufs_dpu_smmu[5], native_ufs_dpu_smmu[9]);\n'
        '    } else if (scanout && (found == 0xffffffffU || ((native_ufs_dpu_smmu[6] >> 16) & 3) == 1) &&\n'
        '               (pages + banks) * 4096 <= 0x100000) {\n'
        '      const uint32_t targetSmr = (found != 0xffffffffU) ? smrSlot : freeSmrSlot;\n'
        '      uint32_t targetBank = 0xffffffffU;\n'
        '      for (uint32_t b = (banks > 1U ? banks - 1U : 0U); b-- > 1U; ) {\n'
        '        if ((usedBanks[b / 64U] >> (b % 64U)) & 1ULL) continue;\n'
        '        const uintptr_t cb = s + (pages + b) * 4096;\n'
        '        if (read32 (cb, 0x0) == 0U && read32 (s, 0x1000 + 4 * b) == 0U && read32 (s, 0x1800 + 4 * b) == 0U) {\n'
        '          targetBank = b;\n'
        '          break;\n'
        '        }\n'
        '      }\n'
        '      if (targetSmr < groups && targetBank > 0U && targetBank < banks) {\n'
        '        const uint32_t oldSmr = read32 (s, 0x800 + 4 * targetSmr);\n'
        '        const uint32_t oldS2cr = read32 (s, 0xc00 + 4 * targetSmr);\n'
        '        const uint32_t newSmr = 0x80000000U | (0x420U << 16) | 0x800U;\n'
        '        const uintptr_t cb = s + (pages + targetBank) * 4096;\n'
        '        write32 (cb, 0x0, 0U);\n'
        '        write32 (s, 0x1800 + 4 * targetBank, 1U);\n'
        '        write32 (s, 0x1000 + 4 * targetBank, kNabuCbar);\n'
        '        __asm__ volatile ("dsb sy" ::: "memory");\n'
        '        dpuEnable (s, cb, targetBank, targetSmr, newSmr, 0U);\n'
        '        if (native_ufs_dpu_state >> 31) {\n'
        '          write32 (s, 0xc00 + 4 * targetSmr, targetBank);\n'
        '          write32 (s, 0x800 + 4 * targetSmr, newSmr);\n'
        '          __asm__ volatile ("dsb sy; isb" ::: "memory");\n'
        '          uint32_t fsr = 0;\n'
        '          for (unsigned us = 0; us < 50000; us += 500) {\n'
        '            fsr = read32 (cb, 0x58);\n'
        '            if (fsr & kDpuFaults) break;\n'
        '            nabuBusyWaitUs (500);\n'
        '          }\n'
        '          if (fsr & kDpuFaults) {\n'
        '            write32 (s, 0x800 + 4 * targetSmr, oldSmr);\n'
        '            write32 (s, 0xc00 + 4 * targetSmr, oldS2cr);\n'
        '            write32 (cb, 0x0, 0U);\n'
        '            if (fsr & (1U << 30)) write32 (cb, 0x8, 1U);\n'
        '            write32 (cb, 0x58, fsr);\n'
        '            dpuTlbFlush (cb);\n'
        '            gDpuTables = nullptr;\n'
        '            gDpuCb = 0;\n'
        '            native_ufs_dpu_state = 0x5ead0006U;\n'
        '          }\n'
        '          printf ("NabuDpu: SMMU alloc smrSlot=%u bank=%u smr=0x%08x mask=0x0420 state=0x%08x fsr=0x%08x\\n",\n'
        '                  targetSmr, targetBank, newSmr, native_ufs_dpu_state, fsr);\n'
        '        }\n'
        '      } else {\n'
        '        native_ufs_dpu_state = 0x5ead0001U;\n'
        '      }\n'
        '    } else if (scanout) {\n'
        '      native_ufs_dpu_state = 0xdead0001U;\n'
        '    }',
        'NativeUfs.cpp SM8150 dynamic SMR/bank fallback',
    )
    # SM8150 display CB2 only. Share the register image across initial bind and rearm.
    anchor = 'static bool dpuTlbSync (uintptr_t cb)'
    cpp = replace_exact(cpp, anchor, """static constexpr uint32_t kNabuCbar = 0x0001f300U;
static constexpr uint32_t kNabuTcr = 0x80800420U; // TG1=4K, EPD1, T0SZ=32
static constexpr uint32_t kNabuMair = 0xff44U;
static constexpr uint32_t kNabuSctlr = 0x1027U;
static bool nabuDpuEnabled (uint32_t value)
{
  // ASIDPNE can read as zero.
  return (value | 0x1000U) == kNabuSctlr;
}
""" + anchor, 'CB2 register image')
    cpp = replace_exact(cpp, '  write32 (cb, 0x7f0, 0);   // TLBSYNC',
                        '  __asm__ volatile ("dsb sy" ::: "memory");\n'
                        '  write32 (cb, 0x7f0, ~0U);   // TLBSYNC', 'CB2 sync')
    cpp = replace_exact(cpp, 'scanout && found != 0xffffffffU && bank < banks && bank != ufsBank',
                        'scanout && bank == 2U && bank < banks && bank != ufsBank && native_ufs_dpu_smmu[8] == 1U',
                        'CB2 VA64 only')
    cpp = replace_exact(cpp, '0x1000 + gDpuBank * 4, 1U << 16);',
                        '0x1000 + gDpuBank * 4, kNabuCbar);', 'CB2 resume CBAR')
    cpp = replace_exact(cpp, '  bool ok = (smr == gDpuSmrValue',
                        """  const auto imageMatches = [] () {
    return read32 (gDpuSmmuBase, 0x1008) == kNabuCbar &&
           read32 (gDpuSmmuBase, 0x1808) == 1U &&
           read32 (gDpuCb, 0x30) == kNabuTcr && read32 (gDpuCb, 0x38) == kNabuMair &&
           read32 (gDpuCb, 0x24) == static_cast<uint32_t> (gDpuL1Pa >> 32);
  };
  bool ok = (imageMatches () && smr == gDpuSmrValue""", 'verify resumed CB2')
    cpp = replace_exact(cpp, '(sctlr & 1U) && ttbrLo ==', 'nabuDpuEnabled (sctlr) && ttbrLo ==',
                        'verify resumed SCTLR')
    cpp = replace_exact(cpp, '  if (!ok) {\n    write32 (gDpuSmmuBase,',
                        '  if (!ok && (sctlr & 1U)) {IOLockUnlock (gDpuLock); return false;}\n'
                        '  if (!ok) {\n    write32 (gDpuSmmuBase,', 'avoid rewriting live CB2')
    cpp = replace_exact(cpp, 'ok = (read32 (gDpuCb, 0x0) & 1U) != 0U &&',
                        'ok = nabuDpuEnabled (read32 (gDpuCb, 0x0)) &&', 'CB2 rearm readback')
    anchor = '  gDpuSlotPages[slot] = count;\n  IOLockUnlock (gDpuLock);\n'
    cpp = replace_exact(cpp, anchor + '  return synced ? iova : 0;',
                        anchor + r"""  static unsigned loggedMap;
  if (count && !__atomic_exchange_n (&loggedMap, 1U, __ATOMIC_RELAXED))
    printf ("NativeUfs: first DPU map slot=%u pages=%u iova=%08x synced=%u\n",
            slot, count, iova, static_cast<unsigned> (synced));
  return synced ? iova : 0;""", 'first DPU map breadcrumb')
    # NativeLegacyDisplay treats bit 31 as ready. Preserve the failure step
    # without publishing that bit, including the two allocation failure sites.
    for step, count in ((1, 1), (2, 2), (3, 1), (4, 1), (5, 1)):
        prefix = 'native_ufs_dpu_state = ' if step <= 2 else 'undo ('
        cpp = replace_exact(cpp, f'{prefix}0xdead000{step}U',
                            f'{prefix}0x5ead000{step}U',
                            f'NativeUfs.cpp DPU failure {step}', count)
    cpp = cpp.replace('0xdead000n the step', '0x5ead000n the step')
    # Keep the upstream export window closed. The nabu writer claims only its
    # two slots, after the writable Data store has proved its own boundaries.
    headers = Path(__file__).resolve().parents[1] / 'ufs'
    identity = hashlib.sha256(cpp.encode())
    for name in ('NabuLogCore.h', 'NabuLogFormat.h', 'NabuLogMac27.h'):
        data = (headers / name).read_bytes()
        identity.update(data)
        (src_dir / name).write_bytes(data)
    marker = 'extern "C" unsigned native_ufs_store_mode (void)'
    cpp = replace_exact(cpp, marker,
        'static constexpr unsigned char NABU_WRITER_ID[32] = {' +
        ','.join(map(str, identity.digest())) + '};\n#include "NabuLogMac27.h"\n' + marker,
        'macOS diagnostic writer')
    marker = '        gStoreRegionBlocks = blocks;'
    cpp = replace_exact(cpp, marker, marker + '\n        nabu_persist::start();', 'Data store ready')
    cpp_path.write_text(cpp, encoding='utf-8')


def patch_volatile_big_ramblock(ram_dir):
    """Allow volatile in-RAM writes on >2 GiB packed seeds when persistent UFS store is off (isBig && !direct)."""
    ram_path = ram_dir / 'NativeRamBlock.cpp'
    ram = ram_path.read_text(encoding='utf-8')
    ram = replace_exact(
        ram,
        '  SeedDisk big = {};\n'
        '  bool isBig = false;\n',
        '  SeedDisk big = {};\n'
        '  bool isBig = false;\n'
        '  // Volatile in-RAM page overlay for >2 GiB packed seeds when persistent UFS store is disabled (isBig && !direct).\n'
        '  struct VolatilePageNode {\n'
        '    uint64_t index;\n'
        '    uint8_t *page;\n'
        '    VolatilePageNode *next;\n'
        '  };\n'
        '  static constexpr uint32_t kBigOverlayBuckets = 16384;\n'
        '  VolatilePageNode **bigOverlay = nullptr;\n'
        '  uint64_t bigOverlayPages = 0;\n'
        '  static uint32_t bigOverlayBucket(uint64_t index) {\n'
        '    return static_cast<uint32_t>((index * 11400714819323198485ULL) >> 50) & (kBigOverlayBuckets - 1);\n'
        '  }\n'
        '  uint8_t *findBigOverlayPage(uint64_t index) const {\n'
        '    if (!bigOverlay) return nullptr;\n'
        '    for (VolatilePageNode *n = bigOverlay[bigOverlayBucket(index)]; n; n = n->next) {\n'
        '      if (n->index == index) return n->page;\n'
        '    }\n'
        '    return nullptr;\n'
        '  }\n',
        'NativeRamBlock.cpp volatile big overlay members',
    )
    ram = replace_exact(
        ram,
        '  uint64_t actual;bool noMemory=false;\n'
        '  if(isBig && !direct) {\n'
        '    // Before the store is attached (APFS probes the disk for its volume UUID long before the kernel asks for the Data volume, which is what\n'
        '    // attaches the store) a disk this size is read from its seed alone; it has no volatile mode, so writes wait.\n'
        '    if(buffer->getDirection()==kIODirectionIn) {\n'
        '      struct SeedReadOps {\n'
        '        IOMemoryDescriptor *buffer;\n'
        '        uint64_t copy(uint64_t at,const void *p,uint64_t n){return buffer->writeBytes(at,p,n);}\n'
        '      } rops={buffer};\n'
        '      static const uint8_t zero[4096]={};\n'
        '      uint64_t done=0,offset=block*512;\n'
        '      while(done<bytes) {\n'
        '        uint64_t at=offset+done,index=at/4096,skip=at&4095,n=4096-skip;\n'
        '        if(n>bytes-done)n=bytes-done;\n'
        '        const uint8_t *page=big.find(index);\n'
        '        uint64_t got=rops.copy(done,(page?page:zero)+skip,n);\n'
        '        done+=got;if(got!=n)break;\n'
        '      }\n'
        '      __atomic_fetch_add(&native_ram_block_reads,1,__ATOMIC_RELAXED);\n'
        '      IOReturn early=done==bytes?kIOReturnSuccess:kIOReturnIOError;\n'
        '      if(early)__atomic_fetch_add(&native_ram_block_failures,1,__ATOMIC_RELAXED);\n'
        '      IOLockUnlock(gate);\n'
        '      completion->action(completion->target,completion->parameter,early,done);\n'
        '      return kIOReturnSuccess;\n'
        '    }\n'
        '    IOLockUnlock(gate);return kIOReturnNotReady;\n'
        '  }\n',
        '  uint64_t actual;bool noMemory=false;\n'
        '  if(isBig && !direct) {\n'
        '    // Volatile RAM-backed sparse overlay for >2 GiB packed seeds when persistent UFS store is off.\n'
        '    // Reads check bigOverlay first, then fall back to the immutable SeedDisk (or zero).\n'
        '    // Writes lazily allocate 4 KiB pages into bigOverlay (preserving seed bytes on partial-page writes).\n'
        '    static const uint8_t zero[4096]={};\n'
        '    const bool write = buffer->getDirection() == kIODirectionOut;\n'
        '    uint64_t done = 0, offset = block * 512;\n'
        '    if (write && !bigOverlay) {\n'
        '      bigOverlay = static_cast<VolatilePageNode **>(IOMallocZero(kBigOverlayBuckets * sizeof(VolatilePageNode *)));\n'
        '      if (!bigOverlay) {\n'
        '        noMemory = true;\n'
        '      } else {\n'
        '        IOLog("NativeRamBlock: enabled volatile RAM overlay for %llu GiB seed (storeMode=0)\\n",\n'
        '              static_cast<unsigned long long>(big.bytes >> 30));\n'
        '      }\n'
        '    }\n'
        '    while (!noMemory && done < bytes) {\n'
        '      uint64_t at = offset + done, index = at / 4096, skip = at & 4095, n = 4096 - skip;\n'
        '      if (n > bytes - done) n = bytes - done;\n'
        '      if (!write) {\n'
        '        const uint8_t *page = findBigOverlayPage(index);\n'
        '        if (!page) page = big.find(index);\n'
        '        uint64_t got = buffer->writeBytes(done, (page ? page : zero) + skip, n);\n'
        '        if (got > n) break;\n'
        '        done += got;\n'
        '        if (got != n) break;\n'
        '      } else {\n'
        '        uint8_t *page = findBigOverlayPage(index);\n'
        '        if (!page) {\n'
        '          page = static_cast<uint8_t *>(IOMallocZero(4096));\n'
        '          VolatilePageNode *node = page ? static_cast<VolatilePageNode *>(IOMallocZero(sizeof(VolatilePageNode))) : nullptr;\n'
        '          if (!page || !node) {\n'
        '            if (page) IOFree(page, 4096);\n'
        '            if (node) IOFree(node, sizeof(VolatilePageNode));\n'
        '            noMemory = true;\n'
        '            break;\n'
        '          }\n'
        '          if (skip != 0 || n < 4096) {\n'
        '            if (const uint8_t *seedPage = big.find(index)) memcpy(page, seedPage, 4096);\n'
        '          }\n'
        '          const uint32_t bkt = bigOverlayBucket(index);\n'
        '          node->index = index;\n'
        '          node->page = page;\n'
        '          node->next = bigOverlay[bkt];\n'
        '          bigOverlay[bkt] = node;\n'
        '          ++bigOverlayPages;\n'
        '          native_ram_block_resident_bytes = big.resident + bigOverlayPages * 4096ULL;\n'
        '        }\n'
        '        uint64_t got = buffer->readBytes(done, page + skip, n);\n'
        '        if (got > n) break;\n'
        '        done += got;\n'
        '        if (got != n) break;\n'
        '      }\n'
        '    }\n'
        '    IOReturn status = done == bytes ? kIOReturnSuccess : noMemory ? kIOReturnNoMemory : kIOReturnIOError;\n'
        '    if (status) __atomic_fetch_add(&native_ram_block_failures, 1, __ATOMIC_RELAXED);\n'
        '    const uint64_t spent = mach_absolute_time() - entered;\n'
        '    __atomic_fetch_add(write ? &native_ram_block_writes : &native_ram_block_reads, 1, __ATOMIC_RELAXED);\n'
        '    __atomic_fetch_add(write ? &native_data_io_writes : &native_data_io_reads, 1, __ATOMIC_RELAXED);\n'
        '    __atomic_fetch_add(write ? &native_data_io_write_bytes : &native_data_io_read_bytes, bytes, __ATOMIC_RELAXED);\n'
        '    __atomic_fetch_add(write ? &native_data_io_write_ticks : &native_data_io_read_ticks, spent, __ATOMIC_RELAXED);\n'
        '    __atomic_fetch_add(&native_data_io_gate_ticks, gated - entered, __ATOMIC_RELAXED);\n'
        '    for (uint64_t seen = __atomic_load_n(&native_data_io_max_ticks, __ATOMIC_RELAXED); spent > seen &&\n'
        '         !__atomic_compare_exchange_n(&native_data_io_max_ticks, &seen, spent, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED);) {}\n'
        '    IOLockUnlock(gate);\n'
        '    completion->action(completion->target, completion->parameter, status, done);\n'
        '    return kIOReturnSuccess;\n'
        '  }\n',
        'NativeRamBlock.cpp volatile big overlay read/write',
    )
    ram = replace_exact(
        ram,
        '  if (isBig) {\n'
        '    for (uint64_t k = 0; k < big.count; ++k) IOFree(big.page[k], 4096);\n',
        '  if (bigOverlay) {\n'
        '    for (uint32_t b = 0; b < kBigOverlayBuckets; ++b) {\n'
        '      for (VolatilePageNode *n = bigOverlay[b]; n; ) {\n'
        '        VolatilePageNode *next = n->next;\n'
        '        if (n->page) IOFree(n->page, 4096);\n'
        '        IOFree(n, sizeof(VolatilePageNode));\n'
        '        n = next;\n'
        '      }\n'
        '    }\n'
        '    IOFree(bigOverlay, kBigOverlayBuckets * sizeof(VolatilePageNode *));\n'
        '    bigOverlay = nullptr; bigOverlayPages = 0;\n'
        '  }\n'
        '  if (isBig) {\n'
        '    for (uint64_t k = 0; k < big.count; ++k) IOFree(big.page[k], 4096);\n',
        'NativeRamBlock.cpp volatile big overlay free',
    )
    ram_path.write_text(ram, encoding='utf-8')


def find_objcopy():
    extra = ('/opt/homebrew/opt/llvm/bin', '/opt/homebrew/opt/lld/bin',
             '/usr/local/opt/llvm/bin', '/usr/local/opt/lld/bin')
    return shutil.which('llvm-objcopy') or shutil.which('llvm-objcopy', path=os.pathsep.join(extra))


def compile_late_object(command, cwd, source, output, objcopy):
    """Compile a C++ source into a late-registered object (no __mod_init_func, globalized init symbol)."""
    late = output.with_suffix('.late.o')
    init_sym = f'__GLOBAL__sub_I_{source.name}'
    if objcopy:
        res = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output.with_suffix('.log').write_text(res.stdout, encoding='utf-8')
        if res.returncode:
            raise SystemExit(res.stdout[-6000:])
        subprocess.run([objcopy, '--remove-section=__DATA,__mod_init_func',
                        f'--globalize-symbol={init_sym}', str(output), str(late)], check=True)
        return late

    # Fallback when llvm-objcopy is unavailable (e.g. macos-26-intel without Homebrew LLVM):
    # emit assembly (-S), strip __DATA,__mod_init_func, add .globl _<init_sym>, and assemble (-c).
    asm = output.with_suffix('.s')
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
    output.with_suffix('.log').write_text(res.stdout, encoding='utf-8')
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

    # Assemble using the same compiler driver and target flags
    as_cmd = [command[0]]
    for i, tok in enumerate(command[1:], 1):
        if tok in ('-target', '-arch', '-isysroot'):
            as_cmd.extend([tok, command[i + 1]])
        elif tok.startswith(('-miphoneos-version-min=', '-mmacosx-version-min=', '-march=')):
            as_cmd.append(tok)
    as_cmd.extend(['-c', str(asm), '-o', str(late)])
    res2 = subprocess.run(as_cmd, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if res2.returncode:
        raise SystemExit(res2.stdout[-4000:])
    return late


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=Path.cwd())
    parser.add_argument('--device', type=Path)
    args = parser.parse_args()

    tree = args.tree.resolve()
    device = (args.device or Path(os.environ['UNIXNU_DEVICE'])).resolve()
    sys.path.insert(0, str(tree / 'scripts'))

    build_id = os.environ.get('UNIXNU_IPSW_BUILD')
    if not build_id:
        parser.error('UNIXNU_IPSW_BUILD is not set; run through unixnu build kernel')
    if os.environ.get('UNIXNU_XNU_ARCH', 'arm64e') != 'arm64e':
        parser.error('This builder requires an arm64e OS profile')

    build = load_helper('source_compile', tree / 'scripts/build-sheng-source-drivers.py')
    headers = load_helper('source_headers', tree / 'scripts/prepare-storage-headers.py')
    target = load_helper('source_target', tree / 'scripts/kernel_target.py')

    storage = (tree / 'refer/IOStorageFamily').resolve()
    out = tree / 'build/nabu-source-storage'
    out.mkdir(parents=True, exist_ok=True)
    header_report = headers.prepare(storage, '7edb88fbae296fb7c8ce2f64e115e116e566d51c', out / 'headers')

    # Locate signed policy headers (local build/verified-root-<build> or device scripts/policies/<os_profile>)
    policies = tree / f'build/verified-root-{build_id}'
    if not policies.is_dir():
        os_profile_env = os.environ.get('UNIXNU_OS_PROFILE')
        os_profile = Path(os_profile_env).parent.name if os_profile_env else 'macos-27.3-26C5035r'
        for base in (tree, device):
            cand = base / 'scripts/policies' / os_profile
            if (cand / 'OS/trusted-key.bin').is_file():
                policies = cand
                break
        else:
            parser.error(f'no policy directory found for {os_profile}')

    tables_in_userdata = os.environ.get('XNU_SOURCE_STORAGE_TABLES', '') == 'userdata'
    default_policies = 'OS,SystemOS,App' if (policies / 'App').is_dir() else 'OS,SystemOS'
    selected = [n.strip() for n in os.environ.get('XNU_SOURCE_STORAGE_POLICIES', default_policies).split(',')
                if n.strip() in ('OS', 'SystemOS', 'App')]
    key = (policies / f'{selected[0]}/trusted-key.bin').read_bytes()
    if len(key) != 395 or any(key != (policies / f'{n}/trusted-key.bin').read_bytes() for n in selected):
        parser.error('All selected policies must share the same 395-byte owner anchor')

    manifests = []
    for name, prefix in (('OS', 'UNIXNU_ROOT_OS'), ('SystemOS', 'UNIXNU_ROOT_SYSTEMOS'), ('App', 'UNIXNU_ROOT_APP')):
        if name not in selected:
            continue
        digest, identity = os.environ.get(prefix + '_SHA256'), os.environ.get(prefix + '_UUID')
        if not (digest and identity):
            parser.error(f'missing OS profile [root] digest/UUID for {name}')
        pdir = policies / name
        verification = json.loads((pdir / 'verification.json').read_text(encoding='utf-8'))
        if (not verification['real_c_signature_and_block_verification'] or
                verification['image_sha256'] != digest or verification['volume_uuid'] != identity.upper() or
                verification['trusted_key_sha256'] != hashlib.sha256(key).hexdigest()):
            parser.error(f'{name}: verification.json mismatch against {build_id}')
        header = pdir / 'manifest.header.bin'
        data = header.read_bytes() if (tables_in_userdata and header.is_file()) else (pdir / 'manifest.bin').read_bytes()
        if len(data) < 544 or data[56:88].hex() != digest:
            parser.error(f'{name}: policy header digest mismatch')
        manifests.append(data[:544] if tables_in_userdata else data)

    cursor = 32 + 16 * len(manifests)
    table = bytearray()
    for data in manifests:
        table += struct.pack('<QQ', cursor, len(data))
        cursor += len(data)
    bundle = struct.pack('<8sQQQ', b'VROOTB01', 1, len(manifests), cursor) + table + b''.join(manifests)
    (out / 'root-policies.bin').write_bytes(bundle)

    anchor = out / 'RootAnchor.c'
    anchor.write_text('#include <stdint.h>\nconst uint8_t verified_root_key[395] = {' +
                      ','.join(str(b) for b in key) + '};\n', encoding='utf-8')

    base = out / 'IOBlockStorageDevice.cpp'
    original = (storage / 'IOBlockStorageDevice.cpp').read_text(encoding='utf-8')
    macro = 'OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)'
    if original.count(macro) != 1:
        parser.error('Pinned IOBlockStorageDevice registration macro changed')
    base.write_text(original.replace(macro, '''
extern "C" const OSMetaClass *native_source_storage_parent(void);
OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )
IOBlockStorageDevice::MetaClass::MetaClass()
    : OSMetaClass("UniXNUBlockStorageDevice", native_source_storage_parent(), sizeof(IOBlockStorageDevice)) {}
OSDefineAbstractStructors(IOBlockStorageDevice, IOService)
OSDefineOperatorMethods(IOBlockStorageDevice)
'''), encoding='utf-8')

    # Prepare patched SM8150 copy of upstream ShengUfs
    ufs_upstream = tree / 'drivers/ShengUfs'
    if not (ufs_upstream / 'NativeUfs.cpp').is_file():
        parser.error(f'ShengUfs not found at {ufs_upstream}')
    ufs_work = out / 'ufs-src'
    shutil.rmtree(ufs_work, ignore_errors=True)
    shutil.copytree(ufs_upstream, ufs_work, ignore=shutil.ignore_patterns('.git', 'tests'))
    shutil.copyfile(device / 'package/NabuPerf.h', ufs_work / 'NabuPerf.h')
    patch_sm8150_ufs(ufs_work)

    obj = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp_rec = json.loads((obj / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    c_rec = json.loads((obj / 'osfmk/DEVELOPMENT/startup.o.json').read_text().strip().rstrip(','))

    verified_root_dir = tree / 'kits/VerifiedRoot'
    virtio_block_dir = tree / 'drivers/VirtioMmioBlock'
    ram_upstream = tree / 'drivers/RamBlock'
    if not (ram_upstream / 'NativeRamBlock.cpp').is_file():
        parser.error(f'RamBlock not found at {ram_upstream}')
    ram_work = out / 'ram-src'
    shutil.rmtree(ram_work, ignore_errors=True)
    shutil.copytree(ram_upstream, ram_work, ignore=shutil.ignore_patterns('.git', 'Test'))
    patch_volatile_big_ramblock(ram_work)
    ram_source = ram_work / 'NativeRamBlock.cpp'
    includes = ['-I', str(out / 'headers/include'), '-I', str(verified_root_dir / 'include'),
                '-I', str(virtio_block_dir), '-I', str(tree / '.cache/xnu-work/osfmk')]
    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',
             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1']
    if os.environ.get('UNIXNU_XNU_TARGET') == 'macosx':
        osx = out / 'macos-target.h'
        osx.write_text('/* Generated: macOS IOStorageFamily ABI on iOS-triple kernel. */\n'
                       '#include <TargetConditionals.h>\n#undef TARGET_OS_OSX\n#define TARGET_OS_OSX 1\n',
                       encoding='utf-8')
        flags += ['-include', str(osx)]

    sources = [
        base,
        ufs_work / 'NativeUfs.cpp',
        ram_source,
        device / 'package/SourceStorage.cpp',
        device / 'package/SourceRootPolicies.cpp',
        device / 'package/SourceRootBinding.cpp',
        verified_root_dir / 'src/verified_root.c',
        verified_root_dir / 'adapters/xnu_crypto.c',
        anchor,
    ]
    late_names = {'IOBlockStorageDevice.cpp', 'NativeUfs.cpp', 'NativeRamBlock.cpp'}
    objcopy = find_objcopy()
    print(f'nabu-source-storage: objcopy={objcopy or "asm-fallback"}', flush=True)

    objects = []
    for source in sources:
        record = c_rec if source.suffix == '.c' else cpp_rec
        output = out / (source.stem + '.o')
        command = build.compile_command(record, source, output, includes, flags)
        if source == base:
            command.append('-Wno-error')
        (out / (source.stem + '.command.json')).write_text(json.dumps(command, indent=2) + '\n', encoding='utf-8')
        if source.name in late_names:
            final_obj = compile_late_object(command, record['directory'], source, output, objcopy)
        else:
            res = subprocess.run(command, cwd=record['directory'], text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (out / (source.stem + '.log')).write_text(res.stdout, encoding='utf-8')
            if res.returncode:
                raise SystemExit(res.stdout[-6000:])
            final_obj = output
        target.check_object(final_obj.read_bytes(), source.name)
        objects.append(final_obj)

    archive = out / 'libNabuSourceStorage.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *(str(o) for o in objects)], check=True)
    # Keep catalog output path populated too
    catalog_output = tree / 'build/sheng-ufs/libShengUfs.a'
    catalog_output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(archive, catalog_output)
    print(f'nabu-source-storage: built {archive} ({archive.stat().st_size} bytes)', flush=True)


if __name__ == '__main__':
    main()
