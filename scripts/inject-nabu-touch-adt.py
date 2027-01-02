#!/usr/bin/env python3
"""Inject /nabu-touch (NT36523 firmware + partition table + HW CRC bank) into an Apple DeviceTree (.adt).

Matches platform/NabuTouch.cpp loadFirmware() and Linux nt36xxx_fw_update.c nvt_bin_header_parser():
  - firmware   : raw novatek_nt36523_fw.bin bytes
  - partitions : packed <3I triples {sram_addr, bin_addr, size + 1} for every partition with size > 0
  - crc-bank   : packed <6I {ILM_sram, ILM_size, ILM_crc, DLM_sram, DLM_size, DLM_crc}
  - swap-xy    : <I (default 0)
  - invert-x   : <I (default 0)
  - invert-y   : <I (default 0)
"""
import argparse
from pathlib import Path
import struct
import sys


def parse_nt36523_fw(fw: bytes):
    """Parse NT36523 binary firmware header identically to nvt_bin_header_parser()."""
    if len(fw) < 0x40:
        raise ValueError(f'Firmware too small: {len(fw)} bytes')
    end = struct.unpack_from('<I', fw, 0)[0]
    cascade = (fw[0x20] & 0x02) >> 1
    ovly_info = (fw[0x28] & 0x10) >> 4
    ovly_sec_num = (fw[0x28] & 0x0F) if ovly_info else 0

    info_sec_num = 0
    pos = 0x30
    limit = (end // 2) if cascade else end
    while pos < limit:
        info_sec_num += 1
        pos += 0x10
    if cascade:
        info_sec_num += 1

    ilm_dlm_num = 2
    partition_count = ilm_dlm_num + ovly_sec_num + info_sec_num
    find_bin_header = 0
    bin_map = []

    for i in range(partition_count):
        if i < ilm_dlm_num:
            baddr, saddr, sz = struct.unpack_from('<3I', fw, i * 12)
            crc = struct.unpack_from('<I', fw, 0x18 + i * 4)[0]
            name = 'ILM' if i == 0 else 'DLM'
        elif i < ilm_dlm_num + info_sec_num:
            if find_bin_header and cascade:
                pos = end - 0x10
            else:
                pos = 0x30 + 0x10 * (i - ilm_dlm_num)
            saddr, sz, baddr, crc = struct.unpack_from('<4I', fw, pos)
            if baddr < end and sz != 0:
                name = 'Header'
                find_bin_header = 1
            else:
                name = f'Info-{i - ilm_dlm_num}'
        else:
            pos = bin_map[1]['bin'] + 0x10 * (i - ilm_dlm_num - info_sec_num)
            saddr, sz, baddr, crc = struct.unpack_from('<4I', fw, pos)
            name = f'Overlay-{i - ilm_dlm_num - info_sec_num}'

        if baddr + sz > len(fw):
            raise ValueError(f'Partition [{i}] {name} exceeds firmware size: {baddr:#x}+{sz:#x} > {len(fw):#x}')
        bin_map.append({'name': name, 'sram': saddr, 'bin': baddr, 'size': sz, 'crc': crc})

    parts = []
    for entry in bin_map:
        if entry['size'] == 0:
            continue
        length_to_write = entry['size'] + 1
        if entry['bin'] + length_to_write > len(fw):
            raise ValueError(
                f"Partition {entry['name']} write range {entry['bin']:#x}+{length_to_write:#x} > {len(fw):#x}"
            )
        parts.append((entry['sram'], entry['bin'], length_to_write))

    if not parts:
        raise ValueError('No non-empty firmware partitions found')

    ilm, dlm = bin_map[0], bin_map[1]
    crc_bank = (ilm['sram'], ilm['size'], ilm['crc'], dlm['sram'], dlm['size'], dlm['crc'])
    return parts, crc_bank


def read_adt_node(blob: bytes, at: int, depth: int = 0):
    if depth > 64 or len(blob) - at < 8:
        raise ValueError(f'Truncated ADT node header at {at}')
    n_props, n_children = struct.unpack_from('<II', blob, at)
    at += 8
    props = []
    for _ in range(n_props):
        if len(blob) - at < 36:
            raise ValueError(f'Truncated ADT property header at {at}')
        raw_name, raw_len = struct.unpack_from('<32sI', blob, at)
        at += 36
        length = raw_len & 0x7FFFFFFF
        if length > len(blob) - at:
            raise ValueError(f'Truncated ADT property payload at {at} (len={length})')
        data = blob[at:at + length]
        at += length + (-length % 4)
        props.append((raw_name, raw_len, data))
    children = []
    for _ in range(n_children):
        child, at = read_adt_node(blob, at, depth + 1)
        children.append(child)
    return (props, children), at


def write_adt_node(node) -> bytes:
    props, children = node
    out = [struct.pack('<II', len(props), len(children))]
    for raw_name, raw_len, data in props:
        if len(raw_name) != 32:
            raise ValueError('ADT property name must be 32 bytes')
        out.append(struct.pack('<32sI', raw_name, raw_len))
        out.append(data)
        pad = -len(data) % 4
        if pad:
            out.append(bytes(pad))
    for child in children:
        out.append(write_adt_node(child))
    return b''.join(out)


def make_prop(name: str, data: bytes):
    encoded = name.encode('ascii')
    if len(encoded) > 31:
        raise ValueError(f'ADT property name too long: {name}')
    return (encoded.ljust(32, b'\0'), len(data), data)


def node_name(node) -> str:
    for raw_name, _, data in node[0]:
        if raw_name.split(b'\0', 1)[0] == b'name':
            return data.split(b'\0', 1)[0].decode('ascii', 'replace')
    return ''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--adt', required=True, type=Path, help='Input kernel.macho.adt')
    parser.add_argument('--fw', type=Path, default=None, help='Input novatek_nt36523_fw.bin (optional if only patching --product-name)')
    parser.add_argument('--out', required=True, type=Path, help='Output kernel.macho.adt (may equal --adt)')
    parser.add_argument('--swap-xy', type=int, default=0)
    parser.add_argument('--invert-x', type=int, default=0)
    parser.add_argument('--invert-y', type=int, default=0)
    parser.add_argument('--product-name', type=str, default=None,
                        help='Update ONLY product-name and product-description inside /product node')
    parser.add_argument('--wifi-fw-dir', type=Path, default=None,
                        help='Directory containing modem.mbn, wlanmdsp.mbn, and board-2.bin to inject into /nabu-wifi-fw')
    args = parser.parse_args()

    if args.fw is None and args.product_name is None and args.wifi_fw_dir is None:
        raise SystemExit('Must specify --fw, --product-name, and/or --wifi-fw-dir')

    adt_blob = args.adt.read_bytes()
    root, end = read_adt_node(adt_blob, 0)
    if end != len(adt_blob):
        raise SystemExit(f'ADT trailing bytes: {len(adt_blob) - end}')

    root_props, root_children = root
    new_children = list(root_children)

    fw_info = ''
    if args.fw is not None:
        fw_blob = args.fw.read_bytes()
        parts, crc_bank = parse_nt36523_fw(fw_blob)
        parts_blob = b''.join(struct.pack('<3I', sram, baddr, length) for sram, baddr, length in parts)
        bank_blob = struct.pack('<6I', *crc_bank)

        touch_props = [
            make_prop('name', b'nabu-touch\0'),
            make_prop('firmware', fw_blob),
            make_prop('partitions', parts_blob),
            make_prop('crc-bank', bank_blob),
            make_prop('swap-xy', struct.pack('<I', args.swap_xy)),
            make_prop('invert-x', struct.pack('<I', args.invert_x)),
            make_prop('invert-y', struct.pack('<I', args.invert_y)),
        ]
        touch_node = (touch_props, [])
        new_children = [c for c in new_children if node_name(c) != 'nabu-touch']
        new_children.append(touch_node)
        fw_info = (
            f'fw={len(fw_blob)}B parts={len(parts)} ({len(parts_blob)}B) '
            f'crc-bank=24B swap={args.swap_xy} invx={args.invert_x} invy={args.invert_y} '
        )

    prod_info = ''
    if args.product_name is not None:
        pname_bytes = args.product_name.encode('utf-8') + b'\0'
        found_product = False
        updated_children = []
        for c in new_children:
            if node_name(c) == 'product':
                found_product = True
                c_props, c_sub = c
                new_props = []
                saw_pn = False
                saw_pd = False
                for raw_name, raw_len, data in c_props:
                    key = raw_name.split(b'\0', 1)[0].decode('ascii', 'replace')
                    if key == 'product-name':
                        new_props.append(make_prop('product-name', pname_bytes))
                        saw_pn = True
                    elif key == 'product-description':
                        new_props.append(make_prop('product-description', pname_bytes))
                        saw_pd = True
                    else:
                        new_props.append((raw_name, raw_len, data))
                if not saw_pn:
                    new_props.append(make_prop('product-name', pname_bytes))
                if not saw_pd:
                    new_props.append(make_prop('product-description', pname_bytes))
                updated_children.append((new_props, c_sub))
            else:
                updated_children.append(c)
        if not found_product:
            raise SystemExit('/product node not found in ADT')
        new_children = updated_children
        prod_info = f'product-name="{args.product_name}" '

    wifi_info = ''
    if args.wifi_fw_dir is not None:
        wifi_dir = args.wifi_fw_dir
        specs = (
            ('modem.mbn', 'modem-mbn', True),
            ('wlanmdsp.mbn', 'wlanmdsp-mbn', True),
            ('board-2.bin', 'board-2-bin', False),
        )
        wifi_props = [make_prop('name', b'nabu-wifi-fw\0')]
        parts_summary = []
        for fname, prop, check_elf in specs:
            fpath = wifi_dir / fname
            if not fpath.is_file():
                raise SystemExit(f'Missing Wi-Fi firmware file: {fpath}')
            blob = fpath.read_bytes()
            if not blob:
                raise SystemExit(f'Empty Wi-Fi firmware file: {fpath}')
            if check_elf and blob[:4] != b'\x7fELF':
                raise SystemExit(f'Invalid ELF magic in {fpath}')
            wifi_props.append(make_prop(prop, blob))
            parts_summary.append(f'{fname}={len(blob)}B')
        wifi_node = (wifi_props, [])
        new_children = [c for c in new_children if node_name(c) != 'nabu-wifi-fw']
        new_children.append(wifi_node)
        wifi_info = 'wifi=(' + ','.join(parts_summary) + ') '

    new_blob = write_adt_node((root_props, new_children))

    # DarwinBoot reads kernel.macho.adt with SIZE_16MB (16 MiB) ceiling.
    k_max_adt = 16 * 1024 * 1024
    if len(new_blob) > k_max_adt:
        raise SystemExit(f'Resulting ADT size {len(new_blob)}B exceeds DarwinBoot 16 MiB limit ({k_max_adt}B)')

    # Round-trip self-check
    check_root, check_end = read_adt_node(new_blob, 0)
    if check_end != len(new_blob):
        raise SystemExit('Round-trip ADT length mismatch')
    names = [node_name(c) for c in check_root[1]]
    if args.fw is not None and 'nabu-touch' not in names:
        raise SystemExit('Injected /nabu-touch missing after round-trip')
    if args.wifi_fw_dir is not None and 'nabu-wifi-fw' not in names:
        raise SystemExit('Injected /nabu-wifi-fw missing after round-trip')

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(new_blob)
    print(f'Updated {args.out}: {fw_info}{prod_info}{wifi_info}adt={len(adt_blob)}B -> {len(new_blob)}B')


if __name__ == '__main__':
    main()
