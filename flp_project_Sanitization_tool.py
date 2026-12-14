#!/usr/bin/env python3
"""
FLP Project Inspector / Sanitizer

Defensive utility for inspecting FL Studio's chunked FLP container and
neutralizing suspicious embedded BMP palette-count fields.

It does not create malformed exploit files, execute payloads, or launch FL Studio.
The original project is never modified; sanitize always writes a new file.

Examples:
  python flp_project_tool.py inspect calc.flp
  python flp_project_tool.py sanitize calc.flp calc_sanitized.flp
  python flp_project_tool.py verify calc_sanitized.flp
"""

import argparse
import json
import struct
import sys
from pathlib import Path

POC_CLR_USED = 0x800001DE


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def parse_container(data):
    """Validate the basic FLhd + FLdt chunk framing used by this sample."""
    if len(data) < 22 or data[:4] != b"FLhd":
        raise ValueError("Not a recognized FLP file: missing FLhd header")

    header_len = u32(data, 4)
    header_end = 8 + header_len
    if header_end + 8 > len(data):
        raise ValueError("FLhd chunk length exceeds file size")

    if data[header_end:header_end + 4] != b"FLdt":
        raise ValueError("Expected FLdt immediately after FLhd")

    data_len = u32(data, header_end + 4)
    data_start = header_end + 8
    data_end = data_start + data_len

    if data_end != len(data):
        raise ValueError(
            f"FLdt length mismatch: chunk ends at {data_end}, file ends at {len(data)}"
        )

    return {
        "header_length": header_len,
        "data_length": data_len,
        "data_start": data_start,
        "data_end": data_end,
    }


def parse_bmp(data, offset):
    """Read a 40-byte BITMAPINFOHEADER without decoding image pixels."""
    if offset + 54 > len(data) or data[offset:offset + 2] != b"BM":
        return None

    dib_size = u32(data, offset + 14)
    if dib_size != 40:
        return None

    width, height = struct.unpack_from("<ii", data, offset + 18)
    planes, bpp = struct.unpack_from("<HH", data, offset + 26)
    clr_used = u32(data, offset + 46)
    clr_important = u32(data, offset + 50)

    return {
        "offset": offset,
        "bmp_file_size": u32(data, offset + 2),
        "pixel_data_offset": u32(data, offset + 10),
        "dib_header_size": dib_size,
        "width": width,
        "height": height,
        "planes": planes,
        "bits_per_pixel": bpp,
        "biClrUsed": clr_used,
        "biClrUsed_hex": f"0x{clr_used:08X}",
        "biClrImportant": clr_important,
        "exact_sample_value": clr_used == POC_CLR_USED,
        "high_bit_set": bool(clr_used & 0x80000000),
    }


def find_bmps(data):
    found = []
    pos = 0
    while True:
        pos = data.find(b"BM", pos)
        if pos < 0:
            break
        item = parse_bmp(data, pos)
        if item:
            found.append(item)
        pos += 2
    return found


def inspect_file(path):
    data = Path(path).read_bytes()
    container = parse_container(data)
    bmps = find_bmps(data)
    # The sample's BMP is inside the FLdt payload. Report only candidates
    # whose full header lies within that payload.
    payload_bmps = [
        bmp for bmp in bmps
        if container["data_start"] <= bmp["offset"]
        and bmp["offset"] + 54 <= container["data_end"]
    ]
    return {
        "path": str(path),
        "file_size": len(data),
        "container": container,
        "embedded_bmp_headers": payload_bmps,
    }


def sanitize_file(source, destination):
    source = Path(source)
    destination = Path(destination)

    if source.resolve() == destination.resolve():
        raise ValueError("Choose a different output path; the source is never overwritten.")

    data = bytearray(source.read_bytes())
    container = parse_container(data)
    bmps = find_bmps(data)

    changed = []
    for bmp in bmps:
        offset = bmp["offset"]
        if not (
            container["data_start"] <= offset
            and offset + 54 <= container["data_end"]
        ):
            continue

        clr_used_offset = offset + 46
        clr_important_offset = offset + 50
        clr_used = u32(data, clr_used_offset)
        clr_important = u32(data, clr_important_offset)

        # Only normalize suspicious values. A high-bit-set biClrUsed value
        # is not a valid ordinary palette count for this 32-bpp sample.
        if clr_used & 0x80000000:
            struct.pack_into("<I", data, clr_used_offset, 0)
            struct.pack_into("<I", data, clr_important_offset, 0)
            changed.append({
                "bmp_offset": offset,
                "old_biClrUsed": f"0x{clr_used:08X}",
                "new_biClrUsed": "0x00000000",
                "old_biClrImportant": f"0x{clr_important:08X}",
                "new_biClrImportant": "0x00000000",
            })

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)

    # Re-open and validate the result.
    result = inspect_file(destination)
    remaining = [
        bmp for bmp in result["embedded_bmp_headers"]
        if bmp["high_bit_set"]
    ]

    return {
        "source": str(source),
        "destination": str(destination),
        "changes": changed,
        "remaining_high_bit_palette_counts": remaining,
        "verified_container": True,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Inspect and safely sanitize embedded BMP headers in FLP files."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect FLP chunks and embedded BMP headers.")
    p_inspect.add_argument("file")

    p_sanitize = sub.add_parser(
        "sanitize", help="Write a separate copy with suspicious BMP palette counts normalized."
    )
    p_sanitize.add_argument("source")
    p_sanitize.add_argument("destination")

    p_verify = sub.add_parser("verify", help="Verify FLP chunk lengths and BMP header values.")
    p_verify.add_argument("file")

    args = parser.parse_args()

    try:
        if args.command == "inspect":
            print(json.dumps(inspect_file(args.file), indent=2))
        elif args.command == "sanitize":
            result = sanitize_file(args.source, args.destination)
            print(json.dumps(result, indent=2))
            if result["remaining_high_bit_palette_counts"]:
                print("[!] Suspicious high-bit palette values remain.")
                return 1
            print("[+] Sanitized copy written and structurally verified.")
        elif args.command == "verify":
            result = inspect_file(args.file)
            suspicious = [
                bmp for bmp in result["embedded_bmp_headers"]
                if bmp["high_bit_set"]
            ]
            print(json.dumps(result, indent=2))
            if suspicious:
                print("[!] High-bit-set biClrUsed value(s) found.")
                return 1
            print("[+] Container lengths valid; no high-bit-set BMP palette count found.")
        return 0
    except (OSError, ValueError, struct.error) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
