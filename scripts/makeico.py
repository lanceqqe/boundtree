#!/usr/bin/env python3
"""Build the Windows .ico for boundtree from the app SVG.

Renders the SVG with rsvg-convert at the usual Windows icon sizes and packs
the PNGs into a single .ico (PNG-compressed entries, supported since Vista).

usage: scripts/makeico.py [SVG [ICO]]
"""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]


def main() -> int:
    svg = Path(sys.argv[1] if len(sys.argv) > 1 else "lan-mouse-gtk/resources/app.boundtree.boundtree.svg")
    ico = Path(sys.argv[2] if len(sys.argv) > 2 else "lan-mouse-gtk/resources/app.boundtree.boundtree.ico")

    images = []
    with tempfile.TemporaryDirectory() as tmp:
        for size in SIZES:
            png = Path(tmp) / f"{size}.png"
            subprocess.run(
                ["rsvg-convert", "-w", str(size), "-h", str(size), str(svg), "-o", str(png)],
                check=True,
            )
            images.append((size, png.read_bytes()))

    header = struct.pack("<HHH", 0, 1, len(images))
    offset = len(header) + 16 * len(images)
    entries = b""
    for size, data in images:
        dim = 0 if size >= 256 else size  # 0 means 256 in the ICO directory
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)

    ico.write_bytes(header + entries + b"".join(data for _, data in images))
    print(f"wrote {ico} ({ico.stat().st_size} bytes, sizes {SIZES})")

    # 512px bitmap used inside the GTK app (see resources.gresource.xml)
    png = ico.with_suffix(".png")
    subprocess.run(["rsvg-convert", "-w", "512", "-h", "512", str(svg), "-o", str(png)], check=True)
    print(f"wrote {png}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
