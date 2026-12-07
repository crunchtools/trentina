"""Write the ELF note that names cv2 as OpenCV to scanners (a2448).

cv2 is built from source, so it carries no package metadata, and syft lists
nothing for it: grype could never report an OpenCV CVE. syft's
elf-binary-package-cataloger reads the FDO packaging-metadata note
(https://systemd.io/ELF_PACKAGE_METADATA/) and catalogs a `binary` package with
the note's appCpe, which grype's stock matcher looks up by CPE (on by default;
a Python dist-info would be matched by purl only, never under opencv:opencv).

Usage: package_note.py VERSION > note.bin, then
objcopy --add-section .note.package=note.bin ... cv2.so
"""

from __future__ import annotations

import json
import struct
import sys

NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E


def pad(field: bytes) -> bytes:
    return field + b"\0" * (-len(field) % 4)


def note(version: str) -> bytes:
    desc = (
        json.dumps(
            {
                "type": "generic",
                "name": "opencv",
                "version": version,
                "license": "Apache-2.0",
                "appCpe": f"cpe:2.3:a:opencv:opencv:{version}:*:*:*:*:*:*:*",
            },
            separators=(",", ":"),
        ).encode()
        + b"\0"
    )
    name = b"FDO\0"
    return (
        struct.pack("<III", len(name), len(desc), NT_FDO_PACKAGING_METADATA) + pad(name) + pad(desc)
    )


if __name__ == "__main__":
    sys.stdout.buffer.write(note(sys.argv[1]))
