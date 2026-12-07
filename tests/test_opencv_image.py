"""The gateway image copies cv2 from the OpenCV image; it never compiles it (a2448).

scripts/opencv/Containerfile is the one OpenCV recipe, published as
quay.io/crunchtools/trentina-opencv. The root Containerfile takes it by digest,
so a pull request reuses those bytes instead of spending 6 to 7 minutes
rebuilding them (a2430). A second recipe creeping back into the root would ship
a cv2 the published image never verified. The published bytes are proven where
they are used: the in-image OCR tests import that cv2.
"""

from __future__ import annotations

import importlib.util
import json
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r"^FROM quay\.io/crunchtools/trentina-opencv@sha256:[0-9a-f]{64} AS opencv$", re.M)


def test_the_gateway_image_pins_the_opencv_image_by_digest() -> None:
    containerfile = (ROOT / "Containerfile").read_text()
    assert PIN.search(containerfile)
    assert "COPY --from=opencv /cv2/ /usr/lib64/python3.14/site-packages/cv2/" in containerfile


def test_the_gateway_image_compiles_no_opencv() -> None:
    containerfile = (ROOT / "Containerfile").read_text()
    for marker in ("OPENCV_VERSION", "opencv.tar.gz", "cmake"):
        assert marker not in containerfile, marker


def test_renovate_proposes_new_opencv_releases() -> None:
    recipe = (ROOT / "scripts/opencv/Containerfile").read_text()
    config = json.loads((ROOT / ".github/renovate.json").read_text())
    managers = [
        m for m in config["customManagers"] if "scripts/opencv/Containerfile" in m["description"][0]
    ]
    assert len(managers) == 1
    # Renovate's regex is JavaScript: named groups are (?<name>), Python's (?P<name>).
    found = re.search(managers[0]["matchStrings"][0].replace("(?<", "(?P<"), recipe)
    assert found, "the Renovate regex no longer matches the OpenCV pin"
    assert found["currentValue"] == re.search(r"^ARG OPENCV_VERSION=(\S+)$", recipe, re.M)[1]
    rules = [r for r in config["packageRules"] if r.get("matchDepNames") == [found["depName"]]]
    assert len(rules) == 1
    assert rules[0]["automerge"] is False
    assert "OPENCV_SHA256" in rules[0]["prBodyNotes"][0]


def test_the_package_note_names_opencv_by_its_cpe() -> None:
    spec = importlib.util.spec_from_file_location(
        "package_note", ROOT / "scripts/opencv/package_note.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    blob = module.note("5.1.0")
    namesz, descsz, kind = struct.unpack_from("<III", blob)
    assert (namesz, kind) == (4, 0xCAFE1A7E)
    assert blob[12:16] == b"FDO\0"
    assert len(blob) % 4 == 0
    desc = json.loads(blob[16 : 16 + descsz].rstrip(b"\0"))
    assert desc["name"] == "opencv"
    assert desc["version"] == "5.1.0"
    assert desc["appCpe"] == "cpe:2.3:a:opencv:opencv:5.1.0:*:*:*:*:*:*:*"
