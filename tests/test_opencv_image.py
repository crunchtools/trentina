"""The OpenCV image builds what the gateway image builds (a2430).

Until the pin pull request swaps the root Containerfile's `opencv` stage for a
COPY from quay.io/crunchtools/trentina-opencv, both files compile cv2. A change
to one recipe that misses the other would ship a cv2 nobody tested, so the
pinned source and the build itself are held equal here. The published image is
proven where it is used: the pin PR builds the gateway from its digest, and the
in-image OCR tests import that cv2.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECIPE = re.compile(r"^ARG OPENCV_VERSION=.*?print\(cv2\.__version__\)\"$", re.M | re.S)


def recipe(path: str) -> str:
    found = RECIPE.search((ROOT / path).read_text())
    assert found, f"no OpenCV recipe in {path}"
    return found.group(0)


def test_the_opencv_image_builds_the_gateway_images_recipe() -> None:
    assert recipe("scripts/opencv/Containerfile") == recipe("Containerfile")
