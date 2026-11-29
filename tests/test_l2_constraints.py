"""The L2 pod and exporter run the transformers scripts/l2-constraints.txt records (a2015)."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RECORD = SCRIPTS / "l2-constraints.txt"


def pins(text: str) -> dict[str, str]:
    """``name==version`` lines, a hashed lock's included."""
    return dict(re.findall(r"^([a-z0-9][a-z0-9._-]*)==([^\s\\]+)", text, re.M))


def recorded() -> dict[str, str]:
    return pins(RECORD.read_text())


def test_the_record_pins_the_pair_exactly() -> None:
    """A range here would let the pod and the exporter resolve apart."""
    record = recorded()
    assert set(record) == {"transformers", "optimum-onnx"}
    for version in record.values():
        assert re.fullmatch(r"\d+(\.\d+)+", version), version


def test_the_pod_takes_transformers_only_from_the_record() -> None:
    """a1813: Dependabot moved the pod's own pin to 5.x and nothing else noticed."""
    lines = (SCRIPTS / "l2-pod-requirements.txt").read_text().splitlines()
    assert "-c l2-constraints.txt" in lines
    named = [line for line in lines if re.match(r"transformers\b", line)]
    assert named == ["transformers"]


def test_the_exporter_pins_the_recorded_transformers() -> None:
    """The exporter's input keeps its own line, since its lock is compiled with hashes."""
    exporter = pins((SCRIPTS / "l2-export-requirements.in").read_text())
    assert exporter["transformers"] == recorded()["transformers"]


def test_the_lock_holds_the_recorded_pair() -> None:
    """An optimum-onnx that moved its transformers cap fails here until the record moves."""
    lock = pins((SCRIPTS / "l2-export-requirements.txt").read_text())
    for name, version in recorded().items():
        assert lock[name] == version, name


def test_the_record_names_the_shipped_training() -> None:
    """A new export fails here until the record says what it trained and exported with."""
    shipped = json.loads((SCRIPTS / "l2-model/export.json").read_text())["training_sha256"]
    named = re.search(r"^# shipped-training-sha256: ([0-9a-f]{64})$", RECORD.read_text(), re.M)
    assert named and named[1] == shipped
