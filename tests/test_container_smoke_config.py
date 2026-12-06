"""The container-smoke run can start the image it is given.

sdlc's container-smoke starts the built image with no mounts, and the image
runs as a non-root user whose state paths default to /data, which only a
deploy's volume makes writable. Every /data path the Containerfile sets must be
moved somewhere writable in [tool.sdlc.ci.container-smoke] env, or the smoke
run dies on start with PermissionError and the check is red on every run.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_LINE = re.compile(r"^ENV\s+([A-Z_][A-Z0-9_]*)=(\S+)", re.MULTILINE)


def data_envs() -> dict[str, str]:
    """The Containerfile's ENV settings whose value sits under /data."""
    text = (ROOT / "Containerfile").read_text()
    return {k: v for k, v in ENV_LINE.findall(text) if v == "/data" or v.startswith("/data/")}


def smoke_env() -> dict[str, str]:
    with (ROOT / "pyproject.toml").open("rb") as fh:
        sdlc = tomllib.load(fh)["tool"]["sdlc"]
    return sdlc["ci"]["container-smoke"]["env"]


def test_the_containerfile_still_keeps_state_under_data() -> None:
    assert {"QUARANTINE_DB", "FASTMCP_HOME"} <= data_envs().keys()


def test_every_data_path_is_moved_for_the_smoke_run() -> None:
    env = smoke_env()
    missing = sorted(data_envs().keys() - env.keys())
    assert not missing, f"container-smoke env must override {missing}"


def test_the_smoke_paths_are_writable_without_a_mount() -> None:
    for key in data_envs():
        assert smoke_env()[key].startswith("/tmp/"), key
