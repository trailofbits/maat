"""Verify the notices in the installed, repaired pymaat wheel."""

from importlib.metadata import distribution
from pathlib import Path


def test_wheel_licenses() -> None:
    root = Path(__file__).resolve().parents[2]
    sleigh = root / "src/third-party/sleigh/licencing"
    expected = [
        root / "LICENCE",
        *sorted((root / "licenses").glob("*.txt")),
        sleigh / "LICENCE.txt",
        *sorted((sleigh / "ghidra").glob("*")),
    ]
    wheel = distribution("pymaat")
    declared = wheel.metadata.get_all("License-File", [])
    for source in expected:
        name = source.relative_to(root).as_posix()
        assert name in declared
        assert wheel.read_text(f"licenses/{name}") == source.read_text(encoding="utf-8")
