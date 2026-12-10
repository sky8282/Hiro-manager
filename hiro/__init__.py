"""hiro - pure Python key acquisition and sample decryption toolkit."""

from __future__ import annotations

from importlib import metadata as _metadata
from pathlib import Path
import re


def _read_pyproject_version(pyproject_path: Path | None = None) -> str:
    target = pyproject_path or (Path(__file__).resolve().parent.parent / "pyproject.toml")
    if not target.is_file():
        return "0.0.0"
    text = target.read_text(encoding="utf-8")
    try:
        import tomllib
    except ImportError:
        match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
        return match.group(1) if match else "0.0.0"
    data = tomllib.loads(text)
    return str(data.get("project", {}).get("version") or "0.0.0")


def _resolve_version(dist_name: str = "hiro", *, pyproject_path: Path | None = None) -> str:
    try:
        return _metadata.version(dist_name)
    except _metadata.PackageNotFoundError:
        return _read_pyproject_version(pyproject_path)


__version__ = _resolve_version()

__all__ = ["__version__"]
