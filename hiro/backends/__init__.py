"""Auth backend registry (single pure-Python ``port`` backend)."""

from __future__ import annotations

from . import port
from ..auth_types import AuthBackend

KNOWN_BACKENDS = ('port',)


def get_backend(name: str = 'port', **options) -> AuthBackend:
    """Instantiate the registered authentication backend (``port``)."""
    if name == 'port':
        return port.PortBackend(**options)
    raise ValueError('unknown auth backend: ' + name)


def available_backends() -> dict[str, tuple[bool, tuple[str, ...]]]:
    """Probe each registered auth backend and return ``{name: (available, reasons)}``."""
    result: dict[str, tuple[bool, tuple[str, ...]]] = {}
    for name in KNOWN_BACKENDS:
        try:
            backend = get_backend(name)
        except Exception as error:  # noqa: BLE001 - availability must never raise
            result[name] = (False, (type(error).__name__ + ': ' + str(error),))
            continue
        try:
            result[name] = backend.availability()
        except Exception as error:  # noqa: BLE001
            result[name] = (False, (type(error).__name__ + ': ' + str(error),))
    return result