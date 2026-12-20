"""Structured exception hierarchy and user-facing error hints for Hiro."""

from __future__ import annotations


class HiroError(Exception):
    """Base exception raised across Hiro pipeline stages with optional structured context."""

    stage = 'unknown'

    def __init__(self, message: str, **detail: object) -> None:
        super().__init__(message)
        self.detail = detail

    def __str__(self) -> str:
        base = super().__str__()
        if not self.detail:
            return '[' + self.stage + '] ' + base
        extra = ' '.join(str(k) + '=' + str(v) for k, v in self.detail.items())
        return '[' + self.stage + '] ' + base + ' (' + extra + ')'


class ConfigError(HiroError):
    """Raised when configuration, CLI arguments, or input state are invalid."""

    stage = 'config'


class IdentityError(HiroError):
    """Raised when account authentication, provisioning, or device identity fails."""

    stage = 'identity'


class LinkError(HiroError):
    """Raised when input URL parsing, storefront lookup, or catalog resolution fails."""

    stage = 'link'


class NetError(HiroError):
    """Raised on HTTP transport, TLS, timeout, or upstream response failures."""

    stage = 'net'


class SpcError(HiroError):
    """Raised when FairPlay SPC construction, validation, or parsing fails."""

    stage = 'spc'


class FpsError(HiroError):
    """Raised when FairPlay certificate or FPS key-session setup fails."""

    stage = 'fps'


class CkcError(HiroError):
    """Raised when FairPlay CKC acquisition or key extraction fails."""

    stage = 'ckc'


class PlaylistError(HiroError):
    """Raised when HLS master or media playlist parsing or selection fails."""

    stage = 'playlist'


class MediaError(HiroError):
    """Raised when MP4 container parsing, sample decryption, or muxing fails."""

    stage = 'media'


SERVICE_ERROR_HINTS: dict[str, tuple[str, str]] = {
    '-22947': (
        'Two-factor authentication (2FA) code required',
        'Check your trusted device for the 6-digit code and supply it via --two-factor file:<path> or interactive prompt; if an enrolled device triggered 2FA unexpectedly, verify that the store profile uses a full 111-byte guid.',
    ),
    '-29004': (
        'Invalid device state',
        'Run `hiro device verify` to inspect the store profile under --store-state, and reprovision or import a valid profile if needed.',
    ),
    '3058': (
        'Authorized device slot limit reached',
        'Remove an unused device via `hiro device slots` / `hiro device unbind` to free a slot, or retry with an already-enrolled store profile.',
    ),
    'AMD-Action:subPlaybackDispatch:SM': (
        'AMD device/OTP verification rejected on subPlaybackDispatch',
        'Check system clock synchronization (or stale CDN clock skew), run `hiro device verify` to inspect the store profile, or re-run `hiro login`.',
    ),
    '5113': (
        'FairPlay subscription keybag/sbsync refresh refused',
        'Verify that the store profile User-Agent carries (dt:66) matching sbsync/device state and that the account has an active subscription, then re-run `hiro login` to refresh the session.',
    ),
    '3077': (
        'Playback asset unavailable for this account or storefront',
        'Verify storefront availability for this track, or retry with `--source enhanced-hls`.',
    ),
    '3046': (
        'Item playback not permitted in the current storefront or region',
        'Verify that your account storefront matches the track region.',
    ),
    '3006': (
        'Account authorization refused for playback',
        'Re-run `hiro login` to refresh account credentials and verify subscription eligibility.',
    ),
}


def service_error_hint(*codes: object) -> str:
    """Return a user-facing diagnosis and recovery guidance for known service error codes."""
    for raw in codes:
        if raw is None or isinstance(raw, bool):
            continue
        key = str(raw).strip()
        if key in SERVICE_ERROR_HINTS:
            summary, guidance = SERVICE_ERROR_HINTS[key]
            return f'[{key}] {summary}. Next: {guidance}'
    return ''


def ssl_error_hint(*, truststore_available: bool = False) -> str:
    """Return actionable recovery guidance for TLS/SSL verification failures."""
    if truststore_available:
        return (
            'TLS certificate verification failed (truststore is active); '
            'ensure your proxy/root CA is trusted by the OS store, '
            'pass --cacert <ca.pem>, or use --insecure for debugging'
        )
    return (
        'TLS certificate verification failed; '
        'install truststore (pip install truststore or hiro[system-ca]) to use the OS trust store, '
        'pass --cacert <ca.pem>, or use --insecure for debugging'
    )
