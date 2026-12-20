"""High-level SAP session setup driver over an HTTP store bag."""

from __future__ import annotations

import base64
import plistlib

from .sap import SapEntropy, SapSession

# Real Android clients send an empty registration probe before the SAP certificate
# fetch; the 2-byte reply is not used, so failures here are ignored without
# triggering exponential backoff retries.
XP_REGISTER_URL = 'https://xp.apple.com/register'
XP_REGISTER_TIMEOUT = 3.0


def _bytes_field(document: dict, key: str) -> bytes:
    value = document.get(key)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return base64.b64decode(value + '=' * (-len(value) % 4))
    raise ValueError('missing binary field: ' + key)


def _decode(body: bytes):
    text = body.lstrip()
    if text[:1] in (b'{', b'['):
        import json
        return json.loads(text.decode('utf-8'))
    return plistlib.loads(body)


SAP_CONTENT_TYPES = {
    'android': 'application/x-apple-plist',
    'macos': 'application/x-plist',
    'windows': 'application/x-plist',
}


def open_sap_session(http, bag: dict, common_headers: dict, device_type: int = 66,
                     entropy: SapEntropy | None = None,
                     platform: str = 'android') -> SapSession:
    """Fetch the SAP certificate, perform SAP setup exchange, and return a ready ``SapSession``."""
    content_type = SAP_CONTENT_TYPES.get(platform)
    if content_type is None:
        raise ValueError('unsupported SAP platform: ' + repr(platform))
    # SAP setup: fetch the profile certificate, build the 354-byte initial packet,
    # post it, and finish with the 1428-byte reply to obtain signing material.
    certificate_url = bag.get('sign-sap-setup-cert')
    setup_url = bag.get('sign-sap-setup')
    if not certificate_url or not setup_url:
        raise ValueError('bag is missing the SAP endpoints')
    if platform == 'android':
        probe_headers = {'User-Agent': common_headers.get('User-Agent', '')}
        try:
            try:
                http(
                    XP_REGISTER_URL,
                    b'',
                    probe_headers,
                    'GET',
                    retries=0,
                    timeout=XP_REGISTER_TIMEOUT,
                )
            except TypeError:
                http(XP_REGISTER_URL, b'', probe_headers, 'GET')
        except Exception:  # noqa: BLE001 - registration probe is best-effort
            pass
    certificate_response = http(certificate_url, b'', dict(common_headers), 'GET')
    if certificate_response.status != 200:
        raise ValueError('SAP certificate HTTP %d' % certificate_response.status)
    certificate = _bytes_field(_decode(certificate_response.body), 'sign-sap-setup-cert')
    session = SapSession(certificate, entropy, device_type)
    body = plistlib.dumps(
        {'sign-sap-setup-buffer': session.request}, fmt=plistlib.FMT_XML,
    )
    headers = dict(common_headers)
    headers['Content-Type'] = content_type
    setup_response = http(setup_url, body, headers, 'POST')
    if setup_response.status != 200:
        raise ValueError('SAP setup HTTP %d' % setup_response.status)
    reply = _bytes_field(_decode(setup_response.body), 'sign-sap-setup-buffer')
    session.finish(reply)
    if not session.ready():
        raise ValueError('SAP session did not become ready')
    return session