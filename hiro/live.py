"""Live store/AMP catalog, token exchange, FairPlay CKC, and segment download helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import plistlib
import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from . import ckc as ckc_mod
from . import m3u8 as playlist_mod
from . import spc as spc_mod
from .errors import FpsError, PlaylistError
from .media import TrackMetadata, detect_image_type, find_path, iter_boxes
from .tokens import AMP_WEB, scrape_developer_token
from .media_pipeline import write_plaintext_stream
from .urls import validate_quality

PLAY_HOST = 'https://play.itunes.apple.com'
FPS_URL = PLAY_HOST + '/WebObjects/MZPlay.woa/music/fps'
FPS_CERT_URL = 'https://s.mzstatic.com/skdtool_2021_certbundle.bin'
WEBPLAYBACK_URL = 'https://play.music.apple.com/WebObjects/MZPlay.woa/wa/webPlayback'
AMP_TOKEN_URL = PLAY_HOST + '/WebObjects/MZPlay.woa/wa/createMusicToken'
AMP_API_HOST = 'https://amp-api.music.apple.com'
AMP_CATALOG_URL = AMP_API_HOST + '/v1/catalog/%(storefront)s/%(collection)s/%(resource_id)s'
AMP_SONG_URL = AMP_API_HOST + '/v1/catalog/%(storefront)s/songs/%(adam_id)s'
AMP_LYRICS_URL = AMP_API_HOST + '/v1/catalog/%(storefront)s/songs/%(adam_id)s/lyrics'
DEFAULT_ARTWORK_SIZE = 600
_LOOKUP_ARTWORK_DIM_RE = re.compile(r'/\d+x\d+([a-zA-Z0-9._-]+)$')
ITUNES_LOOKUP_URL = 'https://itunes.apple.com/lookup?id=%(resource_id)s&entity=song&country=%(storefront)s'
SF_API_TOKEN_URL = ('https://sf-api-token-service.itunes.apple.com'
                     '/apiToken?clientId=%(client)s&version=%(version)d')
CLIENT_ID = 'musicAndroid'
BUNDLE_ID = 'com.apple.android.music'
BUNDLE_VERSION = 'Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)'

STOREFRONT_COUNTRY_CODES: dict[str, str] = {
    '143441': 'us',
    '143442': 'fr',
    '143443': 'de',
    '143444': 'gb',
    '143445': 'at',
    '143446': 'be',
    '143447': 'fi',
    '143448': 'gr',
    '143449': 'ie',
    '143450': 'it',
    '143451': 'lu',
    '143452': 'nl',
    '143453': 'pt',
    '143454': 'es',
    '143455': 'ca',
    '143456': 'se',
    '143457': 'no',
    '143458': 'dk',
    '143459': 'ch',
    '143460': 'au',
    '143461': 'nz',
    '143462': 'jp',
    '143463': 'hk',
    '143464': 'sg',
    '143465': 'cn',
    '143466': 'kr',
    '143467': 'in',
    '143468': 'mx',
    '143470': 'tw',
    '143503': 'br',
}


@dataclass(frozen=True)
class CatalogTrack:
    """Normalized catalog metadata for a single track or music video."""

    adam_id: str
    title: str = ''
    track_number: int | None = None
    disc_number: int | None = None
    kind: str = 'songs'
    artist: str = ''
    album: str = ''
    album_artist: str = ''
    release_date: str = ''
    genre: str = ''
    composer: str = ''
    track_total: int | None = None
    disc_total: int | None = None
    artwork_url: str = ''
    artwork_width: int = 0
    artwork_height: int = 0
    has_lyrics: bool = False
    isrc: str = ''
    duration_ms: int | None = None
    sample_rate: int | None = None
    bit_rate: int | None = None

    @property
    def year(self) -> str:
        """Return the four-digit release year parsed from ``release_date``, or ``""``."""
        raw = (self.release_date or '').strip()
        if len(raw) >= 4 and raw[:4].isdigit():
            return raw[:4]
        return ''

    def to_track_metadata(
        self,
        *,
        artwork: bytes | None = None,
        artwork_mime: str = '',
        lyrics: str = '',
    ) -> TrackMetadata:
        """Convert this catalog entry into a ``TrackMetadata`` tag payload."""
        return TrackMetadata(
            title=self.title,
            artist=self.artist,
            album=self.album,
            album_artist=self.album_artist or self.artist,
            track_number=self.track_number,
            track_total=self.track_total,
            disc_number=self.disc_number,
            disc_total=self.disc_total,
            year=self.year,
            release_date=self.release_date,
            genre=self.genre,
            composer=self.composer,
            lyrics=lyrics,
            artwork=artwork,
            artwork_mime=artwork_mime,
        )

    def to_dict(self) -> dict:
        """Serialize core track fields into a JSON-friendly summary dictionary."""
        data = {
            'adam_id': self.adam_id,
            'title': self.title,
            'track_number': self.track_number,
            'disc_number': self.disc_number,
            'kind': self.kind,
        }
        if self.artist:
            data['artist'] = self.artist
        if self.album:
            data['album'] = self.album
        if self.album_artist:
            data['album_artist'] = self.album_artist
        if self.release_date:
            data['release_date'] = self.release_date
        if self.genre:
            data['genre'] = self.genre
        if self.composer:
            data['composer'] = self.composer
        if self.track_total is not None:
            data['track_total'] = self.track_total
        if self.disc_total is not None:
            data['disc_total'] = self.disc_total
        if self.artwork_url:
            data['artwork_url'] = self.artwork_url
        if self.has_lyrics:
            data['has_lyrics'] = True
        if self.isrc:
            data['isrc'] = self.isrc
        if self.duration_ms is not None:
            data['duration_ms'] = self.duration_ms
        if self.sample_rate is not None:
            data['sample_rate'] = self.sample_rate
        if self.bit_rate is not None:
            data['bit_rate'] = self.bit_rate
        return data


@dataclass(frozen=True)
class CatalogCollection:
    """Resolved collection (album, playlist, or single track) with ordered tracks."""

    kind: str
    resource_id: str
    storefront: str
    title: str
    tracks: tuple[CatalogTrack, ...]
    source: str

    def to_dict(self) -> dict:
        """Serialize collection metadata and track count into a summary dictionary."""
        return {
            'kind': self.kind,
            'id': self.resource_id,
            'storefront': self.storefront,
            'title': self.title,
            'catalog_source': self.source,
            'total_tracks': len(self.tracks),
        }


@dataclass
class KeyMaterial:
    """Unwrapped FairPlay content key, IV, key URI, and raw CKC response bytes."""

    key: bytes
    iv: bytes
    key_uri: str
    ckc_bytes: bytes


DEFAULT_API_TOKEN_SIGNED_HEADERS: tuple[str, ...] = (
    'x-apple-store-front',
    'x-apple-client-application',
    'x-request-timestamp',
    'x-apple-amd-m',
    'x-dsid',
)
DEFAULT_API_TOKEN_SIGNED_FIELDS: tuple[str, ...] = ('clientId',)
DEFAULT_TOKEN_EXPIRY_SKEW = 300.0
SF_API_TOKEN_BASE_URL = 'https://sf-api-token-service.itunes.apple.com/apiToken'


@dataclass(frozen=True)
class AmpTokens:
    """Pair of AMP API developer token and media-user token with optional expiry metadata."""

    api_token: str
    media_user_token: str
    api_token_expires_at: float | None = None
    acquired_at: float | None = None


def parse_jwt_exp(token: str | None) -> float | None:
    """Extract numeric JWT exp claim without exposing or logging token contents."""
    if not isinstance(token, str) or token.count('.') != 2:
        return None
    try:
        payload_b64 = token.split('.')[1]
        padded = payload_b64 + '=' * (-len(payload_b64) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode('ascii')).decode('utf-8'))
    except Exception:
        return None
    if not isinstance(decoded, dict):
        return None
    exp = decoded.get('exp')
    if isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp > 0:
        return float(exp)
    return None


def is_api_token_fresh(
    token: str | None,
    expires_at: float | None = None,
    *,
    now: float | None = None,
    skew: float = DEFAULT_TOKEN_EXPIRY_SKEW,
) -> bool:
    """Return True when an apiToken is present and not expired within skew seconds."""
    import time as _time
    if not isinstance(token, str) or not token.strip():
        return False
    exp = expires_at if isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool) else parse_jwt_exp(token)
    if exp is None:
        return True
    current = _time.time() if now is None else float(now)
    return float(exp) > current + float(skew)


def _signed_actions_spec(bag: dict | None, url: str, section: str = 'apiToken') -> tuple[tuple[str, ...], tuple[str, ...]]:
    from urllib.parse import urlparse
    parsed = urlparse(url)
    last_component = parsed.path.rstrip('/').rsplit('/', 1)[-1] if parsed.path else section
    if isinstance(bag, dict):
        signed_actions = bag.get('signed-actions')
        if isinstance(signed_actions, dict):
            sec = signed_actions.get(section)
            if isinstance(sec, dict):
                entry = sec.get(last_component)
                if isinstance(entry, dict):
                    raw_headers = entry.get('headers')
                    raw_fields = entry.get('fields')
                    hdrs = tuple(str(h) for h in raw_headers) if isinstance(raw_headers, (list, tuple)) else ()
                    flds = tuple(str(f) for f in raw_fields) if isinstance(raw_fields, (list, tuple)) else ()
                    return hdrs, flds
    return DEFAULT_API_TOKEN_SIGNED_HEADERS, DEFAULT_API_TOKEN_SIGNED_FIELDS


def build_signed_actions_payload(
    bag: dict | None,
    url: str,
    headers: dict[str, str],
    *,
    section: str = 'apiToken',
) -> bytes:
    """Build the SAP/Mescal signed-actions payload for apiToken requests."""
    from urllib.parse import parse_qs, urlparse
    spec_headers, spec_fields = _signed_actions_spec(bag, url, section=section)
    lower_headers: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if value is not None:
            lower_headers[str(key).lower()] = str(value)
    query_values = {
        key: values[0]
        for key, values in parse_qs(urlparse(url).query, keep_blank_values=True).items()
        if values
    }
    parts: list[str] = []
    for header_name in spec_headers:
        val = lower_headers.get(header_name.lower())
        if val is not None:
            parts.append(val.strip())
    for field_name in spec_fields:
        val = query_values.get(field_name)
        if val is not None:
            parts.append(val)
    return ''.join(parts).encode('utf-8')


def _supports_sign_kwargs(store_client) -> bool:
    import inspect as _inspect
    req = getattr(store_client, 'request', None)
    if not callable(req):
        return False
    try:
        params = _inspect.signature(req).parameters
    except (TypeError, ValueError):
        return False
    return 'sign_data' in params and 'sign' in params


def _resolve_bag(store_client, bag: dict | None) -> dict | None:
    if isinstance(bag, dict):
        return bag
    cached = getattr(store_client, 'bag', None)
    if isinstance(cached, dict):
        return cached
    loader = getattr(store_client, 'load_bag', None)
    if callable(loader):
        try:
            loaded = loader()
            if isinstance(loaded, dict):
                return loaded
        except Exception:
            return None
    return None


def decode_amp_reply(response) -> dict:
    """Parse an AMP token endpoint reply as JSON or XML plist, raising ``FpsError`` on failure."""
    # The live endpoint answers JSON on success and a plist on refusal.
    try:
        document = _json(response.body)
    except Exception:
        try:
            document = plistlib.loads(response.body)
        except Exception as exc:
            raise FpsError('createAmpToken returned an unreadable body') from exc
    if not isinstance(document, dict):
        raise FpsError('createAmpToken returned an unexpected document')
    return document


def media_token(document: dict) -> str:
    """Extract the issued token string from a decoded AMP token response dictionary."""
    value = document.get('token')
    if isinstance(value, str) and value:
        return value
    for key, item in document.items():
        if isinstance(key, str) and key.endswith('_token') and isinstance(item, str) and item:
            return item
    customer_msg = document.get('customerMessage')
    failure = document.get('failureType')
    if customer_msg or failure:
        raise FpsError(
            f"createAmpToken refused (failure={failure or '-'}, message={customer_msg or '-'})"
        )
    raise FpsError('createAmpToken returned no token')


def exchange_api_token(
    store_client,
    session,
    *,
    client_id: str = CLIENT_ID,
    version: int = 1,
    bag: dict | None = None,
) -> str:
    """Request a signed AMP developer ``apiToken`` via ``store_client``."""
    resolved_bag = _resolve_bag(store_client, bag)
    base_url = (
        resolved_bag.get('sf-api-token-service-url')
        if isinstance(resolved_bag, dict) and isinstance(resolved_bag.get('sf-api-token-service-url'), str)
        else SF_API_TOKEN_BASE_URL
    )
    url = f'{base_url}?clientId={client_id}&version={int(version)}'
    req_headers = {'Accept': '*/*'}
    if _supports_sign_kwargs(store_client):
        sign_headers: dict[str, str] = {}
        if getattr(session, 'storefront', None):
            sign_headers['X-Apple-Store-Front'] = str(session.storefront)
        if getattr(store_client, 'machine_id_header', None):
            sign_headers['X-Apple-AMD-M'] = str(store_client.machine_id_header)
        if getattr(session, 'dsid', None):
            sign_headers['X-Dsid'] = str(session.dsid)
        sign_data = build_signed_actions_payload(resolved_bag, url, sign_headers, section='apiToken')
        response = store_client.request(
            session, url, b'', 'GET', req_headers, sign_data=sign_data, sign=True
        )
    else:
        response = store_client.request(session, url, b'', 'GET', req_headers)
    if response.status != 200:
        raise FpsError('apiToken HTTP %d' % response.status)
    document = response.json() or {}
    value = document.get('token') if isinstance(document, dict) else None
    if not isinstance(value, str) or not value:
        raise FpsError('apiToken returned no token')
    return value


def exchange_media_user_token(
    store_client,
    session,
    assertion: str,
    seconds: float,
    *,
    bundle_id: str = BUNDLE_ID,
    bundle_version: str = BUNDLE_VERSION,
    bag: dict | None = None,
) -> str:
    """Exchange a developer ``assertion`` for a ``media-user-token`` via ``store_client``."""
    resolved_bag = _resolve_bag(store_client, bag)
    url = (
        resolved_bag.get('createMusicToken')
        if isinstance(resolved_bag, dict) and isinstance(resolved_bag.get('createMusicToken'), str)
        else AMP_TOKEN_URL
    )
    body = json.dumps({
        'guid': session.guid,
        'assertion': assertion,
        'tcc-acceptance-date': str(int(seconds * 1000)),
    }).encode('utf-8')
    headers = {
        'Content-Type': 'application/json; charset=UTF-8',
        'X-Apple-Requesting-Bundle-Id': bundle_id,
        'X-Apple-Requesting-Bundle-Version': bundle_version,
        'Accept': 'application/json',
    }
    if _supports_sign_kwargs(store_client):
        response = store_client.request(session, url, body, 'POST', headers, sign=False)
    else:
        response = store_client.request(session, url, body, 'POST', headers)
    if response.status != 200:
        raise FpsError('createAmpToken HTTP %d' % response.status)
    return media_token(decode_amp_reply(response))


def acquire_amp_tokens(
    store_client,
    session,
    *,
    seconds: float | None = None,
    open_sap=None,
    client_id: str = CLIENT_ID,
    version: int = 1,
    bundle_id: str = BUNDLE_ID,
    bundle_version: str = BUNDLE_VERSION,
) -> AmpTokens:
    """Acquire both the AMP developer API token and media-user token in sequence."""
    import time as _time
    bag = _resolve_bag(store_client, None)
    if getattr(store_client, 'sap', None) is None and callable(open_sap):
        store_client.sap = open_sap(store_client)
    now = _time.time() if seconds is None else float(seconds)
    api_token = exchange_api_token(
        store_client, session, client_id=client_id, version=version, bag=bag
    )
    mut = exchange_media_user_token(
        store_client, session, api_token, now,
        bundle_id=bundle_id, bundle_version=bundle_version, bag=bag,
    )
    return AmpTokens(
        api_token=api_token,
        media_user_token=mut,
        api_token_expires_at=parse_jwt_exp(api_token),
        acquired_at=now,
    )


def request_media_user_token(store_client, session, developer_token: str, seconds: float) -> str:
    """Request a ``media-user-token`` using default bundle constants and ``developer_token``."""
    return exchange_media_user_token(
        store_client, session, developer_token, seconds,
        bundle_id=BUNDLE_ID, bundle_version=BUNDLE_VERSION,
    )


def request_api_token(store_client, session, *, version: int = 1) -> str:
    """Request an AMP developer API token using the default client identifier."""
    return exchange_api_token(store_client, session, client_id=CLIENT_ID, version=version)


def request_developer_token(store_client, session, http) -> str:
    """Obtain a developer token via signed ``apiToken`` exchange, falling back to web scraping."""
    # Prefer the signed apiToken service; fall back to the public web player bundle.
    try:
        return request_api_token(store_client, session)
    except Exception:
        return scrape_developer_token(http)
def request_master_playlist(http, developer_token: str, media_user_token: str, adam_id: str,
                            user_agent: str) -> str:
    """Request the HLS master playlist URL for ``adam_id`` from the playback endpoint."""
    body = json.dumps({'salableAdamId': str(adam_id)}).encode()
    headers = {
        'Authorization': 'Bearer ' + developer_token,
        'media-user-token': media_user_token,
        'Content-Type': 'application/json',
        'Origin': 'https://music.apple.com',
        'User-Agent': user_agent,
    }
    response = http(WEBPLAYBACK_URL, body, headers, 'POST')
    if response.status != 200:
        raise PlaylistError('webPlayback HTTP %d' % response.status)
    document = _json(response.body)
    data = document.get('data') or []
    if not data:
        raise PlaylistError('webPlayback returned no items')
    attributes = data[0].get('attributes') or {}
    hls = attributes.get('hls')
    if isinstance(hls, str) and hls:
        return hls
    for asset in attributes.get('assets') or []:
        if asset.get('flavor') == '28:ctrp256' and asset.get('URL'):
            return asset['URL']
    raise PlaylistError('webPlayback returned neither hls nor a known asset flavor')


def select_variant(http, master_url: str, quality: str, headers: dict | None = None,
                   alac_max: int = 192000):
    """Fetch ``master_url`` and select the variant matching ``quality`` and ``alac_max``."""
    quality = validate_quality(quality)
    response = http(master_url, b'', dict(headers or {}), 'GET')
    if response.status != 200:
        raise PlaylistError('master playlist HTTP %d' % response.status)
    master = playlist_mod.parse_master(response.text())
    variant = master.by_quality(quality, alac_max=alac_max)
    if variant is None:
        raise PlaylistError('no variant matches the requested quality', quality=quality)
    return variant, _join(master_url, variant.uri)


_EXTINF_RE = re.compile(r'^#EXTINF:\s*([0-9]+(?:\.[0-9]+)?)')
_MD5_HEX_RE = re.compile(r'^[0-9a-fA-F]{32}$')


def parse_media_playlist_duration_ms(text: str) -> int | None:
    """Sum #EXTINF durations in an HLS media playlist, returning milliseconds or None."""
    total_sec = 0.0
    found = False
    for raw in text.splitlines():
        line = raw.strip()
        m = _EXTINF_RE.match(line)
        if m:
            try:
                val = float(m.group(1))
            except ValueError:
                continue
            if val >= 0:
                total_sec += val
                found = True
    if not found:
        return None
    return int(round(total_sec * 1000.0))


def fetch_media_playlist_with_info(http, variant_url: str, headers: dict | None = None):
    """Fetch and parse an HLS media playlist along with declared duration and range size info."""
    response = http(variant_url, b'', dict(headers or {}), 'GET')
    if response.status != 200:
        raise PlaylistError('media playlist HTTP %d' % response.status)
    text = response.text()
    media = playlist_mod.parse_media(text)
    playlist_duration_ms = parse_media_playlist_duration_ms(text)
    parts = getattr(media, 'parts', ()) or ()
    expected_ranged_bytes: int | None = None
    if parts and all(getattr(p, 'ranged', False) for p in parts):
        total_len = sum(int(p.length) for p in parts)
        if getattr(media, 'map_range', ''):
            mr = playlist_mod.parse_range(media.map_range)
            if mr is not None:
                total_len += int(mr[1])
        if total_len > 0:
            expected_ranged_bytes = total_len
    info = {
        'playlist_duration_ms': playlist_duration_ms,
        'expected_ranged_bytes': expected_ranged_bytes,
        'segment_count': len(parts) if parts else len(media.segments),
    }
    return media, info


def fetch_media_playlist(http, variant_url: str, headers: dict | None = None):
    """Fetch and parse the media playlist at ``variant_url``."""
    media, _ = fetch_media_playlist_with_info(http, variant_url, headers=headers)
    return media


def fetch_fps_certificate(http, headers: dict | None = None) -> bytes:
    """Download the FairPlay Streaming certificate DER bytes, raising ``FpsError`` on failure."""
    response = http(FPS_CERT_URL, b'', dict(headers or {}), 'GET')
    if response.status != 200:
        raise FpsError('fps certificate HTTP %d' % response.status)
    if not response.body:
        raise FpsError('fps certificate response was empty')
    return response.body


def request_ckc(store_client, session, key_uri: str, adam_id: str, cert_der: bytes, guid: str,
                *, ckc: bytes | str | None = None,
                tllv_options: spc_mod.SpcTllvOptions | None = None) -> KeyMaterial:
    """Acquire and unwrap the FairPlay content key for ``key_uri`` and ``adam_id``."""
    # External CKC bypass: when ckc is already supplied (e.g. from subPlaybackDispatch),
    # skip the /fps round trip and unwrap directly with the derived SPC materials.
    artifact = spc_mod.build_spc(cert_der, key_uri, int(adam_id), tllv_options=tllv_options)
    materials = artifact.materials
    if ckc is not None:
        blob = base64.b64decode(ckc) if isinstance(ckc, str) else bytes(ckc)
    else:
        payload = {
            'guid': guid,
            'offline': 'true',
            'adamId': str(adam_id),
            'spc': base64.b64encode(artifact.data).decode('ascii'),
            'keyUri': key_uri,
        }
        body = json.dumps(payload).encode()
        response = store_client.request(session, FPS_URL, body, 'POST',
                                        {'Content-Type': 'application/json'})
        if response.status != 200:
            raise FpsError('fps HTTP %d' % response.status)
        reply = _json(response.body)
        if reply.get('status') not in (0, None):
            raise FpsError('fps rejected the SPC', status=reply.get('status'), code=reply.get('errorCode'))
        encoded = reply.get('ckc')
        if not encoded:
            raise FpsError('fps reply carried no CKC', keys=sorted(reply.keys()))
        blob = base64.b64decode(encoded)
    message = ckc_mod.parse_ckc(blob)
    key = ckc_mod.unwrap_ckc(message, r1=materials.r1,
                             anti_replay_seed=materials.anti_replay_seed, sk=materials.sk)
    return KeyMaterial(key=key.key, iv=key.iv, key_uri=key_uri, ckc_bytes=blob)
DISPATCH_URL = PLAY_HOST + '/WebObjects/MZPlay.woa/wa/subPlaybackDispatch'


def build_dispatch_body(guid: str, adam_id: str, *, kbsync: bytes = b'', sbsync: str = '',
                        price: str = '0', pricing_parameters: str = 'SUBS',
                        product_type: str = 'S') -> bytes:
    """Build the XML plist request body for ``subPlaybackDispatch``."""
    # The Android client sends a plist here; the JSON form of the same call is
    # answered with an AMD refusal, so the plist shape is the supported one.
    document: dict[str, str | bytes] = {
        'guid': guid,
        'salableAdamId': str(adam_id),
        'productType': product_type,
        'pricingParameters': pricing_parameters,
        'price': price,
    }
    if kbsync:
        document['kbsync'] = kbsync
    if sbsync:
        document['sbsync'] = sbsync
    return plistlib.dumps(document, fmt=plistlib.FMT_XML)


def request_sub_playback_dispatch(store_client, session, adam_id: str, *, kbsync: bytes = b'',
                                  sbsync: str = '', guid: str | None = None,
                                  require_items: bool = True) -> dict:
    """Send a ``subPlaybackDispatch`` request and return the parsed response dictionary."""
    body = build_dispatch_body(guid or session.guid, adam_id, kbsync=kbsync, sbsync=sbsync)
    headers = {'Content-Type': 'application/x-apple-plist', 'Accept': '*/*'}
    response = store_client.request(session, DISPATCH_URL, body, 'POST', headers)
    if response.status != 200:
        raise PlaylistError('subPlaybackDispatch HTTP %d' % response.status)
    try:
        document = plistlib.loads(response.body)
    except Exception as exc:
        raise PlaylistError('subPlaybackDispatch returned an unreadable body') from exc
    if not isinstance(document, dict):
        raise PlaylistError('subPlaybackDispatch returned an unexpected document')
    if require_items and not document.get('songList'):
        raise PlaylistError('subPlaybackDispatch returned no items')
    return document


def build_lease_body(
    guid: str,
    action: str,
    *,
    sbsync: str = '',
    adam_id: str | int | None = None,
) -> bytes:
    """Build the JSON request body for a subPlaybackDispatch subscription lease action."""
    if not isinstance(action, str) or not action.strip():
        raise ValueError('lease action must be a non-empty string')
    document: dict[str, object] = {
        'guid': guid,
        'action': action.strip(),
    }
    if sbsync:
        document['sbsync'] = sbsync
    if adam_id is not None and str(adam_id).strip() != '':
        raw_id = str(adam_id).strip()
        document['salableAdamId'] = int(raw_id) if raw_id.isdigit() else raw_id
    return json.dumps(document, separators=(',', ':')).encode('utf-8')


def request_lease_dispatch(
    store_client,
    session,
    action: str,
    *,
    sbsync: str = '',
    guid: str | None = None,
    adam_id: str | int | None = None,
) -> dict:
    """POST the JSON lease form of subPlaybackDispatch and return the decoded document."""
    body = build_lease_body(
        guid or session.guid,
        action,
        sbsync=sbsync,
        adam_id=adam_id,
    )
    headers = {'Content-Type': 'application/json', 'Accept': '*/*'}
    response = store_client.request(session, DISPATCH_URL, body, 'POST', headers)
    if response.status != 200:
        raise PlaylistError(
            'subPlaybackDispatch lease HTTP %d' % response.status,
            action=action,
            status=response.status,
        )
    raw = response.body or b''
    stripped = raw.lstrip()
    try:
        if stripped.startswith((b'<?xml', b'<plist')):
            document = plistlib.loads(raw)
        elif stripped.startswith(b'{'):
            document = json.loads(raw.decode('utf-8'))
        else:
            document = plistlib.loads(raw)
    except Exception as exc:
        raise PlaylistError(
            'subPlaybackDispatch lease returned an unreadable body',
            action=action,
        ) from exc
    if not isinstance(document, dict):
        raise PlaylistError(
            'subPlaybackDispatch lease returned an unexpected document',
            action=action,
        )
    return document


def dispatch_hls_playlist_url(document: dict) -> str | None:
    """Return the HLS master playlist URL from a subPlaybackDispatch plist, or None if absent."""
    item = (document.get('songList') or [{}])[0]
    if not isinstance(item, dict):
        return None
    for key in ('mp-hls-playlist-url', 'hls-playlist-url'):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def dispatch_classic_assets(document: dict):
    """Extract Classic downloadable assets (URL + sinfs) from a subPlaybackDispatch plist."""
    from .classic import extract_classic_assets
    return extract_classic_assets(document)


def dispatch_playlist_url(document: dict) -> str:
    """Extract the HLS playlist or asset URL from a ``subPlaybackDispatch`` dictionary."""
    item = (document.get('songList') or [{}])[0]
    for key in ('mp-hls-playlist-url', 'hls-playlist-url'):
        value = item.get(key)
        if isinstance(value, str) and value:
            return value
    for asset in item.get('assets') or []:
        if asset.get('URL'):
            return asset['URL']
    raise PlaylistError('subPlaybackDispatch returned no playlist URL')


def dispatch_ckc(document: dict) -> bytes | None:
    """Decode the inline CKC payload from a ``subPlaybackDispatch`` dictionary, if present."""
    item = (document.get('songList') or [{}])[0]
    encoded = item.get('ckc')
    if isinstance(encoded, str) and encoded:
        return base64.b64decode(encoded)
    return None

def _fetch_range(http, url: str, headers: dict | None, byte_range: tuple | None = None):
    req_headers = dict(headers or {})
    if byte_range is not None:
        start, length = byte_range
        req_headers['Range'] = 'bytes=%d-%d' % (start, start + length - 1)
    return http(url, b'', req_headers, 'GET')


def download_and_decrypt(http, media, key: bytes, iv: bytes, base_url: str, out_path,
                         headers: dict | None = None, *, keys_by_uri: dict | None = None,
                         overwrite: bool = False, metadata: TrackMetadata | None = None,
                         faststart: bool = False) -> Path:
    """Stream, decrypt, and write HLS segments to ``out_path`` with optional tagging and faststart."""
    # Segments stream straight into the output file so a long lossless track never
    # holds the whole ciphertext and plaintext in memory at once.
    init_bytes = b''
    if media.map_uri:
        map_range = playlist_mod.parse_range(media.map_range) if getattr(media, 'map_range', '') else None
        response = _fetch_range(http, _join(base_url, media.map_uri), headers, map_range)
        if response.status not in (200, 206):
            raise PlaylistError('init segment HTTP %d' % response.status)
        init_bytes = response.body

    parts = getattr(media, 'parts', ()) or tuple(playlist_mod.MediaPart(uri=uri) for uri in media.segments)

    def bodies():
        for part in parts:
            byte_range = (part.offset, part.length) if part.ranged else None
            response = _fetch_range(http, _join(base_url, part.uri), headers, byte_range)
            if response.status not in (200, 206):
                raise PlaylistError('segment HTTP %d' % response.status)
            yield response.body

    segment_keys = None
    if keys_by_uri:
        def _part_keys():
            for part in parts:
                uri = part.key.uri if part.key else ''
                entry = keys_by_uri.get(uri)
                if entry is None:
                    yield key, iv
                elif isinstance(entry, KeyMaterial):
                    yield entry.key, entry.iv
                else:
                    yield entry[0], entry[1]
        segment_keys = _part_keys()

    return write_plaintext_stream(
        out_path, init_bytes, bodies(), key, iv,
        segment_keys=segment_keys, overwrite=overwrite,
        metadata=metadata, faststart=faststart,
    )


def storefront_country_code(storefront: str | None, fallback: str = 'us') -> str:
    """Normalize a URL storefront ('jp') or numeric store header ('143462-1,31') to a 2-letter code."""
    if not storefront:
        return fallback
    raw = str(storefront).strip()
    if not raw:
        return fallback
    if len(raw) == 2 and raw.isalpha():
        return raw.lower()
    head = raw.split('-', 1)[0].split(',', 1)[0].strip()
    if head in STOREFRONT_COUNTRY_CODES:
        return STOREFRONT_COUNTRY_CODES[head]
    if len(head) == 2 and head.isalpha():
        return head.lower()
    return fallback


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _parse_amp_track_entry(entry: dict, *, collection_attrs: dict | None = None) -> CatalogTrack | None:
    if not isinstance(entry, dict):
        return None
    attrs = _as_dict(entry.get('attributes'))
    parent = _as_dict(collection_attrs)
    play_params = _as_dict(attrs.get('playParams'))
    candidate_id = play_params.get('catalogId') or entry.get('id') or play_params.get('id')
    if candidate_id is None:
        return None
    adam_id = str(candidate_id).strip()
    if not adam_id.isdigit():
        return None
    raw_track = attrs.get('trackNumber')
    raw_disc = attrs.get('discNumber')
    raw_track_total = parent.get('trackCount')
    raw_genres = attrs.get('genreNames') or parent.get('genreNames')
    genre = ''
    if isinstance(raw_genres, list):
        for g in raw_genres:
            if isinstance(g, str) and g.strip():
                genre = g.strip()
                break
    art = _as_dict(attrs.get('artwork'))
    parent_art = _as_dict(parent.get('artwork'))
    if not art.get('url') and parent_art:
        art = parent_art
    art_url = str(art.get('url') or '')
    raw_w = art.get('width')
    raw_h = art.get('height')
    art_w = int(raw_w) if isinstance(raw_w, int) else 0
    art_h = int(raw_h) if isinstance(raw_h, int) else 0
    return CatalogTrack(
        adam_id=adam_id,
        title=str(attrs.get('name') or ''),
        track_number=int(raw_track) if isinstance(raw_track, int) else None,
        disc_number=int(raw_disc) if isinstance(raw_disc, int) else None,
        kind=str(entry.get('type') or 'songs'),
        artist=str(attrs.get('artistName') or parent.get('artistName') or ''),
        album=str(attrs.get('albumName') or parent.get('name') or ''),
        album_artist=str(attrs.get('albumArtistName') or parent.get('artistName') or attrs.get('artistName') or ''),
        release_date=str(attrs.get('releaseDate') or parent.get('releaseDate') or ''),
        genre=genre,
        composer=str(attrs.get('composerName') or ''),
        track_total=int(raw_track_total) if isinstance(raw_track_total, int) else None,
        disc_total=None,
        artwork_url=art_url,
        artwork_width=art_w,
        artwork_height=art_h,
        has_lyrics=bool(attrs.get('hasLyrics') or attrs.get('hasTimeSyncedLyrics')),
        isrc=str(attrs.get('isrc') or ''),
        duration_ms=_positive_int(attrs.get('durationInMillis')),
    )


def fetch_amp_catalog_tracks(http, kind: str, resource_id: str, storefront: str,
                             developer_token: str, *, max_pages: int = 20) -> CatalogCollection:
    """Fetch ordered album or playlist tracks from the AMP web catalog API."""
    collection_map = {'album': 'albums', 'playlist': 'playlists'}
    collection_path = collection_map.get(kind)
    if not collection_path:
        raise PlaylistError('unsupported catalog collection kind', kind=kind)
    sf = storefront_country_code(storefront)
    url = AMP_CATALOG_URL % {
        'storefront': sf,
        'collection': collection_path,
        'resource_id': resource_id,
    }
    headers = {
        'Authorization': 'Bearer ' + developer_token,
        'Origin': AMP_WEB,
        'Accept': 'application/json',
    }
    response = http(url, b'', headers, 'GET')
    if response.status != 200:
        raise PlaylistError('amp catalog HTTP %d' % response.status, kind=kind, id=resource_id)
    try:
        doc = _json(response.body)
    except Exception as exc:
        raise PlaylistError('amp catalog returned invalid JSON', kind=kind, id=resource_id) from exc
    data = doc.get('data') if isinstance(doc, dict) else None
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise PlaylistError('amp catalog returned no collection data', kind=kind, id=resource_id)
    root_item = data[0]
    root_attrs = _as_dict(root_item.get('attributes'))
    title = str(root_attrs.get('name') or '')
    relationships = _as_dict(root_item.get('relationships'))
    tracks_rel = _as_dict(relationships.get('tracks'))
    tracks: list[CatalogTrack] = []
    page_items = _as_list(tracks_rel.get('data'))
    collection_fallback = root_attrs if kind == 'album' else None
    for item in page_items:
        parsed = _parse_amp_track_entry(item, collection_attrs=collection_fallback)
        if parsed is not None:
            tracks.append(parsed)
    next_path = tracks_rel.get('next')
    pages = 1
    while isinstance(next_path, str) and next_path and pages < max_pages:
        next_url = urljoin(AMP_API_HOST + '/', next_path)
        next_resp = http(next_url, b'', headers, 'GET')
        if next_resp.status != 200:
            raise PlaylistError('amp catalog page HTTP %d' % next_resp.status, kind=kind, id=resource_id)
        try:
            page_doc = _json(next_resp.body)
        except Exception as exc:
            raise PlaylistError('amp catalog page returned invalid JSON', kind=kind, id=resource_id) from exc
        for item in (page_doc.get('data') or []):
            parsed = _parse_amp_track_entry(item, collection_attrs=collection_fallback)
            if parsed is not None:
                tracks.append(parsed)
        next_path = page_doc.get('next')
        pages += 1
    if not tracks:
        raise PlaylistError('catalog collection contains no playable tracks', kind=kind, id=resource_id)
    if kind == 'album':
        max_disc = max((t.disc_number or 0 for t in tracks), default=0)
        per_disc_max: dict[int, int] = {}
        for t in tracks:
            d = t.disc_number or 1
            per_disc_max[d] = max(per_disc_max.get(d, 0), t.track_number or 0)
        enriched: list[CatalogTrack] = []
        for t in tracks:
            d = t.disc_number or 1
            tt = t.track_total or per_disc_max.get(d) or len(tracks)
            dt = t.disc_total or (max_disc if max_disc > 0 else None)
            if tt != t.track_total or dt != t.disc_total:
                t = CatalogTrack(
                    adam_id=t.adam_id, title=t.title, track_number=t.track_number,
                    disc_number=t.disc_number, kind=t.kind, artist=t.artist,
                    album=t.album, album_artist=t.album_artist, release_date=t.release_date,
                    genre=t.genre, composer=t.composer, track_total=tt, disc_total=dt,
                    artwork_url=t.artwork_url, artwork_width=t.artwork_width,
                    artwork_height=t.artwork_height, has_lyrics=t.has_lyrics, isrc=t.isrc,
                )
            enriched.append(t)
        tracks = enriched
    return CatalogCollection(
        kind=kind,
        resource_id=str(resource_id),
        storefront=sf,
        title=title,
        tracks=tuple(tracks),
        source='amp-catalog',
    )


def fetch_itunes_lookup_tracks(http, album_id: str, storefront: str = 'us') -> CatalogCollection:
    """Fallback public album track lookup via the unauthenticated lookup API."""
    sf = storefront_country_code(storefront)
    url = ITUNES_LOOKUP_URL % {'resource_id': album_id, 'storefront': sf}
    response = http(url, b'', {'Accept': 'application/json'}, 'GET')
    if response.status != 200:
        raise PlaylistError('lookup API HTTP %d' % response.status, kind='album', id=album_id)
    try:
        doc = _json(response.body)
    except Exception as exc:
        raise PlaylistError('lookup API returned invalid JSON', kind='album', id=album_id) from exc
    results = doc.get('results') if isinstance(doc, dict) else None
    if not isinstance(results, list) or not results:
        raise PlaylistError('lookup API returned no results', kind='album', id=album_id)
    title = ''
    collection_artist = ''
    collection_artwork = ''
    collection_release_date = ''
    collection_track_count = None
    indexed: list[tuple[tuple[int, int, int], CatalogTrack]] = []
    for pos, row in enumerate(results):
        if not isinstance(row, dict):
            continue
        wrapper = row.get('wrapperType')
        if wrapper == 'collection':
            if not title:
                title = str(row.get('collectionName') or '')
            if not collection_artist:
                collection_artist = str(row.get('artistName') or '')
            if not collection_artwork:
                collection_artwork = str(row.get('artworkUrl100') or row.get('artworkUrl60') or '')
            if not collection_release_date:
                collection_release_date = str(row.get('releaseDate') or '')
            if collection_track_count is None and isinstance(row.get('trackCount'), int):
                collection_track_count = int(row['trackCount'])
            continue
        if wrapper != 'track':
            continue
        raw_id = row.get('trackId')
        if raw_id is None or not str(raw_id).isdigit():
            continue
        raw_disc = row.get('discNumber')
        raw_track = row.get('trackNumber')
        raw_track_count = row.get('trackCount')
        raw_disc_count = row.get('discCount')
        disc_num = int(raw_disc) if isinstance(raw_disc, int) else None
        track_num = int(raw_track) if isinstance(raw_track, int) else None
        track_tot = int(raw_track_count) if isinstance(raw_track_count, int) else collection_track_count
        disc_tot = int(raw_disc_count) if isinstance(raw_disc_count, int) else None
        kind_str = 'music-videos' if row.get('kind') == 'music-video' else 'songs'
        indexed.append((
            (disc_num or 1, track_num or (pos + 1), pos),
            CatalogTrack(
                adam_id=str(raw_id),
                title=str(row.get('trackName') or ''),
                track_number=track_num,
                disc_number=disc_num,
                kind=kind_str,
                artist=str(row.get('artistName') or collection_artist or ''),
                album=str(row.get('collectionName') or title or ''),
                album_artist=str(row.get('collectionArtistName') or collection_artist or row.get('artistName') or ''),
                release_date=str(row.get('releaseDate') or collection_release_date or ''),
                genre=str(row.get('primaryGenreName') or ''),
                track_total=track_tot,
                disc_total=disc_tot,
                artwork_url=str(row.get('artworkUrl100') or row.get('artworkUrl60') or collection_artwork or ''),
                duration_ms=_positive_int(row.get('trackTimeMillis')),
            ),
        ))
    indexed.sort(key=lambda pair: pair[0])
    tracks = tuple(pair[1] for pair in indexed)
    if not tracks:
        raise PlaylistError('lookup API returned no tracks for album', kind='album', id=album_id)
    return CatalogCollection(
        kind='album',
        resource_id=str(album_id),
        storefront=sf,
        title=title,
        tracks=tracks,
        source='itunes-lookup',
    )


def resolve_catalog_tracks(http, kind: str, resource_id: str, storefront: str = 'us', *,
                           developer_token: str | None = None,
                           get_developer_token=None) -> tuple[CatalogCollection, str | None]:
    """Resolve album/playlist tracks via AMP catalog API with lookup fallback for albums."""
    token = developer_token
    amp_error = None
    try:
        if not token:
            if get_developer_token is not None:
                token = get_developer_token()
            else:
                token = scrape_developer_token()
        collection = fetch_amp_catalog_tracks(http, kind, resource_id, storefront, token)
        return collection, token
    except Exception as exc:
        amp_error = exc
        if kind != 'album':
            if isinstance(exc, PlaylistError):
                raise
            raise PlaylistError(
                f'failed to resolve {kind} catalog via AMP API: {exc}',
                kind=kind,
                id=resource_id,
            ) from exc
    try:
        return fetch_itunes_lookup_tracks(http, resource_id, storefront), token
    except Exception as fallback_exc:
        raise PlaylistError(
            f'failed to resolve album catalog (AMP API: {amp_error}; lookup fallback: {fallback_exc})',
            kind=kind,
            id=resource_id,
        ) from fallback_exc


def _json(body: bytes):
    return json.loads(body.decode('utf-8'))


def _join(base: str, uri: str) -> str:
    if uri.startswith('http://') or uri.startswith('https://'):
        return uri
    if base.endswith('/'):
        return base + uri
    head = base.rsplit('/', 1)[0]
    return head + '/' + uri


def fetch_amp_song_metadata(http, adam_id: str, storefront: str, developer_token: str) -> CatalogTrack:
    """Fetch single-song metadata and artwork template from the AMP web catalog API."""
    sf = storefront_country_code(storefront)
    url = AMP_SONG_URL % {'storefront': sf, 'adam_id': str(adam_id)}
    headers = {
        'Authorization': 'Bearer ' + developer_token,
        'Origin': AMP_WEB,
        'Accept': 'application/json',
    }
    response = http(url, b'', headers, 'GET')
    if response.status != 200:
        raise PlaylistError('amp song catalog HTTP %d' % response.status, id=str(adam_id))
    try:
        doc = _json(response.body)
    except Exception as exc:
        raise PlaylistError('amp song catalog returned invalid JSON', id=str(adam_id)) from exc
    data = doc.get('data') if isinstance(doc, dict) else None
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise PlaylistError('amp song catalog returned no data', id=str(adam_id))
    parsed = _parse_amp_track_entry(data[0])
    if parsed is None:
        raise PlaylistError('amp song catalog entry missing numeric id', id=str(adam_id))
    return parsed


def fetch_itunes_lookup_song_metadata(http, adam_id: str, storefront: str = 'us') -> CatalogTrack:
    """Fallback public single-song lookup via the unauthenticated lookup API."""
    sf = storefront_country_code(storefront)
    url = ITUNES_LOOKUP_URL % {'resource_id': str(adam_id), 'storefront': sf}
    response = http(url, b'', {'Accept': 'application/json'}, 'GET')
    if response.status != 200:
        raise PlaylistError('lookup song API HTTP %d' % response.status, id=str(adam_id))
    try:
        doc = _json(response.body)
    except Exception as exc:
        raise PlaylistError('lookup song API returned invalid JSON', id=str(adam_id)) from exc
    results = doc.get('results') if isinstance(doc, dict) else None
    if not isinstance(results, list):
        raise PlaylistError('lookup song API returned no results', id=str(adam_id))
    for row in results:
        if not isinstance(row, dict) or row.get('wrapperType') != 'track':
            continue
        raw_id = row.get('trackId')
        if raw_id is None or not str(raw_id).isdigit():
            continue
        raw_disc = row.get('discNumber')
        raw_track = row.get('trackNumber')
        raw_track_count = row.get('trackCount')
        raw_disc_count = row.get('discCount')
        return CatalogTrack(
            adam_id=str(raw_id),
            title=str(row.get('trackName') or ''),
            track_number=int(raw_track) if isinstance(raw_track, int) else None,
            disc_number=int(raw_disc) if isinstance(raw_disc, int) else None,
            kind='music-videos' if row.get('kind') == 'music-video' else 'songs',
            artist=str(row.get('artistName') or ''),
            album=str(row.get('collectionName') or ''),
            album_artist=str(row.get('collectionArtistName') or row.get('artistName') or ''),
            release_date=str(row.get('releaseDate') or ''),
            genre=str(row.get('primaryGenreName') or ''),
            track_total=int(raw_track_count) if isinstance(raw_track_count, int) else None,
            disc_total=int(raw_disc_count) if isinstance(raw_disc_count, int) else None,
            artwork_url=str(row.get('artworkUrl100') or row.get('artworkUrl60') or ''),
            duration_ms=_positive_int(row.get('trackTimeMillis')),
        )
    raise PlaylistError('lookup song API returned no track row', id=str(adam_id))


def resolve_song_metadata(
    http,
    adam_id: str,
    storefront: str = 'us',
    *,
    developer_token: str | None = None,
    get_developer_token=None,
) -> tuple[CatalogTrack | None, str | None]:
    """Best-effort single-song metadata lookup (AMP catalog -> public lookup -> None)."""
    token = developer_token
    try:
        if not token:
            if get_developer_token is not None:
                token = get_developer_token()
            else:
                token = scrape_developer_token()
        return fetch_amp_song_metadata(http, adam_id, storefront, token), token
    except Exception:
        pass
    try:
        return fetch_itunes_lookup_song_metadata(http, adam_id, storefront), token
    except Exception:
        return None, token


def extract_dispatch_metadata(document: dict | None, adam_id: str = '') -> CatalogTrack | None:
    """Extract fallback metadata from a subPlaybackDispatch plist document."""
    if not isinstance(document, dict):
        return None
    items = document.get('songList')
    item = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else document
    meta = item.get('metadata') if isinstance(item.get('metadata'), dict) else {}
    asset_art_url = ''
    if not meta:
        for asset in item.get('assets') or ():
            if isinstance(asset, dict) and isinstance(asset.get('metadata'), dict) and asset['metadata']:
                meta = asset['metadata']
                asset_art_url = str(asset.get('artworkURL') or '').strip()
                break
    if not meta:
        return None
    title = str(meta.get('itemName') or meta.get('songName') or meta.get('name') or '').strip()
    artist = str(meta.get('artistName') or '').strip()
    album = str(meta.get('playlistName') or meta.get('collectionName') or meta.get('albumName') or '').strip()
    album_artist = str(meta.get('playlistArtistName') or meta.get('albumArtistName') or artist).strip()
    genre = str(meta.get('genre') or '').strip()
    composer = str(meta.get('composerName') or '').strip()
    release_date = str(meta.get('releaseDate') or meta.get('year') or '').strip()
    raw_track = meta.get('trackNumber')
    raw_track_count = meta.get('trackCount')
    raw_disc = meta.get('discNumber')
    raw_disc_count = meta.get('discCount')
    duration_ms = _positive_int(meta.get('duration') or meta.get('durationInMillis'))
    sample_rate = _positive_int(meta.get('sampleRate'))
    bit_rate = _positive_int(meta.get('bitRate') or meta.get('bit-rate'))
    art_url = str(item.get('artworkURL') or meta.get('artworkURL') or asset_art_url or '').strip()
    if not any((title, artist, album, release_date, raw_track, art_url, duration_ms, sample_rate)):
        return None
    return CatalogTrack(
        adam_id=str(adam_id or item.get('songId') or ''),
        title=title,
        track_number=int(raw_track) if isinstance(raw_track, int) else None,
        disc_number=int(raw_disc) if isinstance(raw_disc, int) else None,
        artist=artist,
        album=album,
        album_artist=album_artist,
        release_date=release_date,
        genre=genre,
        composer=composer,
        track_total=int(raw_track_count) if isinstance(raw_track_count, int) else None,
        disc_total=int(raw_disc_count) if isinstance(raw_disc_count, int) else None,
        artwork_url=art_url,
        duration_ms=duration_ms,
        sample_rate=sample_rate,
        bit_rate=bit_rate,
    )


def format_artwork_url(
    template: str,
    size: int = DEFAULT_ARTWORK_SIZE,
    *,
    max_width: int = 0,
    max_height: int = 0,
) -> str:
    """Expand an artwork URL template ({w}/{h}/{f}) or lookup dimension suffix to concrete dimensions."""
    if not isinstance(template, str) or not template.strip():
        return ''
    url = template.strip()
    target = max(1, int(size or DEFAULT_ARTWORK_SIZE))
    width = min(target, max_width) if max_width > 0 else target
    height = min(target, max_height) if max_height > 0 else target
    if '{w}' in url or '{h}' in url or '{f}' in url:
        return (
            url.replace('{w}', str(width))
            .replace('{h}', str(height))
            .replace('{f}', 'jpg')
        )
    if _LOOKUP_ARTWORK_DIM_RE.search(url):
        return _LOOKUP_ARTWORK_DIM_RE.sub(f'/{width}x{height}\\1', url)
    return url


def _response_header(response, name: str) -> str:
    headers = getattr(response, 'headers', None)
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() == name.lower():
                return str(v)
    elif isinstance(headers, (list, tuple)):
        for pair in headers:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2 and str(pair[0]).lower() == name.lower():
                return str(pair[1])
    return ''


def fetch_artwork(
    http,
    artwork_url: str,
    *,
    size: int = DEFAULT_ARTWORK_SIZE,
    max_width: int = 0,
    max_height: int = 0,
) -> tuple[bytes, str] | None:
    """Download cover artwork bytes and MIME type; returns None on invalid/failed response."""
    concrete = format_artwork_url(artwork_url, size=size, max_width=max_width, max_height=max_height)
    if not concrete:
        return None
    response = http(concrete, b'', {'Accept': 'image/*'}, 'GET')
    if response.status != 200 or not response.body:
        return None
    mime = _response_header(response, 'content-type')
    img_type = detect_image_type(response.body, mime)
    if img_type is None:
        return None
    normalized_mime = 'image/png' if img_type == 14 else 'image/jpeg'
    return bytes(response.body), normalized_mime


def fetch_amp_lyrics(
    http,
    adam_id: str,
    storefront: str,
    developer_token: str,
    media_user_token: str,
) -> dict | None:
    """Fetch TTML lyrics from the AMP lyrics endpoint (requires developer_token + Media-User-Token)."""
    if not developer_token or not media_user_token:
        return None
    sf = storefront_country_code(storefront)
    url = AMP_LYRICS_URL % {'storefront': sf, 'adam_id': str(adam_id)}
    headers = {
        'Authorization': 'Bearer ' + developer_token,
        'Media-User-Token': media_user_token,
        'Origin': AMP_WEB,
        'Accept': 'application/json',
    }
    response = http(url, b'', headers, 'GET')
    if response.status == 404:
        return None
    if response.status in (401, 403):
        raise FpsError('amp lyrics HTTP %d (token rejected)' % response.status)
    if response.status != 200:
        raise PlaylistError('amp lyrics HTTP %d' % response.status, id=str(adam_id))
    try:
        doc = _json(response.body)
    except Exception as exc:
        raise PlaylistError('amp lyrics returned invalid JSON', id=str(adam_id)) from exc
    data = doc.get('data') if isinstance(doc, dict) else None
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return None
    attrs = _as_dict(data[0].get('attributes'))
    ttml = attrs.get('ttml')
    if not isinstance(ttml, str) or not ttml.strip():
        return None
    return {
        'ttml': ttml,
        'plain': parse_ttml_lyrics(ttml),
        'play_params': _as_dict(attrs.get('playParams')),
    }


def parse_ttml_lyrics(ttml: str) -> str:
    """Convert an AMP TTML XML lyrics document into clean newline-separated plain text."""
    if not isinstance(ttml, str) or not ttml.strip():
        return ''
    try:
        root = ET.fromstring(ttml.strip())
    except ET.ParseError:
        return ''
    def _local(tag: str) -> str:
        return tag.rsplit('}', 1)[-1] if '}' in tag else tag

    def _p_text(elem) -> str:
        parts: list[str] = []
        if elem.text:
            parts.append(elem.text)
        for child in elem:
            if _local(child.tag) == 'br':
                parts.append('\n')
            else:
                parts.append(''.join(child.itertext()))
            if child.tail:
                parts.append(child.tail)
        lines = [' '.join(seg.split()) for seg in ''.join(parts).splitlines()]
        return '\n'.join(line for line in lines if line)

    paragraphs_by_div: list[list[str]] = []
    body = None
    for elem in root.iter():
        if _local(elem.tag) == 'body':
            body = elem
            break
    container = body if body is not None else root
    divs = [el for el in container if _local(el.tag) == 'div']
    if divs:
        for div in divs:
            lines = [_p_text(p) for p in div.iter() if _local(p.tag) == 'p']
            cleaned = [ln for ln in lines if ln]
            if cleaned:
                paragraphs_by_div.append(cleaned)
    else:
        lines = [_p_text(p) for p in container.iter() if _local(p.tag) == 'p']
        cleaned = [ln for ln in lines if ln]
        if cleaned:
            paragraphs_by_div.append(cleaned)
    return '\n\n'.join('\n'.join(group) for group in paragraphs_by_div)


def _positive_int(value) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def extract_dispatch_verification_meta(document: dict | None) -> dict:
    """Extract declared duration, sample rate, file-size, and chunks/hashes metadata from dispatch."""
    empty: dict[str, Any] = {
        'duration_ms': None,
        'sample_rate': None,
        'bit_rate': None,
        'audio_traits': [],
        'asset_file_size': None,
        'asset_md5': None,
        'chunks': {'chunk_size': 0, 'hashes': [], 'hash_count': 0, 'source': 'none'},
        'assets_count': 0,
    }
    if not isinstance(document, dict):
        return empty
    items = document.get('songList')
    item = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else document
    if not isinstance(item, dict):
        return empty

    meta = _as_dict(item.get('metadata'))
    duration_ms = _positive_int(meta.get('duration') or meta.get('durationInMillis'))
    sample_rate = _positive_int(meta.get('sampleRate'))
    bit_rate = _positive_int(meta.get('bitRate') or meta.get('bit-rate'))
    audio_traits = [str(t) for t in (item.get('audioTraits') or ()) if isinstance(t, str)]

    chunks_info = {'chunk_size': 0, 'hashes': [], 'hash_count': 0, 'source': 'none'}
    item_chunks = item.get('chunks')
    if isinstance(item_chunks, dict):
        raw_hashes = [str(h) for h in (item_chunks.get('hashes') or ()) if isinstance(h, str) and h.strip()]
        chunk_size = _positive_int(item_chunks.get('chunkSize')) or 0
        if chunk_size or raw_hashes:
            chunks_info = {
                'chunk_size': chunk_size,
                'hashes': raw_hashes,
                'hash_count': len(raw_hashes),
                'source': 'item',
            }
    elif isinstance(item.get('hashes'), list):
        raw_hashes = [str(h) for h in item['hashes'] if isinstance(h, str) and h.strip()]
        if raw_hashes:
            chunks_info = {
                'chunk_size': 0,
                'hashes': raw_hashes,
                'hash_count': len(raw_hashes),
                'source': 'item',
            }

    assets = [a for a in (item.get('assets') or ()) if isinstance(a, dict)]
    asset_file_size: int | None = None
    asset_md5: str | None = None
    for asset in assets:
        ameta = _as_dict(asset.get('metadata'))
        if duration_ms is None:
            duration_ms = _positive_int(ameta.get('duration') or ameta.get('durationInMillis'))
        if sample_rate is None:
            sample_rate = _positive_int(ameta.get('sampleRate'))
        if bit_rate is None:
            bit_rate = _positive_int(ameta.get('bitRate') or ameta.get('bit-rate'))
        if asset_file_size is None:
            asset_file_size = _positive_int(asset.get('file-size') or asset.get('fileSize'))
        if asset_md5 is None and isinstance(asset.get('md5'), str) and asset['md5'].strip():
            asset_md5 = asset['md5'].strip()
        if chunks_info['source'] == 'none' and isinstance(asset.get('chunks'), dict):
            achunks = asset['chunks']
            ahashes = [str(h) for h in (achunks.get('hashes') or ()) if isinstance(h, str) and h.strip()]
            achunk_size = _positive_int(achunks.get('chunkSize')) or 0
            if achunk_size or ahashes:
                chunks_info = {
                    'chunk_size': achunk_size,
                    'hashes': ahashes,
                    'hash_count': len(ahashes),
                    'source': 'asset',
                }

    return {
        'duration_ms': duration_ms,
        'sample_rate': sample_rate,
        'bit_rate': bit_rate,
        'audio_traits': audio_traits,
        'asset_file_size': asset_file_size,
        'asset_md5': asset_md5,
        'chunks': chunks_info,
        'assets_count': len(assets),
    }


def verify_chunk_hashes(
    path: Path | str,
    chunk_size: int,
    hashes: list[str] | tuple[str, ...],
) -> dict:
    """Verify chunked MD5 hashes when chunk_size > 0 and all hashes are 32-hex MD5 digests."""
    target = Path(path)
    clean_hashes = [str(h).strip().lower() for h in (hashes or ()) if isinstance(h, str) and h.strip()]
    if not chunk_size or chunk_size <= 0 or not clean_hashes:
        return {
            'applicable': False,
            'ok': True,
            'checked_chunks': 0,
            'mismatches': [],
            'reason': 'empty chunks/hashes metadata',
        }
    if not all(_MD5_HEX_RE.match(h) for h in clean_hashes):
        return {
            'applicable': False,
            'ok': True,
            'checked_chunks': 0,
            'mismatches': [],
            'reason': 'unsupported hash format (expected 32-char hex MD5)',
        }
    mismatches: list[dict] = []
    checked = 0
    with target.open('rb') as handle:
        for idx, expected in enumerate(clean_hashes):
            chunk = handle.read(chunk_size)
            if not chunk:
                mismatches.append({'chunk': idx, 'reason': 'unexpected EOF'})
                break
            actual = hashlib.md5(chunk).hexdigest()
            checked += 1
            if actual != expected:
                mismatches.append({'chunk': idx, 'expected': expected, 'actual': actual})
        trailing = handle.read(1)
        if trailing:
            mismatches.append({'chunk': len(clean_hashes), 'reason': 'trailing bytes after last declared chunk'})
    return {
        'applicable': True,
        'ok': len(mismatches) == 0,
        'checked_chunks': checked,
        'mismatches': mismatches,
        'reason': None if not mismatches else f'{len(mismatches)} chunk hash mismatch(es)',
    }


def _parse_mvhd_duration(payload: bytes) -> tuple[int, int]:
    if len(payload) < 20:
        return 0, 0
    version = payload[0]
    if version == 0 and len(payload) >= 20:
        timescale, duration = struct.unpack_from('>II', payload, 12)
        if duration == 0xFFFFFFFF:
            duration = 0
        return timescale, duration
    if version == 1 and len(payload) >= 32:
        timescale = struct.unpack_from('>I', payload, 20)[0]
        duration = struct.unpack_from('>Q', payload, 24)[0]
        if duration == 0xFFFFFFFFFFFFFFFF:
            duration = 0
        return timescale, duration
    return 0, 0


def _parse_mdhd_duration(payload: bytes) -> tuple[int, int]:
    return _parse_mvhd_duration(payload)


def _parse_sidx_duration(payload: bytes) -> tuple[int, int]:
    if len(payload) < 24:
        return 0, 0
    version = payload[0]
    timescale = struct.unpack_from('>I', payload, 8)[0]
    offset = 20 if version == 0 else 28
    if offset + 4 > len(payload):
        return timescale, 0
    ref_count = struct.unpack_from('>H', payload, offset + 2)[0]
    pos = offset + 4
    total = 0
    for _ in range(ref_count):
        if pos + 12 > len(payload):
            break
        total += struct.unpack_from('>I', payload, pos + 4)[0]
        pos += 12
    return timescale, total


def _parse_moof_duration(moof_bytes: bytes, trex_defaults: dict[int, int], audio_track_id: int | None) -> int:
    total = 0
    for traf_box in iter_boxes(moof_bytes, 8, len(moof_bytes)):
        if traf_box.type != 'traf':
            continue
        track_id: int | None = None
        default_sample_dur = 0
        trun_payloads: list[bytes] = []
        for child in iter_boxes(moof_bytes, traf_box.payload_start, traf_box.end):
            if child.type == 'tfhd':
                p = moof_bytes[child.payload_start:child.end]
                if len(p) >= 8:
                    flags = int.from_bytes(p[1:4], 'big')
                    track_id = struct.unpack_from('>I', p, 4)[0]
                    off = 8
                    if flags & 0x000001:
                        off += 8
                    if flags & 0x000002:
                        off += 4
                    if flags & 0x000008 and off + 4 <= len(p):
                        default_sample_dur = struct.unpack_from('>I', p, off)[0]
            elif child.type == 'trun':
                trun_payloads.append(moof_bytes[child.payload_start:child.end])
        if audio_track_id is not None and track_id is not None and track_id != audio_track_id:
            continue
        if default_sample_dur == 0 and track_id is not None:
            default_sample_dur = trex_defaults.get(track_id, 0)
        for p in trun_payloads:
            if len(p) < 8:
                continue
            flags = int.from_bytes(p[1:4], 'big')
            sample_count = struct.unpack_from('>I', p, 4)[0]
            off = 8
            if flags & 0x000001:
                off += 4
            if flags & 0x000004:
                off += 4
            has_dur = bool(flags & 0x000100)
            has_size = bool(flags & 0x000200)
            has_flags = bool(flags & 0x000400)
            has_cto = bool(flags & 0x000800)
            if has_dur:
                stride = 4 * (int(has_dur) + int(has_size) + int(has_flags) + int(has_cto))
                for _ in range(sample_count):
                    if off + 4 > len(p):
                        break
                    total += struct.unpack_from('>I', p, off)[0]
                    off += stride
            elif default_sample_dur > 0:
                total += sample_count * default_sample_dur
    return total


def inspect_mp4_artifact(path: Path | str) -> dict:
    """Stream-inspect an MP4/M4A/fMP4 artifact without external tools (duration, sample rate, codec, size)."""
    target = Path(path)
    file_size = target.stat().st_size if target.exists() else 0
    box_types: list[str] = []
    mvhd_ts = 0
    mvhd_dur = 0
    mehd_dur = 0
    mdhd_ts = 0
    mdhd_dur = 0
    audio_track_id: int | None = None
    trex_defaults: dict[int, int] = {}
    stsd_sample_rate: int | None = None
    alac_sample_rate: int | None = None
    codec: str | None = None
    sidx_ts = 0
    sidx_dur = 0
    moof_dur = 0
    moof_count = 0

    if file_size >= 8:
        try:
            with target.open('rb') as handle:
                offset = 0
                while offset + 8 <= file_size:
                    handle.seek(offset)
                    hdr = handle.read(8)
                    if len(hdr) < 8:
                        break
                    size = int.from_bytes(hdr[:4], 'big')
                    box_type = hdr[4:8].decode('latin-1')
                    header_len = 8
                    if size == 1:
                        ext = handle.read(8)
                        if len(ext) < 8:
                            break
                        size = int.from_bytes(ext, 'big')
                        header_len = 16
                    elif size == 0:
                        size = file_size - offset
                    if size < header_len or offset + size > file_size:
                        break
                    box_types.append(box_type)
                    if box_type == 'moov' and size <= 64 * 1024 * 1024:
                        handle.seek(offset)
                        moov_bytes = handle.read(size)
                        for start, end in find_path(moov_bytes, ['moov', 'mvhd']):
                            mvhd_ts, mvhd_dur = _parse_mvhd_duration(moov_bytes[start:end])
                        for start, end in find_path(moov_bytes, ['moov', 'mvex', 'mehd']):
                            p = moov_bytes[start:end]
                            if len(p) >= 8:
                                ver = p[0]
                                if ver == 0:
                                    mehd_dur = struct.unpack_from('>I', p, 4)[0]
                                elif ver == 1 and len(p) >= 12:
                                    mehd_dur = struct.unpack_from('>Q', p, 4)[0]
                        for start, end in find_path(moov_bytes, ['moov', 'mvex', 'trex']):
                            p = moov_bytes[start:end]
                            if len(p) >= 20:
                                tid = struct.unpack_from('>I', p, 4)[0]
                                ddur = struct.unpack_from('>I', p, 12)[0]
                                trex_defaults[tid] = ddur
                        for tstart, tend in find_path(moov_bytes, ['moov', 'trak']):
                            trak_bytes = b'\x00\x00\x00\x08trak' + moov_bytes[tstart:tend]
                            # Detect handler type (prefer soun)
                            handler = ''
                            for h_s, h_e in find_path(moov_bytes[tstart:tend], ['mdia', 'hdlr']):
                                hp = moov_bytes[tstart + h_s:tstart + h_e]
                                if len(hp) >= 12:
                                    handler = hp[8:12].decode('latin-1')
                            if handler and handler != 'soun' and codec is not None:
                                continue
                            for tk_s, tk_e in find_path(moov_bytes[tstart:tend], ['tkhd']):
                                tkp = moov_bytes[tstart + tk_s:tstart + tk_e]
                                if len(tkp) >= 20:
                                    ver = tkp[0]
                                    tid_off = 12 if ver == 0 else 20
                                    if tid_off + 4 <= len(tkp):
                                        audio_track_id = struct.unpack_from('>I', tkp, tid_off)[0]
                            for md_s, md_e in find_path(moov_bytes[tstart:tend], ['mdia', 'mdhd']):
                                ts, dur = _parse_mdhd_duration(moov_bytes[tstart + md_s:tstart + md_e])
                                if ts > 0:
                                    mdhd_ts, mdhd_dur = ts, dur
                            for st_s, st_e in find_path(moov_bytes[tstart:tend], ['mdia', 'minf', 'stbl', 'stsd']):
                                stsd_p = moov_bytes[tstart + st_s:tstart + st_e]
                                if len(stsd_p) < 16:
                                    continue
                                for entry in iter_boxes(stsd_p, 8, len(stsd_p)):
                                    codec = entry.type
                                    ep = stsd_p[entry.payload_start:entry.end]
                                    if len(ep) >= 28:
                                        sr_fixed = struct.unpack_from('>I', ep, 24)[0]
                                        sr_int = sr_fixed >> 16
                                        if sr_int >= 8000:
                                            stsd_sample_rate = sr_int
                                        # Parse ALACSpecificConfig inside nested alac box (supports >65535 Hz)
                                        try:
                                            for sub in iter_boxes(ep, 28, len(ep)):
                                                if sub.type == 'alac':
                                                    ap = ep[sub.payload_start:sub.end]
                                                    if len(ap) >= 28:
                                                        sr32 = struct.unpack_from('>I', ap, 24)[0]
                                                        if 8000 <= sr32 <= 768000:
                                                            alac_sample_rate = sr32
                                        except Exception:
                                            pass
                                    break
                            if handler == 'soun':
                                break
                    elif box_type == 'sidx' and size <= 4 * 1024 * 1024:
                        handle.seek(offset + header_len)
                        ts, dur = _parse_sidx_duration(handle.read(size - header_len))
                        if ts > 0 and dur > 0:
                            sidx_ts = ts
                            sidx_dur += dur
                    elif box_type == 'moof' and size <= 16 * 1024 * 1024:
                        handle.seek(offset)
                        moof_bytes = handle.read(size)
                        moof_count += 1
                        moof_dur += _parse_moof_duration(moof_bytes, trex_defaults, audio_track_id)
                    offset += size
        except Exception:
            pass

    duration_ms: int | None = None
    if moof_dur > 0 and mdhd_ts > 0:
        duration_ms = int(round(moof_dur * 1000.0 / mdhd_ts))
    elif sidx_dur > 0 and sidx_ts > 0:
        duration_ms = int(round(sidx_dur * 1000.0 / sidx_ts))
    elif mehd_dur > 0 and mvhd_ts > 0:
        duration_ms = int(round(mehd_dur * 1000.0 / mvhd_ts))
    elif mdhd_dur > 0 and mdhd_ts > 0:
        duration_ms = int(round(mdhd_dur * 1000.0 / mdhd_ts))
    elif mvhd_dur > 0 and mvhd_ts > 0:
        duration_ms = int(round(mvhd_dur * 1000.0 / mvhd_ts))

    sample_rate: int | None = None
    if alac_sample_rate is not None:
        sample_rate = alac_sample_rate
    elif 8000 <= mdhd_ts <= 768000 and (stsd_sample_rate is None or mdhd_ts > 65535):
        sample_rate = mdhd_ts
    elif stsd_sample_rate is not None:
        sample_rate = stsd_sample_rate
    elif 8000 <= mdhd_ts <= 768000:
        sample_rate = mdhd_ts

    return {
        'bytes': file_size,
        'duration_ms': duration_ms,
        'sample_rate': sample_rate,
        'codec': codec,
        'moof_count': moof_count,
        'boxes': box_types[:16],
    }


def verify_downloaded_artifact(
    path: Path | str,
    *,
    declared_duration_ms: int | None = None,
    playlist_duration_ms: int | None = None,
    declared_sample_rate: int | None = None,
    variant_sample_rate: int | None = None,
    declared_file_size: int | None = None,
    expected_stream_bytes: int | None = None,
    chunks_info: dict | None = None,
    is_hls_stream: bool = True,
    duration_tolerance_ratio: float = 0.05,
    duration_tolerance_ms: int = 3000,
    size_tolerance_ratio: float = 0.25,
) -> dict:
    """Verify downloaded MP4/M4A duration, sample rate, size, and applicable chunk hashes."""
    actual = inspect_mp4_artifact(path)
    warnings: list[str] = []

    actual_bytes = int(actual.get('bytes') or 0)
    actual_duration_ms = actual.get('duration_ms')
    actual_sample_rate = actual.get('sample_rate')

    if actual_bytes <= 0:
        warnings.append('Artifact file is empty (0 bytes)')

    ref_duration_ms = declared_duration_ms if (declared_duration_ms and declared_duration_ms > 0) else playlist_duration_ms
    ref_duration_source = 'declared' if (declared_duration_ms and declared_duration_ms > 0) else ('playlist' if playlist_duration_ms else None)
    if ref_duration_ms and actual_duration_ms:
        tol_ms = max(int(duration_tolerance_ms), int(round(ref_duration_ms * float(duration_tolerance_ratio))))
        diff_ms = abs(actual_duration_ms - ref_duration_ms)
        if diff_ms > tol_ms:
            warnings.append(
                f'Artifact duration mismatch: actual {actual_duration_ms / 1000.0:.2f}s, '
                f'declared ({ref_duration_source}) {ref_duration_ms / 1000.0:.2f}s (delta {diff_ms / 1000.0:.2f}s > tolerance {tol_ms / 1000.0:.2f}s)'
            )

    expected_sr = variant_sample_rate if (variant_sample_rate and variant_sample_rate > 0) else declared_sample_rate
    if expected_sr and actual_sample_rate and actual_sample_rate != expected_sr:
        warnings.append(
            f'Artifact sample rate mismatch: actual {actual_sample_rate} Hz, declared {expected_sr} Hz'
        )

    # Size verification: for HLS fMP4 compare against ranged stream bytes (allowing protection strip & artwork remux);
    # for direct asset downloads compare against declared file-size.
    ref_size = expected_stream_bytes if (expected_stream_bytes and expected_stream_bytes > 0) else (None if is_hls_stream else declared_file_size)
    if ref_size and actual_bytes > 0:
        min_expected = int(round(ref_size * (1.0 - float(size_tolerance_ratio))))
        if actual_bytes < min_expected:
            warnings.append(
                f'Artifact size is significantly below declared stream size: actual {actual_bytes} B, expected floor {min_expected} B (reference {ref_size} B)'
            )

    chunks_report: dict = {'applicable': False, 'ok': True, 'checked_chunks': 0, 'reason': 'no chunks/hashes metadata'}
    if isinstance(chunks_info, dict) and chunks_info.get('hash_count'):
        if is_hls_stream:
            chunks_report = {
                'applicable': False,
                'ok': True,
                'checked_chunks': 0,
                'hash_count': int(chunks_info.get('hash_count') or 0),
                'chunk_size': int(chunks_info.get('chunk_size') or 0),
                'reason': 'HLS decrypted fMP4 stream differs from legacy single-file asset chunk hashes',
            }
        else:
            chunks_report = verify_chunk_hashes(
                path,
                int(chunks_info.get('chunk_size') or 0),
                chunks_info.get('hashes') or (),
            )
            if chunks_report.get('applicable') and not chunks_report.get('ok'):
                warnings.append(f'Artifact chunk hash mismatch: {chunks_report.get("reason")}')

    return {
        'ok': len(warnings) == 0,
        'warnings': warnings,
        'actual': {
            'bytes': actual_bytes,
            'duration_ms': actual_duration_ms,
            'sample_rate': actual_sample_rate,
            'codec': actual.get('codec'),
        },
        'declared': {
            'duration_ms': declared_duration_ms,
            'playlist_duration_ms': playlist_duration_ms,
            'sample_rate': expected_sr,
            'dispatch_sample_rate': declared_sample_rate,
            'expected_stream_bytes': expected_stream_bytes,
            'dispatch_asset_file_size': declared_file_size,
            'chunks': chunks_report,
        },
    }