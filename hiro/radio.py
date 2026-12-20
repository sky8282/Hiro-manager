"""Radio station classification, track queues, multi-endpoint FPS CKC, and VOD/live CMAF recording."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse

from . import ckc as ckc_mod
from . import m3u8 as playlist_mod
from . import spc as spc_mod
from .errors import CkcError, ConfigError, FpsError, LinkError, MediaError, PlaylistError
from .live import (
    AMP_API_HOST,
    BUNDLE_VERSION,
    CatalogTrack,
    DEFAULT_ARTWORK_FORMAT,
    DEFAULT_ARTWORK_SIZE,
    KeyMaterial,
    _parse_amp_track_entry,
    _supports_sign_kwargs,
    format_artwork_url,
    storefront_country_code,
)
from .log import format_bytes, get_logger, sanitize_url
from .media import TrackMetadata, find_path, iter_boxes, parse_tenc_entries, strip_protection
from .media_pipeline import (
    DEFAULT_CONCURRENCY,
    _check_output_target,
    _cleanup_part,
    _commit_part,
    _fetch_range_with_retry,
    _shift_segment_base_offsets,
    decrypt_segment,
    finalize_m4a_file,
    iter_segments_concurrent,
    mux_av_tracks,
    part_path_for,
    validate_concurrency,
)
from .urls import parse_link

_log = get_logger("radio")

RADIO_KEY_URI_PREFIX = "skd://linear/"
RADIO_FPS_URL = "https://linear.tv.apple.com/v1/radio/streaming-key-delivery"
RADIO_LICENSE_ALLOWED_PATHS: tuple[str, ...] = (
    "/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense",
    "/WebObjects/MZPlay.woa/web/radio/versions/1/license",
    "/v1/radio/streaming-key-delivery",
    "/v1/hls/streaming-key-delivery",
    "/v1/hls/anonymous/streaming-key-delivery",
    "/WebObjects/MZPlay.woa/wa/fpsRequest",
    "/WebObjects/MZPlayLocal.woa/wa/fpsRequest",
    "/WebObjects/MZPlay.woa/podcast/hls/license/streaming/start",
)
RADIO_CERT_ALLOWED_DOMAINS: tuple[str, ...] = (
    "apple.com",
    "mzstatic.com",
    "applemusic.com",
)
AMP_STATION_URL = AMP_API_HOST + "/v1/catalog/%(storefront)s/stations/%(station_id)s"
AMP_STATION_NEXT_TRACKS_URL = AMP_API_HOST + "/v1/me/stations/next-tracks/%(station_id)s"
AMP_PLAY_ASSETS_URL = AMP_API_HOST + "/v1/play/assets"
RADIO_KEY_SYSTEM = "com.apple.fps"
RADIO_DEFAULT_EVENT = "beats1"
# Server returns keyServerUrl + FPS certificate + CMAF playlist only for keyFormat=web;
# all transport headers and license requests still follow the Android native session path.
RADIO_PLAY_KEY_FORMAT = "web"
FPS_KEYFORMAT = "com.apple.streamingkeydelivery"
DEFAULT_RADIO_DURATION = 30.0
DEFAULT_RADIO_TRACK_LIMIT = 10
MAX_RADIO_TRACK_LIMIT = 100
RADIO_NEXT_TRACKS_BATCH_SIZE = 10
MAX_RADIO_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_RADIO_CERT_BYTES = 1024 * 1024

_TRACKS_STATION_KINDS = frozenset({"editorial", "artistseeded", "query", "user", "algorithmic"})


@dataclass(frozen=True)
class StationInfo:
    """Normalized catalog metadata and playback parameters for an Apple Music station."""

    station_id: str
    name: str
    storefront: str
    is_live: bool
    kind: str
    play_params: dict[str, Any]
    url: str = ""
    provider_name: str = ""
    artwork_url: str = ""
    supported_drms: tuple[str, ...] = ()
    streaming_radio_subtype: str = ""
    media_kind: str = ""
    duration_ms: int | None = None
    air_time_start: str = ""
    air_time_end: str = ""
    show_name: str = ""
    show_host: str = ""
    episode_number: int | None = None
    requires_subscription: bool | None = None

    @property
    def station_type(self) -> str:
        """Return normalized station category: ``'tracks'``, ``'live'``, ``'episode'``, or ``'stream'``."""
        return classify_station(self)[0]

    @property
    def is_video(self) -> bool:
        """Return ``True`` when this station represents a video broadcast or video episode."""
        return classify_station(self)[1]

    def to_track_metadata(
        self,
        *,
        artwork: bytes | None = None,
        artwork_mime: str = "",
    ) -> TrackMetadata:
        """Convert station metadata into a ``TrackMetadata`` tag payload."""
        stype = self.station_type
        if stype == "episode" or self.show_name:
            owner = self.show_name or self.provider_name or "Apple Music"
            release_date = self.air_time_start[:10] if len(self.air_time_start) >= 10 else ""
            year = release_date[:4] if len(release_date) >= 4 and release_date[:4].isdigit() else ""
            return TrackMetadata(
                title=self.name or self.station_id,
                artist=owner,
                album=owner,
                album_artist=owner,
                year=year,
                release_date=release_date,
                genre="Radio Episode" if stype == "episode" else "Radio",
                artwork=artwork,
                artwork_mime=artwork_mime,
            )
        default_artist = self.provider_name or ("Apple Music" if self.is_video else "Live Radio")
        return TrackMetadata(
            title=self.name or self.station_id,
            artist=default_artist,
            album=self.name or self.station_id,
            album_artist=default_artist,
            genre="Radio",
            artwork=artwork,
            artwork_mime=artwork_mime,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize station metadata into a JSON-friendly dictionary."""
        stype, video = classify_station(self)
        data: dict[str, Any] = {
            "station_id": self.station_id,
            "name": self.name,
            "storefront": self.storefront,
            "is_live": self.is_live,
            "kind": self.kind,
            "station_type": stype,
            "is_video": video,
            "url": self.url,
            "provider_name": self.provider_name,
            "supported_drms": list(self.supported_drms),
        }
        if self.streaming_radio_subtype:
            data["streaming_radio_subtype"] = self.streaming_radio_subtype
        if self.media_kind:
            data["media_kind"] = self.media_kind
        if self.duration_ms is not None:
            data["duration_ms"] = self.duration_ms
        if self.show_name:
            data["show_name"] = self.show_name
        if self.show_host:
            data["show_host"] = self.show_host
        if self.episode_number is not None:
            data["episode_number"] = self.episode_number
        if self.air_time_start:
            data["air_time_start"] = self.air_time_start
        if self.air_time_end:
            data["air_time_end"] = self.air_time_end
        if self.requires_subscription is not None:
            data["requires_subscription"] = self.requires_subscription
        return data


def classify_station(info: StationInfo) -> tuple[str, bool]:
    """Classify a station into ``(station_type, is_video)`` matching MusicKit semantics.

    ``station_type`` is one of:
    - ``'tracks'``: dynamic track-queue station (personal, editorial, artist-seeded, query)
    - ``'live'``: continuous linear broadcast stream (``isLive=True``)
    - ``'episode'``: on-demand radio show episode (``streamingRadioSubType='Episode'``)
    - ``'stream'``: generic stream station (determined as VOD vs live from playlist ``#EXT-X-ENDLIST``)
    """
    pp = info.play_params if isinstance(info.play_params, dict) else {}
    raw_media_type = pp.get("mediaType")
    is_video = info.media_kind.strip().lower() == "video" or (not isinstance(raw_media_type, bool) and raw_media_type == 1)
    fmt = str(pp.get("format") or "").strip().lower()
    if fmt == "tracks":
        return "tracks", False
    if info.is_live:
        return "live", is_video
    if info.streaming_radio_subtype.strip().lower() == "episode":
        return "episode", is_video
    if fmt == "stream":
        return "stream", is_video
    if info.kind.strip().lower() in _TRACKS_STATION_KINDS:
        return "tracks", False
    return "stream", is_video


@dataclass(frozen=True)
class RadioAsset:
    """Resolved radio playback asset containing HLS URL, optional licence server, and cert URL."""

    hls_url: str
    key_server_url: str
    cert_url: str
    raw: dict[str, Any]
    has_drm: bool = True
    key_server_query_parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RadioMediaSegment:
    """Single CMAF segment entry parsed from a radio HLS media playlist."""

    uri: str
    duration: float
    key: playlist_mod.KeyInfo | None
    map_uri: str = ""
    map_range: str = ""
    offset: int = -1
    length: int = -1
    media_sequence: int = 0
    program_date_time: str = ""
    discontinuity: bool = False

    @property
    def ranged(self) -> bool:
        """Return ``True`` if this segment declares an explicit byte range."""
        return self.offset >= 0 and self.length > 0


@dataclass(frozen=True)
class RadioMediaPlaylist:
    """Parsed radio HLS media playlist with timing and key-rotation metadata."""

    segments: tuple[RadioMediaSegment, ...]
    target_duration: float
    media_sequence: int
    endlist: bool = False
    playlist_type: str = ""

    @property
    def total_duration(self) -> float:
        """Return summed segment duration in seconds."""
        return sum(seg.duration for seg in self.segments)


@dataclass(frozen=True)
class ResolvedRadioStream:
    """Resolved HLS entry for a radio station (master variants or direct media playlist)."""

    hls_url: str
    media_url: str
    audio_url: str = ""
    is_video: bool = False
    is_dual_track: bool = False
    is_direct_media: bool = False
    selected_variant: playlist_mod.Variant | None = None
    selected_audio_rendition: playlist_mod.MediaRendition | None = None
    variants: tuple[playlist_mod.Variant, ...] = ()
    audio_renditions: tuple[playlist_mod.MediaRendition, ...] = ()
    subtitle_renditions: tuple[playlist_mod.MediaRendition, ...] = ()
    direct_playlist: RadioMediaPlaylist | None = None

    @property
    def describe(self) -> str:
        """Return a human-readable summary of the selected stream(s)."""
        if self.selected_variant is not None:
            desc = self.selected_variant.describe()
            if self.is_dual_track and self.selected_audio_rendition is not None:
                audio_label = self.selected_audio_rendition.group_id or self.selected_audio_rendition.name or "audio"
                return f"{desc} + {audio_label}"
            return desc
        return "direct-video" if self.is_video else "direct-audio"


def is_radio_key_uri(key_uri: str) -> bool:
    """Return ``True`` if ``key_uri`` uses the live-radio ``skd://linear/`` scheme."""
    return isinstance(key_uri, str) and key_uri.startswith(RADIO_KEY_URI_PREFIX)


def is_allowed_radio_key_server(
    url: str,
    *,
    allowed_key_servers: tuple[str, ...] | None = None,
) -> bool:
    """Validate that ``url`` is an allowed Apple HTTPS radio/HLS license endpoint."""
    if not isinstance(url, str) or not url.strip():
        return False
    candidate = url.strip()
    if allowed_key_servers is not None:
        return candidate in allowed_key_servers
    parsed = urlparse(candidate)
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower()
    if not (host == "apple.com" or host.endswith(".apple.com")):
        return False
    path = parsed.path or ""
    if ".." in path.split("/") or "%2e" in path.lower():
        return False
    return path in RADIO_LICENSE_ALLOWED_PATHS


def is_allowed_radio_cert_url(url: str) -> bool:
    """Validate that ``url`` is an allowed Apple HTTPS FPS certificate endpoint."""
    if not isinstance(url, str) or not url.strip():
        return False
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    return any(host == domain or host.endswith("." + domain) for domain in RADIO_CERT_ALLOWED_DOMAINS)


def radio_license_format(key_server_url: str) -> str:
    """Return the MusicKit license payload dialect (``'radio'``, ``'streaming'``, or ``'podcast'``)."""
    path = urlparse(str(key_server_url or "")).path
    if path.endswith("/podcast/hls/license/streaming/start"):
        return "podcast"
    if (
        path.endswith("/fpsRequest")
        or path.endswith("/v1/hls/streaming-key-delivery")
        or path.endswith("/v1/hls/anonymous/streaming-key-delivery")
    ):
        return "streaming"
    return "radio"


def normalize_station_id(raw: str) -> tuple[str, str | None]:
    """Normalize a station URL or identifier into ``(station_id, optional_storefront)``."""
    if not isinstance(raw, str) or not raw.strip():
        raise LinkError("station identifier must not be empty")
    text = raw.strip()
    if "://" in text:
        link = parse_link(text)
        if link.kind != "station":
            raise LinkError(
                "expected a station link or station id (e.g. ra.978194965)",
                kind=link.kind,
                id=link.resource_id,
            )
        return link.resource_id, link.storefront
    if text.isdigit():
        return f"ra.{text}", None
    if text.startswith("ra.") and len(text) > 3:
        suffix = text[3:]
        if all(ch.isalnum() or ch in "._-" for ch in suffix):
            return text, None
    raise LinkError("invalid radio station identifier", station=text)


def validate_radio_duration(duration: float) -> float:
    """Validate that a radio recording duration in seconds is finite and positive."""
    if isinstance(duration, bool) or not isinstance(duration, (int, float)):
        raise ConfigError("duration must be a positive number of seconds", duration=duration)
    val = float(duration)
    if val <= 0 or val != val or val == float("inf"):
        raise ConfigError("duration must be greater than zero", duration=duration)
    return val


def validate_radio_track_limit(limit: int) -> int:
    """Validate the number of tracks to fetch from a tracks-based radio station."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ConfigError("track limit must be a positive integer", limit=limit)
    if limit < 1 or limit > MAX_RADIO_TRACK_LIMIT:
        raise ConfigError(
            f"track limit must be between 1 and {MAX_RADIO_TRACK_LIMIT}",
            limit=limit,
            min=1,
            max=MAX_RADIO_TRACK_LIMIT,
        )
    return limit


def build_android_amp_headers(
    api_token: str,
    media_user_token: str,
    *,
    user_agent: str = BUNDLE_VERSION,
) -> dict[str, str]:
    """Build Android-native AMP API request headers without browser Origin/Referer headers."""
    if not isinstance(api_token, str) or not api_token.strip():
        raise FpsError("Android AMP apiToken is required for radio requests")
    if not isinstance(media_user_token, str) or not media_user_token.strip():
        raise FpsError("Android Media-User-Token is required for radio requests")
    return {
        "Authorization": "Bearer " + api_token.strip(),
        "Media-User-Token": media_user_token.strip(),
        "User-Agent": (user_agent or BUNDLE_VERSION).strip(),
        "Accept": "application/json",
    }


def _decode_json_body(body: bytes, *, stage_label: str) -> dict[str, Any]:
    if len(body) > MAX_RADIO_RESPONSE_BYTES:
        raise FpsError(
            f"{stage_label} response exceeded size limit",
            bytes=len(body),
            limit=MAX_RADIO_RESPONSE_BYTES,
        )
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise FpsError(f"{stage_label} returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise FpsError(f"{stage_label} returned unexpected JSON root")
    return parsed


def _extract_radio_show_info(entry: dict[str, Any]) -> tuple[str, str]:
    rels = entry.get("relationships")
    if not isinstance(rels, dict):
        return "", ""
    show_rel = rels.get("radio-show")
    if not isinstance(show_rel, dict):
        return "", ""
    data = show_rel.get("data")
    if not isinstance(data, list):
        return "", ""
    for item in data:
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes")
        if not isinstance(attrs, dict):
            continue
        show_name = str(attrs.get("name") or attrs.get("shortName") or "").strip()
        show_host = str(attrs.get("showHostName") or "").strip()
        if show_name or show_host:
            return show_name, show_host
    return "", ""


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def fetch_station_info(
    http,
    station_id: str,
    storefront: str,
    api_token: str,
    media_user_token: str,
    *,
    user_agent: str = BUNDLE_VERSION,
    artwork_size: int = DEFAULT_ARTWORK_SIZE,
    artwork_format: str = DEFAULT_ARTWORK_FORMAT,
) -> StationInfo:
    """Fetch station metadata, ``playParams``, and optional ``radio-show`` info from AMP catalog."""
    normalized_id, _ = normalize_station_id(station_id)
    sf = storefront_country_code(storefront)
    base_url = AMP_STATION_URL % {"storefront": sf, "station_id": normalized_id}
    url = f"{base_url}?include=radio-show"
    headers = build_android_amp_headers(api_token, media_user_token, user_agent=user_agent)
    response = http(url, b"", headers, "GET")
    if response.status != 200:
        raise PlaylistError(
            f"radio station lookup HTTP {response.status}",
            station_id=normalized_id,
            status=response.status,
        )
    doc = _decode_json_body(response.body, stage_label="radio station")
    data = doc.get("data")
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise PlaylistError("radio station response contained no data", station_id=normalized_id)
    entry = data[0]
    attrs = entry.get("attributes")
    if not isinstance(attrs, dict):
        raise PlaylistError("radio station response missing attributes", station_id=normalized_id)
    play_params = attrs.get("playParams")
    if not isinstance(play_params, dict) or not play_params:
        raise PlaylistError("radio station response missing playParams", station_id=normalized_id)
    raw_art = attrs.get("artwork")
    artwork_obj: dict[str, Any] = raw_art if isinstance(raw_art, dict) else {}
    raw_art_url = str(artwork_obj.get("url") or "")
    art_w = int(artwork_obj.get("width") or 0) if isinstance(artwork_obj.get("width"), int) else 0
    art_h = int(artwork_obj.get("height") or 0) if isinstance(artwork_obj.get("height"), int) else 0
    resolved_art = format_artwork_url(
        raw_art_url,
        size=artwork_size,
        max_width=art_w,
        max_height=art_h,
        artwork_format=artwork_format,
    ) if raw_art_url else ""
    raw_drms = attrs.get("supportedDrms")
    drms = tuple(str(x) for x in raw_drms if isinstance(x, str)) if isinstance(raw_drms, list) else ()
    raw_air = attrs.get("airTime")
    air_obj: dict[str, Any] = raw_air if isinstance(raw_air, dict) else {}
    show_name, show_host = _extract_radio_show_info(entry)
    return StationInfo(
        station_id=str(entry.get("id") or normalized_id),
        name=str(attrs.get("name") or ""),
        storefront=sf,
        is_live=bool(attrs.get("isLive", False)),
        kind=str(attrs.get("kind") or ""),
        play_params=dict(play_params),
        url=str(attrs.get("url") or ""),
        provider_name=str(attrs.get("stationProviderName") or ""),
        artwork_url=resolved_art,
        supported_drms=drms,
        streaming_radio_subtype=str(attrs.get("streamingRadioSubType") or ""),
        media_kind=str(attrs.get("mediaKind") or ""),
        duration_ms=_positive_int(attrs.get("durationInMillis")),
        air_time_start=str(air_obj.get("start") or ""),
        air_time_end=str(air_obj.get("end") or ""),
        show_name=show_name,
        show_host=show_host,
        episode_number=_positive_int(attrs.get("episodeNumber")),
        requires_subscription=attrs.get("requiresSubscription") if isinstance(attrs.get("requiresSubscription"), bool) else None,
    )


def fetch_station_next_tracks(
    http,
    station_id: str,
    api_token: str,
    media_user_token: str,
    *,
    limit: int = DEFAULT_RADIO_TRACK_LIMIT,
    user_agent: str = BUNDLE_VERSION,
    max_requests: int | None = None,
) -> tuple[CatalogTrack, ...]:
    """Fetch upcoming tracks from a ``format=tracks`` station via ``POST /v1/me/stations/next-tracks``."""
    normalized_id, _ = normalize_station_id(station_id)
    target_count = validate_radio_track_limit(limit)
    headers = build_android_amp_headers(api_token, media_user_token, user_agent=user_agent)
    headers["Content-Type"] = "application/json"

    collected: list[CatalogTrack] = []
    seen_ids: set[str] = set()
    req_limit = max_requests if max_requests is not None else max(3, (target_count // RADIO_NEXT_TRACKS_BATCH_SIZE) + 3)
    empty_rounds = 0

    for _ in range(req_limit):
        if len(collected) >= target_count:
            break
        remaining = target_count - len(collected)
        batch_size = min(RADIO_NEXT_TRACKS_BATCH_SIZE, max(1, remaining))
        url = f"{AMP_STATION_NEXT_TRACKS_URL % {'station_id': normalized_id}}?limit={batch_size}"
        response = http(url, b"", headers, "POST")
        if response.status != 200:
            raise PlaylistError(
                f"radio next-tracks HTTP {response.status}",
                station_id=normalized_id,
                status=response.status,
            )
        doc = _decode_json_body(response.body, stage_label="radio next-tracks")
        raw_items = doc.get("data")
        if not isinstance(raw_items, list) or not raw_items:
            break
        added = 0
        for entry in raw_items:
            track = _parse_amp_track_entry(entry)
            if track is None or track.adam_id in seen_ids:
                continue
            seen_ids.add(track.adam_id)
            collected.append(track)
            added += 1
            if len(collected) >= target_count:
                break
        if added == 0:
            empty_rounds += 1
            if empty_rounds >= 2:
                break
        else:
            empty_rounds = 0

    if not collected:
        raise PlaylistError("radio next-tracks returned no playable tracks", station_id=normalized_id)
    return tuple(collected)


def _encode_play_params(play_params: dict[str, Any], *, key_format: str) -> str:
    items: list[tuple[str, str]] = []
    for key, value in play_params.items():
        if value is None:
            continue
        if isinstance(value, bool):
            items.append((str(key), "true" if value else "false"))
        else:
            items.append((str(key), str(value)))
    if key_format:
        items = [(k, v) for k, v in items if k != "keyFormat"]
        items.append(("keyFormat", key_format))
    return urlencode(items)


def _extract_fps_cert_url(asset: dict[str, Any]) -> str:
    preferred = asset.get("fairPlayKeyCertificateUrl")
    if isinstance(preferred, str) and preferred.strip():
        return preferred.strip()
    for key, value in asset.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        low = key.lower()
        if "cert" in low and ("fairplay" in low or "fps" in low or "skd" in low or low in {"certurl", "certificateurl", "keycertificateurl"}):
            if is_allowed_radio_cert_url(value):
                return value.strip()
    return ""


def fetch_radio_play_asset(
    http,
    play_params: dict[str, Any],
    api_token: str,
    media_user_token: str,
    *,
    user_agent: str = BUNDLE_VERSION,
    key_format: str = RADIO_PLAY_KEY_FORMAT,
    allowed_key_servers: tuple[str, ...] | None = None,
) -> RadioAsset:
    """Resolve radio CMAF/HLS URL, validated Apple license server URL, and certificate URL."""
    qs = _encode_play_params(play_params, key_format=key_format)
    url = f"{AMP_PLAY_ASSETS_URL}?{qs}"
    headers = build_android_amp_headers(api_token, media_user_token, user_agent=user_agent)
    response = http(url, b"", headers, "GET")
    if response.status != 200:
        raise PlaylistError(
            f"radio play/assets HTTP {response.status}",
            status=response.status,
        )
    doc = _decode_json_body(response.body, stage_label="radio play/assets")
    results = doc.get("results")
    assets = results.get("assets") if isinstance(results, dict) else doc.get("assets")
    if not isinstance(assets, list) or not assets or not isinstance(assets[0], dict):
        raise PlaylistError("radio play/assets returned no playable assets")
    asset = assets[0]
    hls_url = str(asset.get("url") or asset.get("hlsUrl") or "").strip()
    key_server_url = str(asset.get("keyServerUrl") or "").strip()
    cert_url = _extract_fps_cert_url(asset)
    raw_qp = asset.get("keyServerQueryParameters")
    query_params = dict(raw_qp) if isinstance(raw_qp, dict) else {}

    if not hls_url.startswith("https://"):
        raise PlaylistError("radio play/assets returned no valid HLS URL")

    has_drm_hint = play_params.get("hasDrm") if isinstance(play_params, dict) else None
    if key_server_url:
        if not is_allowed_radio_key_server(key_server_url, allowed_key_servers=allowed_key_servers):
            raise FpsError(
                "unsupported radio licence service",
                key_server_url=key_server_url,
            )
        if not is_allowed_radio_cert_url(cert_url):
            raise FpsError("radio play/assets returned no valid FPS certificate URL", cert_url=cert_url or "-")
        has_drm = True
    elif has_drm_hint is False:
        has_drm = False
        cert_url = ""
    else:
        raise FpsError(
            "unsupported radio licence service",
            key_server_url="-",
        )

    return RadioAsset(
        hls_url=hls_url,
        key_server_url=key_server_url,
        cert_url=cert_url,
        raw=dict(asset),
        has_drm=has_drm,
        key_server_query_parameters=query_params,
    )


def fetch_radio_certificate(
    http,
    cert_url: str,
    *,
    user_agent: str = BUNDLE_VERSION,
) -> bytes:
    """Download and validate the radio FPS DER certificate from ``cert_url``."""
    if not is_allowed_radio_cert_url(cert_url):
        raise FpsError("radio FPS certificate URL must be an allowed https endpoint")
    headers = {"User-Agent": (user_agent or BUNDLE_VERSION).strip(), "Accept": "*/*"}
    response = http(cert_url, b"", headers, "GET")
    if response.status != 200:
        raise FpsError(f"radio FPS certificate HTTP {response.status}", status=response.status)
    body = bytes(response.body or b"")
    if not body:
        raise FpsError("radio FPS certificate response was empty")
    if len(body) > MAX_RADIO_CERT_BYTES:
        raise FpsError("radio FPS certificate exceeded size limit", bytes=len(body))
    if body[0] != 0x30:
        raise FpsError("radio FPS certificate is not a valid DER payload")
    return body


def build_radio_fps_payload(
    spc_bytes: bytes,
    key_uri: str,
    *,
    event: str = RADIO_DEFAULT_EVENT,
    key_system: str = RADIO_KEY_SYSTEM,
) -> bytes:
    """Build the JSON request payload for the live-radio ``streaming-key-delivery`` endpoint."""
    if not is_radio_key_uri(key_uri):
        raise FpsError("radio FPS key URI must start with skd://linear/", key_uri=sanitize_url(key_uri))
    if not spc_bytes:
        raise FpsError("SPC payload must not be empty")
    payload = {
        "challenge": base64.b64encode(bytes(spc_bytes)).decode("ascii"),
        "uri": key_uri,
        "key-system": key_system,
        "event": event,
    }
    return json.dumps(payload).encode("utf-8")


def build_radio_license_payload(
    spc_bytes: bytes,
    key_uri: str,
    *,
    key_server_url: str = RADIO_FPS_URL,
    event: str = RADIO_DEFAULT_EVENT,
    key_system: str = RADIO_KEY_SYSTEM,
    station_id: str = "",
    query_parameters: dict[str, Any] | None = None,
) -> bytes:
    """Build the JSON request payload matching the target Apple license server dialect."""
    if not spc_bytes:
        raise FpsError("SPC payload must not be empty")
    if not isinstance(key_uri, str) or not key_uri.startswith("skd://"):
        raise FpsError("radio FPS key URI must start with skd://", key_uri=sanitize_url(str(key_uri)))
    fmt = radio_license_format(key_server_url)
    path = urlparse(str(key_server_url or "")).path
    challenge = base64.b64encode(bytes(spc_bytes)).decode("ascii")

    if fmt == "streaming":
        entry: dict[str, Any] = {
            "lease-action": "start",
            "id": 1,
            "challenge": challenge,
            "uri": key_uri,
            "key-system": key_system,
        }
        if isinstance(query_parameters, dict):
            for k, v in query_parameters.items():
                if k not in entry and v is not None:
                    entry[str(k)] = v
        payload: dict[str, Any] = {
            "streaming-request": {
                "version": 1,
                "streaming-keys": [entry],
            }
        }
        return json.dumps(payload).encode("utf-8")

    if fmt == "podcast":
        payload = {
            "version": 1,
            "license-requests": [
                {
                    "id": 1,
                    "adam-id": station_id,
                    "challenge": challenge,
                    "uri": key_uri,
                    "key-system": key_system,
                }
            ],
        }
        return json.dumps(payload).encode("utf-8")

    if path.endswith("/v1/radio/streaming-key-delivery"):
        return build_radio_fps_payload(spc_bytes, key_uri, event=event, key_system=key_system)

    payload = {
        "challenge": challenge,
        "uri": key_uri,
        "key-system": key_system,
        "isLibrary": False,
        "user-initiated": True,
    }
    if station_id:
        payload["adamId"] = station_id
    return json.dumps(payload).encode("utf-8")


def _extract_radio_license_ckc(reply: dict[str, Any], fmt: str) -> bytes:
    entry: Any = reply
    if fmt == "streaming":
        sr = reply.get("streaming-response")
        keys = sr.get("streaming-keys") if isinstance(sr, dict) else None
        entry = keys[0] if isinstance(keys, list) and keys and isinstance(keys[0], dict) else None
    elif fmt == "podcast":
        resps = reply.get("license-responses")
        entry = resps[0] if isinstance(resps, list) and resps and isinstance(resps[0], dict) else None

    if not isinstance(entry, dict):
        raise FpsError("radio streaming-key-delivery returned no license entry", keys=sorted(reply.keys()))

    status_val = entry.get("status")
    if isinstance(status_val, bool) or status_val not in (0, None):
        failure_type = entry.get("failureType")
        raw_dialog = entry.get("dialog")
        dialog: dict[str, Any] = raw_dialog if isinstance(raw_dialog, dict) else {}
        message = str(entry.get("customerMessage") or dialog.get("message") or "").strip()
        err_parts = [f"status={status_val}"]
        if entry.get("errorCode") is not None:
            err_parts.append(f"code={entry.get('errorCode')}")
        if failure_type not in (None, ""):
            err_parts.append(f"failureType={failure_type}")
        detail = f"radio streaming-key-delivery rejected the SPC ({', '.join(err_parts)})"
        if message:
            detail = f"{detail}: {message}"
        raise FpsError(
            detail,
            status=status_val,
            code=entry.get("errorCode"),
            failure_type=failure_type,
            customer_message=message or None,
        )
    encoded = entry.get("license") or entry.get("ckc")
    if not isinstance(encoded, str) or not encoded.strip():
        raise FpsError("radio streaming-key-delivery returned no license CKC", keys=sorted(entry.keys()))
    try:
        return base64.b64decode(encoded.strip(), validate=True)
    except Exception as exc:
        raise FpsError("radio streaming-key-delivery returned invalid base64 CKC") from exc


def request_radio_ckc(
    store_client,
    session,
    key_uri: str,
    cert_der: bytes,
    *,
    key_server_url: str = RADIO_FPS_URL,
    event: str = RADIO_DEFAULT_EVENT,
    ckc: bytes | str | None = None,
    spc_seed: int | None = None,
    allowed_key_servers: tuple[str, ...] | None = None,
    station_id: str = "",
    key_server_query_parameters: dict[str, Any] | None = None,
) -> KeyMaterial:
    """Acquire and unwrap a radio FPS content key using Android-native store session headers."""
    if not is_allowed_radio_key_server(key_server_url, allowed_key_servers=allowed_key_servers):
        raise FpsError("unsupported radio licence service", key_server_url=key_server_url)
    fmt = radio_license_format(key_server_url)
    path = urlparse(str(key_server_url or "")).path
    if path.endswith("/v1/radio/streaming-key-delivery"):
        if not is_radio_key_uri(key_uri):
            raise FpsError("radio FPS key URI must start with skd://linear/", key_uri=sanitize_url(key_uri))
    elif not isinstance(key_uri, str) or not key_uri.startswith("skd://"):
        raise FpsError("radio FPS key URI must start with skd://", key_uri=sanitize_url(str(key_uri)))

    artifact = spc_mod.build_spc(cert_der, key_uri, 0, seed=spc_seed)
    materials = artifact.materials
    if ckc is not None:
        blob = base64.b64decode(ckc, validate=True) if isinstance(ckc, str) else bytes(ckc)
    else:
        body = build_radio_license_payload(
            artifact.data,
            key_uri,
            key_server_url=key_server_url,
            event=event,
            station_id=station_id,
            query_parameters=key_server_query_parameters,
        )
        req_headers = {"Content-Type": "application/json", "Accept": "*/*"}
        if _supports_sign_kwargs(store_client):
            response = store_client.request(session, key_server_url, body, "POST", req_headers, sign=False)
        else:
            response = store_client.request(session, key_server_url, body, "POST", req_headers)
        if response.status != 200:
            raise FpsError(f"radio streaming-key-delivery HTTP {response.status}", status=response.status)
        reply = _decode_json_body(response.body, stage_label="radio streaming-key-delivery")
        blob = _extract_radio_license_ckc(reply, fmt)
    message = ckc_mod.parse_ckc(blob)
    try:
        unwrapped = ckc_mod.unwrap_ckc(
            message,
            r1=materials.r1,
            anti_replay_seed=materials.anti_replay_seed,
            sk=materials.sk,
        )
    except CkcError as unwrap_error:
        # Video key URIs (c0/c1) carry an ExtendedCK block rather than the v1
        # EncryptedCK slab; leave audio/non-extended CkcErrors untouched.
        try:
            slabs = ckc_mod.decrypt_ckc_slabs(
                message,
                r1=materials.r1,
                anti_replay_seed=materials.anti_replay_seed,
            )
            meta = ckc_mod.inspect_ckc_slabs(slabs)
        except CkcError:
            raise unwrap_error from None
        ext = meta.extended_ck
        if ext is None:
            raise unwrap_error
        extended_payload = ckc_mod.decrypt_extended_blob_payload(ext, materials.sk)
        return KeyMaterial(
            key=b"",
            iv=ext.content_iv,
            key_uri=key_uri,
            ckc_bytes=blob,
            extended=True,
            extended_payload=extended_payload,
        )
    return KeyMaterial(key=unwrapped.key, iv=unwrapped.iv, key_uri=key_uri, ckc_bytes=blob)


def parse_hex_iv(iv_text: str) -> bytes | None:
    """Parse an HLS ``IV=0x...`` hexadecimal string into a 16-byte IV, or return ``None``."""
    if not isinstance(iv_text, str) or not iv_text.strip():
        return None
    raw = iv_text.strip()
    if raw.lower().startswith("0x"):
        raw = raw[2:]
    if not raw or len(raw) > 32:
        return None
    try:
        padded = raw.zfill(32)
        return bytes.fromhex(padded)
    except ValueError:
        return None


def _is_fps_key_info(info: playlist_mod.KeyInfo) -> bool:
    return (
        info.keyformat.lower() == FPS_KEYFORMAT
        or info.uri.startswith("skd://")
    )


def _is_master_playlist_text(text: str) -> bool:
    for raw in text.splitlines():
        if raw.strip().startswith("#EXT-X-STREAM-INF:"):
            return True
    return False


def is_geoblocked_radio_url(url: str) -> bool:
    """Return ``True`` when an Apple event CDN playlist URL points to a ``/nogeo/`` unavailable slate."""
    if not isinstance(url, str) or not url:
        return False
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    return host.endswith(".applemusic.com") and "/nogeo/" in path


def resolve_radio_playlist(
    http,
    hls_url: str,
    *,
    quality: str = "auto",
    video_quality: str = "best",
    prefer_video: bool = False,
    headers: dict[str, str] | None = None,
) -> ResolvedRadioStream:
    """Fetch ``hls_url`` and resolve either master variants (audio/video/dual-track) or a direct media playlist."""
    req_headers = dict(headers or {})
    if "Accept" not in req_headers:
        req_headers["Accept"] = "*/*"
    resp = http(hls_url, b"", req_headers, "GET")
    if resp.status != 200:
        raise PlaylistError(f"radio master playlist HTTP {resp.status}", status=resp.status)
    text = resp.body.decode("utf-8", errors="replace")

    if not _is_master_playlist_text(text):
        direct = parse_radio_media_playlist(text, hls_url)
        if is_geoblocked_radio_url(hls_url):
            _log.warning(
                "radio: CDN returned a /nogeo/ unavailable placeholder stream for your current IP; "
                "route traffic through a supported region (e.g. --proxy) to access the actual performance/replay"
            )
        return ResolvedRadioStream(
            hls_url=hls_url,
            media_url=hls_url,
            is_video=bool(prefer_video),
            is_dual_track=False,
            is_direct_media=True,
            direct_playlist=direct,
        )

    master = playlist_mod.parse_master(text)
    if not master.variants:
        raise PlaylistError("radio master playlist contained no variants")
    video_variants = [v for v in master.variants if v.is_video]
    audio_variants = [v for v in master.variants if not v.is_video]
    if video_variants and (prefer_video or not audio_variants):
        tier_map = {"hdmv": "1080p", "sdmv": "sd"}
        mapped_vq = tier_map.get((video_quality or "best").strip().lower(), video_quality or "best")
        chosen_video = master.select_video(mapped_vq) or master.select_video("best")
        if chosen_video is None:
            chosen_video = max(video_variants, key=lambda v: (v.height, v.bandwidth))
        audio_rend = master.select_audio_for(chosen_video)
        media_url = urljoin(hls_url, chosen_video.uri)
        audio_url = urljoin(hls_url, audio_rend.uri) if (audio_rend is not None and audio_rend.uri) else ""
        if is_geoblocked_radio_url(media_url):
            _log.warning(
                "radio: CDN returned a /nogeo/ unavailable placeholder stream for your current IP; "
                "route traffic through a supported region (e.g. --proxy) to access the actual performance/replay"
            )
        return ResolvedRadioStream(
            hls_url=hls_url,
            media_url=media_url,
            audio_url=audio_url,
            is_video=True,
            is_dual_track=bool(audio_url),
            is_direct_media=False,
            selected_variant=chosen_video,
            selected_audio_rendition=audio_rend if audio_url else None,
            variants=master.variants,
            audio_renditions=master.audio_renditions(),
            subtitle_renditions=master.subtitle_renditions(chosen_video.subtitles) if chosen_video.subtitles else master.subtitle_renditions(),
        )

    audio_master = (
        playlist_mod.MasterPlaylist(variants=tuple(audio_variants), media=master.media)
        if (video_variants and audio_variants)
        else master
    )
    chosen = audio_master.by_quality(quality)
    if chosen is None:
        pool_variants = audio_variants or list(master.variants)
        chosen = audio_master.by_quality("auto") or max(pool_variants, key=lambda v: v.bandwidth)
        _log.info(
            "radio: requested quality {} unavailable on station; selected {} ({} kbps)",
            quality,
            chosen.audio or chosen.codecs,
            int(chosen.bandwidth // 1000),
        )
    else:
        _log.info(
            "radio: master selected {} ({}, {} kbps)",
            quality,
            chosen.audio or chosen.codecs,
            int(chosen.bandwidth // 1000),
        )
    return ResolvedRadioStream(
        hls_url=hls_url,
        media_url=urljoin(hls_url, chosen.uri),
        is_video=False,
        is_dual_track=False,
        is_direct_media=False,
        selected_variant=chosen,
        variants=master.variants,
        audio_renditions=master.audio_renditions(),
        subtitle_renditions=master.subtitle_renditions(chosen.subtitles) if chosen.subtitles else master.subtitle_renditions(),
    )


def parse_radio_media_playlist(text: str, base_url: str) -> RadioMediaPlaylist:
    """Parse a radio CMAF media playlist with multi-DRM key filtering and segment timing."""
    segments: list[RadioMediaSegment] = []
    target_duration = 10.0
    media_sequence = 0
    endlist = False
    playlist_type = ""
    current_key: playlist_mod.KeyInfo | None = None
    key_group_locked_fps = False
    map_uri = ""
    map_range = ""
    pending_duration = 0.0
    pending_range: tuple[int, int] | None = None
    pending_pdt = ""
    pending_discontinuity = False

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#EXT-X-TARGETDURATION:"):
            try:
                target_duration = max(1.0, float(line.split(":", 1)[1].strip()))
            except ValueError:
                pass
            continue
        if line.startswith("#EXT-X-MEDIA-SEQUENCE:"):
            try:
                media_sequence = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
            continue
        if line.startswith("#EXT-X-PLAYLIST-TYPE:"):
            playlist_type = line.split(":", 1)[1].strip().upper()
            continue
        if line == "#EXT-X-ENDLIST":
            endlist = True
            continue
        if line == "#EXT-X-DISCONTINUITY":
            pending_discontinuity = True
            continue
        if line.startswith("#EXT-X-PROGRAM-DATE-TIME:"):
            pending_pdt = line.split(":", 1)[1].strip()
            continue
        if line.startswith("#EXTINF:"):
            raw_dur = line.split(":", 1)[1].split(",", 1)[0].strip()
            try:
                pending_duration = max(0.0, float(raw_dur))
            except ValueError:
                pending_duration = 0.0
            continue
        if line.startswith("#EXT-X-KEY:"):
            attrs = playlist_mod._attrs(line, "#EXT-X-KEY")
            method = attrs.get("METHOD", "NONE")
            if method == "NONE":
                current_key = None
                key_group_locked_fps = False
            else:
                candidate = playlist_mod.KeyInfo(
                    method=method,
                    uri=attrs.get("URI", ""),
                    iv=attrs.get("IV", ""),
                    keyformat=attrs.get("KEYFORMAT", ""),
                )
                if _is_fps_key_info(candidate):
                    current_key = candidate
                    key_group_locked_fps = True
                elif not key_group_locked_fps:
                    current_key = candidate
            continue
        if line.startswith("#EXT-X-MAP:"):
            attrs = playlist_mod._attrs(line, "#EXT-X-MAP")
            raw_map = attrs.get("URI", "")
            map_uri = urljoin(base_url, raw_map) if raw_map else ""
            map_range = attrs.get("BYTERANGE", "")
            continue
        if line.startswith("#EXT-X-BYTERANGE:"):
            pending_range = playlist_mod.parse_range(line.split(":", 1)[1])
            continue
        if line.startswith("#"):
            continue
        offset, length = pending_range if pending_range else (-1, -1)
        seg_seq = media_sequence + len(segments)
        segments.append(
            RadioMediaSegment(
                uri=urljoin(base_url, line),
                duration=pending_duration if pending_duration > 0 else target_duration,
                key=current_key,
                map_uri=map_uri,
                map_range=map_range,
                offset=offset,
                length=length,
                media_sequence=seg_seq,
                program_date_time=pending_pdt,
                discontinuity=pending_discontinuity,
            )
        )
        pending_range = None
        pending_duration = 0.0
        pending_pdt = ""
        pending_discontinuity = False
        key_group_locked_fps = False

    if not segments:
        raise PlaylistError("radio media playlist has no segments")
    return RadioMediaPlaylist(
        segments=tuple(segments),
        target_duration=target_duration,
        media_sequence=media_sequence,
        endlist=endlist,
        playlist_type=playlist_type,
    )


def rebase_fragment_timestamps(
    segment: bytes,
    base_decode_time: int | None,
) -> tuple[bytes, int | None]:
    """Subtract ``base_decode_time`` from ``tfdt`` and ``sidx`` timestamps in one fMP4 segment."""
    buf = bytearray(segment)
    resolved_base = base_decode_time

    for top in iter_boxes(segment):
        if top.type == "moof":
            moof_slice = segment[top.start:top.end]
            for tfdt_start, tfdt_end in find_path(moof_slice, ["moof", "traf", "tfdt"]):
                abs_payload = top.start + tfdt_start
                if tfdt_end - tfdt_start < 8:
                    continue
                version = buf[abs_payload]
                if version == 1 and tfdt_end - tfdt_start >= 12:
                    orig = int.from_bytes(buf[abs_payload + 4:abs_payload + 12], "big")
                    if resolved_base is None:
                        resolved_base = orig
                    rebased = max(0, orig - resolved_base)
                    buf[abs_payload + 4:abs_payload + 12] = rebased.to_bytes(8, "big")
                elif version == 0 and tfdt_end - tfdt_start >= 8:
                    orig = int.from_bytes(buf[abs_payload + 4:abs_payload + 8], "big")
                    if resolved_base is None:
                        resolved_base = orig
                    rebased = max(0, orig - resolved_base)
                    buf[abs_payload + 4:abs_payload + 8] = rebased.to_bytes(4, "big")

    if resolved_base is not None:
        for top in iter_boxes(segment):
            if top.type == "sidx":
                payload_len = top.end - top.payload_start
                if payload_len < 16:
                    continue
                version = buf[top.payload_start]
                ept_off = top.payload_start + 12
                if version == 1 and payload_len >= 20:
                    orig = int.from_bytes(buf[ept_off:ept_off + 8], "big")
                    rebased = max(0, orig - resolved_base)
                    buf[ept_off:ept_off + 8] = rebased.to_bytes(8, "big")
                elif version == 0 and payload_len >= 16:
                    orig = int.from_bytes(buf[ept_off:ept_off + 4], "big")
                    rebased = max(0, orig - resolved_base)
                    buf[ept_off:ept_off + 4] = rebased.to_bytes(4, "big")

    return bytes(buf), resolved_base


def _select_vod_prefix(
    segments: tuple[RadioMediaSegment, ...],
    duration_cap: float,
) -> list[RadioMediaSegment]:
    """Select the shortest leading segment prefix whose cumulative duration covers ``duration_cap``."""
    selected: list[RadioMediaSegment] = []
    acc = 0.0
    for seg in segments:
        selected.append(seg)
        acc += seg.duration
        if acc >= duration_cap:
            break
    return selected


def _align_vod_prefix_to_target(
    segments: tuple[RadioMediaSegment, ...],
    *,
    min_duration: float,
    target_duration: float,
) -> list[RadioMediaSegment]:
    """Select a leading prefix >= ``min_duration`` whose total duration is closest to ``target_duration``."""
    selected = _select_vod_prefix(segments, min_duration)
    if not selected:
        return selected
    acc = sum(seg.duration for seg in selected)
    best_len = len(selected)
    best_diff = abs(acc - target_duration)
    for idx in range(len(selected), len(segments)):
        acc += segments[idx].duration
        diff = abs(acc - target_duration)
        if diff < best_diff:
            best_diff = diff
            best_len = idx + 1
        elif acc >= target_duration:
            break
    return list(segments[:best_len])


def _align_dual_vod_playlists(
    video_pl: RadioMediaPlaylist,
    audio_pl: RadioMediaPlaylist,
    duration_cap: float,
) -> tuple[RadioMediaPlaylist, RadioMediaPlaylist]:
    """Pre-slice dual-track VOD playlists to closely aligned durations when ``duration_cap`` is set."""
    v_init = _select_vod_prefix(video_pl.segments, duration_cap)
    a_init = _select_vod_prefix(audio_pl.segments, duration_cap)
    target = max(
        sum(seg.duration for seg in v_init),
        sum(seg.duration for seg in a_init),
    )
    v_aligned = _align_vod_prefix_to_target(
        video_pl.segments, min_duration=duration_cap, target_duration=target
    )
    a_aligned = _align_vod_prefix_to_target(
        audio_pl.segments, min_duration=duration_cap, target_duration=target
    )
    return (
        RadioMediaPlaylist(
            segments=tuple(v_aligned),
            target_duration=video_pl.target_duration,
            media_sequence=video_pl.media_sequence,
            endlist=True,
            playlist_type=video_pl.playlist_type,
        ),
        RadioMediaPlaylist(
            segments=tuple(a_aligned),
            target_duration=audio_pl.target_duration,
            media_sequence=audio_pl.media_sequence,
            endlist=True,
            playlist_type=audio_pl.playlist_type,
        ),
    )


def _segment_dedup_key(seg: RadioMediaSegment) -> tuple[str, int, int]:
    return (seg.uri, seg.offset, seg.length)


def _parse_pdt_timestamp(raw: str) -> float | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def _align_dual_live_playlists(
    video_pl: RadioMediaPlaylist,
    audio_pl: RadioMediaPlaylist,
) -> tuple[RadioMediaPlaylist, RadioMediaPlaylist]:
    """Align initial live-edge starting segments across video/audio playlists using PROGRAM-DATE-TIME when present."""
    v_pdts = [(idx, ts) for idx, seg in enumerate(video_pl.segments) if (ts := _parse_pdt_timestamp(seg.program_date_time)) is not None]
    a_pdts = [(idx, ts) for idx, seg in enumerate(audio_pl.segments) if (ts := _parse_pdt_timestamp(seg.program_date_time)) is not None]
    if not v_pdts or not a_pdts:
        return video_pl, audio_pl
    tolerance = max(video_pl.target_duration, audio_pl.target_duration, 10.0)
    best_pair: tuple[int, float, int, float] | None = None
    best_score: tuple[bool, float, float] | None = None
    for v_idx, v_ts in v_pdts:
        for a_idx, a_ts in a_pdts:
            diff = abs(v_ts - a_ts)
            if diff > tolerance:
                continue
            score = (diff > 0.5, round(diff, 3), -min(v_ts, a_ts))
            if best_score is None or score < best_score:
                best_score = score
                best_pair = (v_idx, v_ts, a_idx, a_ts)
    if best_pair is None:
        return video_pl, audio_pl
    v_idx, v_ts, a_idx, a_ts = best_pair
    _log.debug(
        "radio: aligned dual-track live start via PROGRAM-DATE-TIME (video_idx={}, audio_idx={}, delta={:.3f}s)",
        v_idx,
        a_idx,
        abs(v_ts - a_ts),
    )
    return (
        RadioMediaPlaylist(
            segments=video_pl.segments[: v_idx + 1],
            target_duration=video_pl.target_duration,
            media_sequence=video_pl.media_sequence,
            endlist=video_pl.endlist,
            playlist_type=video_pl.playlist_type,
        ),
        RadioMediaPlaylist(
            segments=audio_pl.segments[: a_idx + 1],
            target_duration=audio_pl.target_duration,
            media_sequence=audio_pl.media_sequence,
            endlist=audio_pl.endlist,
            playlist_type=audio_pl.playlist_type,
        ),
    )


SUBTITLES_MODES = ("off", "embed", "sidecar")
DEFAULT_SUBTITLES_MODE = "sidecar"
_MPEGTS_CLOCK = 90000
_MPEGTS_MOD = 1 << 33
_MPEGTS_HALF = _MPEGTS_MOD // 2
_VTT_TS_RE = re.compile(r"^(?:(\d{2,}):)?(\d{2}):(\d{2})\.(\d{3})$")
_VTT_CUE_RE = re.compile(
    r"^((?:\d{2,}:)?\d{2}:\d{2}\.\d{3})\s*-->\s*((?:\d{2,}:)?\d{2}:\d{2}\.\d{3})(.*)$"
)


def validate_subtitles_mode(mode: str | None) -> str:
    """Validate and normalize a --subtitles mode (``off``/``embed``/``sidecar``)."""
    if mode is None:
        return DEFAULT_SUBTITLES_MODE
    normalized = str(mode).strip().lower()
    if normalized not in SUBTITLES_MODES:
        raise ConfigError(
            f"invalid --subtitles {mode!r}; valid choices: off, embed, sidecar",
            subtitles=mode,
            valid=list(SUBTITLES_MODES),
        )
    return normalized


def _extract_init_timescale(raw_init: bytes) -> int | None:
    """Return the first track ``mdhd`` timescale from a CMAF init segment, or ``None``."""
    for top in iter_boxes(raw_init):
        if top.type != "moov":
            continue
        moov_slice = raw_init[top.start:top.end]
        for start, end in find_path(moov_slice, ["moov", "trak", "mdia", "mdhd"]):
            payload = moov_slice[start:end]
            if len(payload) < 16:
                continue
            version = payload[0]
            if version == 1 and len(payload) >= 24:
                ts = int.from_bytes(payload[20:24], "big")
                return ts if ts > 0 else None
            if version == 0:
                ts = int.from_bytes(payload[12:16], "big")
                return ts if ts > 0 else None
    return None


def _media_base_pts_90k(base_decode_time: int | None, media_timescale: int | None) -> int | None:
    """Convert an fMP4 ``base_decode_time`` into a 33-bit 90 kHz MPEG-TS clock value."""
    if base_decode_time is None or not media_timescale or media_timescale <= 0:
        return None
    return ((int(base_decode_time) * _MPEGTS_CLOCK + media_timescale // 2) // media_timescale) % _MPEGTS_MOD


def _parse_vtt_timestamp_ms(token: str) -> int | None:
    m = _VTT_TS_RE.match(token.strip())
    if m is None:
        return None
    hours = int(m.group(1) or 0)
    minutes = int(m.group(2))
    seconds = int(m.group(3))
    millis = int(m.group(4))
    return ((hours * 60 + minutes) * 60 + seconds) * 1000 + millis


def _format_vtt_timestamp_ms(ms: int) -> str:
    if ms < 0:
        ms = 0
    total_s, rem_ms = divmod(ms, 1000)
    total_m, sec = divmod(total_s, 60)
    hours, minutes = divmod(total_m, 60)
    return f"{hours:02d}:{minutes:02d}:{sec:02d}.{rem_ms:03d}"


def _parse_x_timestamp_map(line: str) -> tuple[int, int] | None:
    """Parse an RFC 8216 ``X-TIMESTAMP-MAP`` line into ``(local_ms, mpegts)``."""
    if "=" not in line:
        return None
    raw_value = line.split("=", 1)[1].strip()
    local_ms: int | None = None
    mpegts: int | None = None
    for part in raw_value.split(","):
        item = part.strip()
        if ":" not in item:
            continue
        key, val = item.split(":", 1)
        upper = key.strip().upper()
        val = val.strip()
        if upper == "LOCAL":
            local_ms = _parse_vtt_timestamp_ms(val)
        elif upper == "MPEGTS":
            try:
                mpegts = int(val)
            except ValueError:
                return None
    if local_ms is None or mpegts is None:
        return None
    return local_ms, mpegts


def _rebase_vtt_ms(
    cue_ms: int,
    ts_map: tuple[int, int] | None,
    media_base_pts_90k: int | None,
) -> int:
    if ts_map is None or media_base_pts_90k is None:
        return cue_ms
    local_ms, mpegts = ts_map
    cue_pts_90k = (mpegts + (cue_ms - local_ms) * 90) % _MPEGTS_MOD
    delta_ticks = (cue_pts_90k - media_base_pts_90k) % _MPEGTS_MOD
    if delta_ticks >= _MPEGTS_HALF:
        delta_ticks -= _MPEGTS_MOD
    return int(round(delta_ticks / 90.0))


def _is_vtt_block_start(lines: list[str], idx: int) -> bool:
    stripped = lines[idx].strip()
    if not stripped:
        return False
    if _VTT_CUE_RE.match(stripped) is not None:
        return True
    if stripped.startswith(("STYLE", "REGION", "NOTE")):
        return True
    if idx + 1 < len(lines) and _VTT_CUE_RE.match(lines[idx + 1].strip()) is not None:
        return True
    return False


def merge_webvtt_segments(
    segment_texts,
    *,
    media_base_pts_90k: int | None = None,
    max_duration: float | None = None,
) -> str:
    """Merge HLS WebVTT segment bodies into one deduplicated WebVTT document.

    When ``media_base_pts_90k`` is supplied, each segment's ``X-TIMESTAMP-MAP``
    header (RFC 8216 Section 3.5) is applied to align cue timestamps to the
    zero-rebased output media timeline. Duplicate cues repeated across adjacent
    HLS segment boundaries are collapsed, and cues are ordered monotonically.
    """
    max_ms = int(round(max_duration * 1000)) if (max_duration is not None and max_duration > 0) else None
    header_blocks: list[str] = []
    seen_headers: set[str] = set()
    cues: list[tuple[int, int, str, str, str]] = []
    seen_cues: set[tuple[int, int, str, str]] = set()

    for text in segment_texts:
        if not isinstance(text, str):
            text = bytes(text).decode("utf-8", errors="replace")
        if text.startswith("\ufeff"):
            text = text[1:]
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        index = 0
        ts_map: tuple[int, int] | None = None
        while index < len(lines):
            stripped = lines[index].strip()
            if stripped == "":
                index += 1
                break
            if stripped.startswith("X-TIMESTAMP-MAP"):
                parsed_map = _parse_x_timestamp_map(stripped)
                if parsed_map is not None:
                    ts_map = parsed_map
                index += 1
                continue
            if stripped == "WEBVTT" or stripped.startswith(("WEBVTT ", "WEBVTT\t", "Kind:", "Language:")):
                index += 1
                continue
            break

        while index < len(lines):
            stripped = lines[index].strip()
            if not stripped:
                index += 1
                continue
            if stripped.startswith("NOTE"):
                index += 1
                while index < len(lines) and lines[index].strip():
                    index += 1
                continue
            if stripped.startswith(("STYLE", "REGION")):
                start_idx = index
                index += 1
                while index < len(lines) and lines[index].strip():
                    index += 1
                block = "\n".join(lines[start_idx:index]).strip()
                if block and block not in seen_headers:
                    seen_headers.add(block)
                    header_blocks.append(block)
                continue

            cue_id = ""
            m = _VTT_CUE_RE.match(stripped)
            if m is None and index + 1 < len(lines):
                next_match = _VTT_CUE_RE.match(lines[index + 1].strip())
                if next_match is not None:
                    cue_id = stripped
                    index += 1
                    m = next_match
            if m is None:
                index += 1
                continue

            raw_start = _parse_vtt_timestamp_ms(m.group(1))
            raw_end = _parse_vtt_timestamp_ms(m.group(2))
            settings = m.group(3).strip()
            index += 1

            # Apple's CEA-608 WebVTT packager occasionally inserts one blank line
            # between a cue timing line and its payload text; recover that payload
            # when the following non-empty line is not a new cue/header block.
            if (
                index < len(lines)
                and not lines[index].strip()
                and index + 1 < len(lines)
                and lines[index + 1].strip()
                and not _is_vtt_block_start(lines, index + 1)
            ):
                index += 1

            payload_lines: list[str] = []
            while index < len(lines) and lines[index].strip():
                payload_lines.append(lines[index].rstrip())
                index += 1
            payload = "\n".join(payload_lines).strip("\n")

            if raw_start is None or raw_end is None:
                continue
            start_ms = _rebase_vtt_ms(raw_start, ts_map, media_base_pts_90k)
            end_ms = _rebase_vtt_ms(raw_end, ts_map, media_base_pts_90k)
            if end_ms <= 0:
                continue
            if start_ms < 0:
                start_ms = 0
            if max_ms is not None:
                if start_ms >= max_ms:
                    continue
                if end_ms > max_ms:
                    end_ms = max_ms
            if end_ms <= start_ms:
                continue

            dedup_key = (start_ms, end_ms, settings, payload)
            if dedup_key in seen_cues:
                continue
            seen_cues.add(dedup_key)
            cues.append((start_ms, end_ms, settings, cue_id, payload))

    cues.sort(key=lambda item: (item[0], item[1]))
    blocks: list[str] = list(header_blocks)
    for start_ms, end_ms, settings, cue_id, payload in cues:
        timing = f"{_format_vtt_timestamp_ms(start_ms)} --> {_format_vtt_timestamp_ms(end_ms)}"
        if settings:
            timing = f"{timing} {settings}"
        parts = []
        if cue_id:
            parts.append(cue_id)
        parts.append(timing)
        if payload:
            parts.append(payload)
        blocks.append("\n".join(parts))

    body = "\n\n".join(blocks)
    return "WEBVTT\n\n" + body + ("\n" if body else "")


def _subtitle_output_path(target, language: str, index: int, total: int):
    base = Path(target)
    stem_path = base.with_suffix("") if base.suffix else base
    suffix = (f".{language}" if language else f".{index}") if total > 1 else ""
    return stem_path.with_name(f"{stem_path.name}{suffix}.vtt")


def download_radio_subtitles(
    http,
    subtitle_tracks,
    target,
    *,
    headers: dict[str, str] | None = None,
    overwrite: bool = False,
    mode: str = DEFAULT_SUBTITLES_MODE,
    key_fetcher=None,
    decrypt_fn=None,
    media_base_pts_90k: int | None = None,
    base_decode_time: int | None = None,
    media_timescale: int | None = None,
    max_duration: float | None = None,
    concurrency: int = DEFAULT_CONCURRENCY,
) -> list[dict[str, Any]]:
    """Download radio subtitle renditions and write sidecar ``.vtt`` files.

    Plaintext WebVTT segments (the store default) are fetched and merged with
    ``X-TIMESTAMP-MAP`` alignment and boundary cue deduplication. Encrypted/fMP4
    segments reuse the CKC key plus cbcs decrypt pipeline through the injectable
    ``key_fetcher``/``decrypt_fn`` hooks.
    """
    requested = validate_subtitles_mode(mode)
    if requested == "off" or not subtitle_tracks:
        return []
    # Pure-Python mux.py has no mov_text subtitle support, so embed falls back to sidecar.
    effective = "sidecar"
    workers = validate_concurrency(concurrency)
    resolved_base_pts = (
        media_base_pts_90k
        if media_base_pts_90k is not None
        else _media_base_pts_90k(base_decode_time, media_timescale)
    )
    request_headers = dict(headers or {})
    if "Accept" not in request_headers:
        request_headers["Accept"] = "*/*"
    tracks = list(subtitle_tracks)
    total = len(tracks)
    results: list[dict[str, Any]] = []
    for position, track in enumerate(tracks, 1):
        url = str(track.get("url") or track.get("uri") or "")
        language = str(track.get("language") or "").strip()
        entry: dict[str, Any] = {
            "language": language,
            "name": str(track.get("name") or ""),
            "default": bool(track.get("default")),
            "forced": bool(track.get("forced")),
            "requested_mode": requested,
            "mode": effective,
            "embed_fallback": requested == "embed",
        }
        try:
            response = http(url, b"", request_headers, "GET")
            if response.status != 200:
                raise PlaylistError(f"subtitle media playlist HTTP {response.status}", status=response.status)
            playlist = parse_radio_media_playlist(response.body.decode("utf-8", errors="replace"), url)
            if playlist.endlist and max_duration is not None and max_duration > 0:
                # Include one target_duration of slack because VTT segment cuts can
                # lead or lag video segment boundaries by several seconds.
                selected_segs = _select_vod_prefix(
                    playlist.segments,
                    max_duration + playlist.target_duration,
                )
            else:
                selected_segs = list(playlist.segments)

            # Pre-resolve init segments and FPS keys on the main thread before parallel fetches.
            init_cache: dict[str, tuple[bytes, dict[int, dict[str, Any]]]] = {}
            key_materials: dict[str, Any] = {}
            for seg in selected_segs:
                if seg.key is not None and seg.key.uri:
                    if seg.key.uri not in key_materials:
                        key_materials[seg.key.uri] = key_fetcher(seg.key) if key_fetcher is not None else None
                    if decrypt_fn is None and seg.map_uri:
                        cache_key = f"{seg.map_uri}|{seg.map_range}"
                        if cache_key not in init_cache:
                            map_range = playlist_mod.parse_range(seg.map_range) if seg.map_range else None
                            raw_init = _fetch_range_with_retry(http, seg.map_uri, request_headers, map_range, label="subtitle-init")
                            init_cache[cache_key] = (raw_init, parse_tenc_entries(raw_init))

            def _fetch_sub_seg(_idx: int, seg: RadioMediaSegment) -> bytes:
                byte_range = (seg.offset, seg.length) if seg.ranged else None
                return _fetch_range_with_retry(http, seg.uri, request_headers, byte_range, label="subtitle")

            if workers > 1 and len(selected_segs) > 1:
                raw_segments = iter_segments_concurrent(selected_segs, _fetch_sub_seg, concurrency=workers)
            else:
                raw_segments = (_fetch_sub_seg(idx, seg) for idx, seg in enumerate(selected_segs))

            segment_texts: list[str] = []
            for seg, raw in zip(selected_segs, raw_segments):
                if seg.key is not None and seg.key.uri:
                    material = key_materials.get(seg.key.uri)
                    if decrypt_fn is not None:
                        raw = decrypt_fn(seg, raw, material)
                    else:
                        if material is None:
                            raise MediaError("encrypted subtitle segment requires an FPS key", uri=sanitize_url(seg.uri))
                        tencs: dict[int, dict[str, Any]] = {}
                        if seg.map_uri:
                            cache_key = f"{seg.map_uri}|{seg.map_range}"
                            tencs = init_cache[cache_key][1]
                        seg_iv = parse_hex_iv(seg.key.iv) or material.iv
                        raw = decrypt_segment(raw, material.key, tencs, seg_iv)
                segment_texts.append(raw.decode("utf-8", errors="replace"))
            merged = merge_webvtt_segments(
                segment_texts,
                media_base_pts_90k=resolved_base_pts,
                max_duration=max_duration,
            )
            out_path = _subtitle_output_path(target, language, position, total)
            if out_path.exists() and not overwrite:
                raise MediaError("subtitle sidecar already exists", path=str(out_path))
            out_path.write_text(merged, encoding="utf-8")
            entry.update({
                "output": str(out_path),
                "bytes": out_path.stat().st_size,
                "segments": len(selected_segs),
                "cues": merged.count("-->"),
            })
        except Exception as exc:  # noqa: BLE001 - a missing subtitle must not sink the AV output
            entry["error_type"] = type(exc).__name__
            entry["error"] = str(exc)
        results.append(entry)
    return results


def record_radio_stream(    http,
    store_client,
    session,
    media_playlist_url: str,
    cert_der: bytes | None,
    out_path: str | Path,
    *,
    duration: float | None = None,
    key_server_url: str = RADIO_FPS_URL,
    event: str = RADIO_DEFAULT_EVENT,
    headers: dict[str, str] | None = None,
    overwrite: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    rebase_timestamps: bool = True,
    sleep_fn=time.sleep,
    max_polls: int | None = None,
    max_idle_polls: int = 12,
    concurrency: int = DEFAULT_CONCURRENCY,
    station_id: str = "",
    key_server_query_parameters: dict[str, Any] | None = None,
    allowed_key_servers: tuple[str, ...] | None = None,
    initial_playlist: RadioMediaPlaylist | None = None,
    shared_key_cache: dict[str, KeyMaterial] | None = None,
    shared_key_lock: AbstractContextManager[Any] | None = None,
    track_label: str = "",
    pre_sliced: bool = False,
) -> dict[str, Any]:
    """Download a VOD radio episode in full or record a live-radio CMAF HLS stream to ``out_path``.

    When ``duration`` is ``None``:
    - VOD playlists (``#EXT-X-ENDLIST``) download all segments completely (concurrently).
    - Live playlists (without ``#EXT-X-ENDLIST``) default to ``DEFAULT_RADIO_DURATION`` (30s).
    When ``duration`` is explicitly set, both VOD and live streams stop once that duration is reached.
    """
    duration_cap = validate_radio_duration(duration) if duration is not None else None
    workers = validate_concurrency(concurrency)
    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)

    media_headers = dict(headers or {})
    if "Accept" not in media_headers:
        media_headers["Accept"] = "*/*"

    seen_segments: set[tuple[str, int, int]] = set()
    key_cache: dict[str, KeyMaterial] = shared_key_cache if shared_key_cache is not None else {}
    used_key_uris: list[str] = []
    init_cache: dict[str, tuple[bytes, dict[int, dict[str, Any]]]] = {}
    key_rotations = 0
    segments_recorded = 0
    recorded_duration = 0.0
    written_bytes = 0
    polls = 0
    idle_polls = 0
    base_decode_time: int | None = None
    media_timescale: int | None = None
    init_written = False
    init_delta = 0
    is_vod = False
    target_duration_req: float | None = duration_cap
    log_prefix = f"radio[{track_label}]" if track_label else "radio"

    def _get_init(map_uri: str, map_range: str, *, sample_seg_uri: str = "") -> tuple[bytes, dict[int, dict[str, Any]]]:
        cache_key = f"{map_uri}|{map_range}"
        if cache_key in init_cache:
            return init_cache[cache_key]
        if not map_uri:
            seg_path = urlparse(sample_seg_uri).path.lower() if sample_seg_uri else ""
            if seg_path.endswith(".ts"):
                raise MediaError(
                    "legacy MPEG-TS (.ts) radio streams without CMAF EXT-X-MAP init segments are not supported",
                    uri=sanitize_url(sample_seg_uri),
                )
            raise MediaError("radio CMAF stream requires an EXT-X-MAP init segment")
        br = playlist_mod.parse_range(map_range) if map_range else None
        raw_init = _fetch_range_with_retry(http, map_uri, media_headers, br, label="radio-init")
        tencs = parse_tenc_entries(raw_init)
        init_cache[cache_key] = (raw_init, tencs)
        return raw_init, tencs

    def _get_key(key_info: playlist_mod.KeyInfo) -> KeyMaterial:
        nonlocal key_rotations
        if not key_server_url:
            raise FpsError("radio stream declares encrypted segments without a key server URL")
        if cert_der is None:
            raise FpsError("radio FPS certificate is required for encrypted segments")
        lock_ctx = shared_key_lock if shared_key_lock is not None else nullcontext()
        with lock_ctx:
            cached = key_cache.get(key_info.uri)
            if cached is not None:
                if key_info.uri not in used_key_uris:
                    used_key_uris.append(key_info.uri)
                return cached
            material = request_radio_ckc(
                store_client,
                session,
                key_info.uri,
                cert_der,
                key_server_url=key_server_url,
                event=event,
                allowed_key_servers=allowed_key_servers,
                station_id=station_id,
                key_server_query_parameters=key_server_query_parameters,
            )
            key_cache[key_info.uri] = material
        if key_info.uri not in used_key_uris:
            if used_key_uris:
                key_rotations += 1
                _log.info("{}: key rotation #{} acquired new content key", log_prefix, key_rotations)
            else:
                _log.info("{}: acquired initial FPS content key via Android native session", log_prefix)
            used_key_uris.append(key_info.uri)
        return material

    def _fetch_playlist() -> RadioMediaPlaylist:
        resp = http(media_playlist_url, b"", media_headers, "GET")
        if resp.status != 200:
            raise PlaylistError(
                f"radio media playlist HTTP {resp.status}",
                status=resp.status,
            )
        return parse_radio_media_playlist(
            resp.body.decode("utf-8", errors="replace"),
            media_playlist_url,
        )

    def _write_segment(handle, seg: RadioMediaSegment, raw_seg: bytes, raw_init: bytes, tencs: dict[int, dict[str, Any]]) -> None:
        nonlocal init_written, init_delta, written_bytes, segments_recorded, recorded_duration, base_decode_time, media_timescale
        if not init_written:
            media_timescale = _extract_init_timescale(raw_init)
            plain_init = strip_protection(raw_init) if tencs else raw_init
            init_delta = len(plain_init) - len(raw_init)
            handle.write(plain_init)
            handle.flush()
            written_bytes += len(plain_init)
            init_written = True

        if seg.key is not None and seg.key.uri:
            if not tencs or not any(entry.get("is_protected") for entry in tencs.values()):
                raise MediaError("radio init segment does not declare protected samples")
            key_mat = _get_key(seg.key)
            seg_iv = parse_hex_iv(seg.key.iv) or key_mat.iv
            plain_seg = decrypt_segment(raw_seg, key_mat.key, tencs, seg_iv)
        else:
            plain_seg = raw_seg

        if init_delta != 0:
            plain_seg = _shift_segment_base_offsets(plain_seg, init_delta)

        if rebase_timestamps:
            plain_seg, base_decode_time = rebase_fragment_timestamps(plain_seg, base_decode_time)

        handle.write(plain_seg)
        handle.flush()
        written_bytes += len(plain_seg)
        segments_recorded += 1
        recorded_duration += seg.duration

    try:
        with part.open("wb") as handle:
            polls = 1
            first_playlist = initial_playlist if initial_playlist is not None else _fetch_playlist()

            if first_playlist.endlist:
                is_vod = True
                if duration_cap is None or pre_sliced:
                    selected = list(first_playlist.segments)
                else:
                    selected = _select_vod_prefix(first_playlist.segments, duration_cap)
                total_planned = sum(seg.duration for seg in selected)
                _log.info(
                    "{}: VOD playlist ({} segments, {:.1f}s{}; concurrency={})",
                    log_prefix,
                    len(selected),
                    total_planned,
                    f", capped at {duration_cap:.1f}s" if duration_cap is not None else ", full episode",
                    workers,
                )

                # Pre-resolve init segments and FPS keys on the main thread before parallel fetches.
                for seg in selected:
                    _get_init(seg.map_uri, seg.map_range, sample_seg_uri=seg.uri)
                    if seg.key is not None and seg.key.uri:
                        _get_key(seg.key)

                def _fetch_vod_seg(idx: int, seg: RadioMediaSegment) -> bytes:
                    byte_range = (seg.offset, seg.length) if seg.ranged else None
                    return _fetch_range_with_retry(
                        http,
                        seg.uri,
                        media_headers,
                        byte_range,
                        label=f"radio-seg-{idx + 1}",
                    )

                total_segs = len(selected)
                dl_start = time.monotonic()
                last_log_t = dl_start
                for idx, (seg, raw_seg) in enumerate(
                    zip(selected, iter_segments_concurrent(selected, _fetch_vod_seg, concurrency=workers)),
                    1,
                ):
                    seen_segments.add(_segment_dedup_key(seg))
                    raw_init, tencs = _get_init(seg.map_uri, seg.map_range)
                    _write_segment(handle, seg, raw_seg, raw_init, tencs)
                    now = time.monotonic()
                    if idx == 1 or idx == total_segs or (now - last_log_t) >= 2.0:
                        last_log_t = now
                        pct = int(round(idx * 100.0 / total_segs))
                        elapsed = max(0.001, now - dl_start)
                        speed = format_bytes(int(written_bytes / elapsed)) + "/s"
                        _log.info(
                            "{}: segments {}/{} ({}%, {:.1f}s / {:.1f}s, {}, {}, {} key(s))",
                            log_prefix,
                            idx,
                            total_segs,
                            pct,
                            recorded_duration,
                            total_planned,
                            format_bytes(written_bytes),
                            speed,
                            len(used_key_uris),
                        )
            else:
                is_vod = False
                if duration_cap is None:
                    live_target = DEFAULT_RADIO_DURATION
                    _log.info(
                        "{}: live stream; recording {:.1f}s (pass --duration <sec> to change)",
                        log_prefix,
                        live_target,
                    )
                else:
                    live_target = duration_cap
                target_duration_req = live_target
                poll_limit = max_polls if max_polls is not None else max(20, int(live_target / 2.0) + 20)

                playlist = first_playlist
                while recorded_duration < live_target:
                    if polls == 1:
                        # Start at the live edge (most recent published segment) and follow new segments.
                        batch = [playlist.segments[-1]]
                        for older in playlist.segments[:-1]:
                            seen_segments.add(_segment_dedup_key(older))
                    else:
                        batch = [seg for seg in playlist.segments if _segment_dedup_key(seg) not in seen_segments]

                    if not batch:
                        idle_polls += 1
                        if playlist.endlist or idle_polls >= max_idle_polls or polls >= poll_limit:
                            break
                        sleep_fn(max(1.0, min(playlist.target_duration / 2.0, 4.0)))
                        polls += 1
                        playlist = _fetch_playlist()
                        continue
                    idle_polls = 0

                    for seg in batch:
                        seen_segments.add(_segment_dedup_key(seg))
                        raw_init, tencs = _get_init(seg.map_uri, seg.map_range, sample_seg_uri=seg.uri)
                        byte_range = (seg.offset, seg.length) if seg.ranged else None
                        raw_seg = _fetch_range_with_retry(
                            http,
                            seg.uri,
                            media_headers,
                            byte_range,
                            label=f"radio-seg-{segments_recorded + 1}",
                        )
                        _write_segment(handle, seg, raw_seg, raw_init, tencs)
                        _log.info(
                            "{}: segment {} ({:.1f}s / {:.1f}s, {}, {} key(s))",
                            log_prefix,
                            segments_recorded,
                            recorded_duration,
                            live_target,
                            format_bytes(written_bytes),
                            len(used_key_uris),
                        )
                        if recorded_duration >= live_target:
                            break

                    if recorded_duration >= live_target or playlist.endlist or polls >= poll_limit:
                        break
                    sleep_fn(max(1.0, min(playlist.target_duration / 2.0, 4.0)))
                    polls += 1
                    playlist = _fetch_playlist()

            if segments_recorded == 0:
                raise PlaylistError("radio recording captured zero media segments")
            handle.flush()
            os.fsync(handle.fileno())

        if faststart or (metadata is not None and not metadata.is_empty()):
            finalize_m4a_file(part, metadata=metadata, faststart=faststart)
        _commit_part(part, target, overwrite=overwrite)
    except BaseException:
        _cleanup_part(part)
        raise

    final_size = target.stat().st_size
    return {
        "output": str(target),
        "bytes": final_size,
        "is_vod": is_vod,
        "duration_requested": target_duration_req,
        "duration_recorded": round(recorded_duration, 3),
        "segments_recorded": segments_recorded,
        "key_uris": list(used_key_uris),
        "key_rotations": key_rotations,
        "polls": polls,
        "base_decode_time": base_decode_time,
        "media_timescale": media_timescale,
    }


def record_radio_dual_stream(
    http,
    store_client,
    session,
    video_playlist_url: str,
    audio_playlist_url: str,
    cert_der: bytes | None,
    out_path: str | Path,
    *,
    duration: float | None = None,
    key_server_url: str = RADIO_FPS_URL,
    event: str = RADIO_DEFAULT_EVENT,
    headers: dict[str, str] | None = None,
    overwrite: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    rebase_timestamps: bool = True,
    sleep_fn=time.sleep,
    concurrency: int = DEFAULT_CONCURRENCY,
    station_id: str = "",
    key_server_query_parameters: dict[str, Any] | None = None,
    allowed_key_servers: tuple[str, ...] | None = None,
    ffmpeg_bin: str = "ffmpeg",
    muxer: str = "python",
    subtitle_tracks: list[dict[str, Any]] | None = None,
    subtitles: str = DEFAULT_SUBTITLES_MODE,
) -> dict[str, Any]:
    """Record/download separate radio video and audio HLS tracks and mux them into one MP4.

    For live dual-track streams, initial live-edge segments are aligned via ``EXT-X-PROGRAM-DATE-TIME``
    when available on both playlists; streams without PDT start from each track's live edge and may
    exhibit a fixed A/V offset up to one segment duration."""
    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)
    target.parent.mkdir(parents=True, exist_ok=True)
    media_headers = dict(headers or {})
    if "Accept" not in media_headers:
        media_headers["Accept"] = "*/*"

    def _peek(url: str) -> RadioMediaPlaylist:
        resp = http(url, b"", media_headers, "GET")
        if resp.status != 200:
            raise PlaylistError(f"radio media playlist HTTP {resp.status}", status=resp.status)
        return parse_radio_media_playlist(resp.body.decode("utf-8", errors="replace"), url)

    video_pl = _peek(video_playlist_url)
    audio_pl = _peek(audio_playlist_url)
    both_vod = video_pl.endlist and audio_pl.endlist

    with tempfile.TemporaryDirectory(prefix="hiro_radio_av_", dir=str(target.parent)) as tmp_dir:
        tmp_root = Path(tmp_dir)
        video_tmp = tmp_root / "video.mp4"
        audio_tmp = tmp_root / "audio.m4a"
        common = {
            "duration": duration,
            "key_server_url": key_server_url,
            "event": event,
            "headers": media_headers,
            "overwrite": True,
            "metadata": None,
            "faststart": False,
            "rebase_timestamps": rebase_timestamps,
            "sleep_fn": sleep_fn,
            "concurrency": concurrency,
            "station_id": station_id,
            "key_server_query_parameters": key_server_query_parameters,
            "allowed_key_servers": allowed_key_servers,
        }
        shared_keys: dict[str, KeyMaterial] = {}
        shared_key_lock = threading.Lock()
        if both_vod:
            duration_cap = validate_radio_duration(duration) if duration is not None else None
            if duration_cap is not None:
                v_pl_use, a_pl_use = _align_dual_vod_playlists(video_pl, audio_pl, duration_cap)
            else:
                v_pl_use, a_pl_use = video_pl, audio_pl
            video_rec = record_radio_stream(
                http, store_client, session, video_playlist_url, cert_der, video_tmp,
                initial_playlist=v_pl_use, shared_key_cache=shared_keys, shared_key_lock=shared_key_lock, track_label="video",
                pre_sliced=(duration_cap is not None), **common,
            )
            audio_rec = record_radio_stream(
                http, store_client, session, audio_playlist_url, cert_der, audio_tmp,
                initial_playlist=a_pl_use, shared_key_cache=shared_keys, shared_key_lock=shared_key_lock, track_label="audio",
                pre_sliced=(duration_cap is not None), **common,
            )
        else:
            v_live_pl, a_live_pl = _align_dual_live_playlists(video_pl, audio_pl)
            # Record both live tracks concurrently with a shared lock-guarded CKC cache.
            with ThreadPoolExecutor(max_workers=2, thread_name_prefix="hiro-radio-av") as pool:
                vf = pool.submit(
                    record_radio_stream,
                    http, store_client, session, video_playlist_url, cert_der, video_tmp,
                    initial_playlist=v_live_pl, shared_key_cache=shared_keys, shared_key_lock=shared_key_lock, track_label="video", **common,
                )
                af = pool.submit(
                    record_radio_stream,
                    http, store_client, session, audio_playlist_url, cert_der, audio_tmp,
                    initial_playlist=a_live_pl, shared_key_cache=shared_keys, shared_key_lock=shared_key_lock, track_label="audio", **common,
                )
                video_rec = vf.result()
                audio_rec = af.result()

        has_metadata = metadata is not None and not metadata.is_empty()
        if has_metadata:
            muxed_tmp = tmp_root / "muxed.mp4"
            mux_av_tracks(
                video_tmp,
                audio_tmp,
                muxed_tmp,
                overwrite=True,
                faststart=False,
                muxer=muxer,
                ffmpeg_bin=ffmpeg_bin,
            )
            finalize_m4a_file(muxed_tmp, metadata=metadata, faststart=faststart)
            _commit_part(muxed_tmp, target, overwrite=overwrite)
        else:
            mux_av_tracks(
                video_tmp,
                audio_tmp,
                target,
                overwrite=overwrite,
                faststart=faststart,
                muxer=muxer,
                ffmpeg_bin=ffmpeg_bin,
            )

    recorded_total = max(float(video_rec["duration_recorded"]), float(audio_rec["duration_recorded"]))
    sub_base_pts_90k = _media_base_pts_90k(
        video_rec.get("base_decode_time"),
        video_rec.get("media_timescale"),
    )
    if sub_base_pts_90k is None:
        sub_base_pts_90k = _media_base_pts_90k(
            audio_rec.get("base_decode_time"),
            audio_rec.get("media_timescale"),
        )
    sub_max_duration = recorded_total if (duration is not None or not both_vod) else None

    subtitle_results = download_radio_subtitles(
        http,
        subtitle_tracks or [],
        target,
        headers=media_headers,
        overwrite=overwrite,
        mode=subtitles,
        media_base_pts_90k=sub_base_pts_90k,
        max_duration=sub_max_duration,
        concurrency=concurrency,
    )

    merged_keys: list[str] = []
    for uri in list(video_rec["key_uris"]) + list(audio_rec["key_uris"]):
        if uri not in merged_keys:
            merged_keys.append(uri)

    return {
        "output": str(target),
        "bytes": target.stat().st_size,
        "is_vod": bool(video_rec["is_vod"] and audio_rec["is_vod"]),
        "dual_track": True,
        "duration_requested": video_rec["duration_requested"],
        "duration_recorded": round(recorded_total, 3),
        "segments_recorded": int(video_rec["segments_recorded"]) + int(audio_rec["segments_recorded"]),
        "video_segments": int(video_rec["segments_recorded"]),
        "audio_segments": int(audio_rec["segments_recorded"]),
        "key_uris": merged_keys,
        "key_rotations": int(video_rec["key_rotations"]) + int(audio_rec["key_rotations"]),
        "polls": max(int(video_rec["polls"]), int(audio_rec["polls"])),
        "base_decode_time": video_rec.get("base_decode_time"),
        "media_timescale": video_rec.get("media_timescale"),
        "subtitles": subtitle_results,
    }
