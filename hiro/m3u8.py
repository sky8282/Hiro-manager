"""HLS master and media playlist parsing and variant selection helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .errors import PlaylistError

ATTR_RE = re.compile(r'([A-Z0-9-]+)=("[^"]*"|[^,]*)')

QUALITIES = ('alac', 'hi-res', 'atmos', 'ac3', 'aac', 'auto')
VIDEO_QUALITIES = ('best', '4k', '2160p', '1080p', '720p', '480p', 'sd')


def _attrs(line: str, tag: str) -> dict:
    body = line[len(tag) + 1:]
    out = {}
    for key, value in ATTR_RE.findall(body):
        out[key.strip()] = value.strip().strip('"')
    return out


def _parse_resolution(resolution: str) -> tuple[int, int]:
    if not resolution or 'x' not in resolution.lower():
        return 0, 0
    left, _, right = resolution.lower().partition('x')
    if left.isdigit() and right.isdigit():
        return int(left), int(right)
    return 0, 0


@dataclass(frozen=True)
class MediaRendition:
    """Independent media rendition entry parsed from an ``#EXT-X-MEDIA`` tag."""

    media_type: str
    group_id: str
    name: str
    uri: str = ''
    language: str = ''
    channels: str = ''
    default: bool = False
    autoselect: bool = False
    characteristics: str = ''
    stable_id: str = ''

    @property
    def is_audio(self) -> bool:
        """Return ``True`` if this rendition declares ``TYPE=AUDIO``."""
        return self.media_type.upper() == 'AUDIO'

    @property
    def bitrate_hint(self) -> int:
        """Extract a numeric bitrate hint from ``group_id`` (e.g. ``256``), or ``0``."""
        for part in reversed(self.group_id.split('-')):
            if part.isdigit():
                return int(part)
        return 0


@dataclass(frozen=True)
class Variant:
    """Single stream variant entry parsed from an ``#EXT-X-STREAM-INF`` tag."""

    uri: str
    bandwidth: int
    codecs: str
    audio: str
    resolution: str = ''
    hdcp_level: str = ''
    allowed_cpc: str = ''
    video_range: str = ''
    average_bandwidth: int = 0
    frame_rate: str = ''

    @property
    def width(self) -> int:
        """Return the parsed video width in pixels, or ``0`` if absent."""
        return _parse_resolution(self.resolution)[0]

    @property
    def height(self) -> int:
        """Return the parsed video height in pixels, or ``0`` if absent."""
        return _parse_resolution(self.resolution)[1]

    @property
    def is_video(self) -> bool:
        """Return ``True`` if the variant carries a video track."""
        if self.height > 0:
            return True
        lower = self.codecs.lower()
        return any(tag in lower for tag in ('avc1', 'hvc1', 'hev1', 'dvh1'))

    @property
    def is_hevc(self) -> bool:
        """Return ``True`` if the variant uses an HEVC/Dolby Vision video codec."""
        lower = self.codecs.lower()
        return any(tag in lower for tag in ('hvc1', 'hev1', 'dvh1'))

    @property
    def is_avc(self) -> bool:
        """Return ``True`` if the variant uses an H.264/AVC video codec."""
        return 'avc1' in self.codecs.lower()

    @property
    def is_alac(self) -> bool:
        """Return ``True`` if the variant uses the ALAC codec."""
        return 'alac' in self.codecs

    @property
    def sample_rate(self) -> int:
        """Parse the audio sample rate in Hz from ``audio``, or return ``0``."""
        parts = self.audio.split('-')
        for part in reversed(parts):
            if part.isdigit() and int(part) in (44100, 48000, 88200, 96000, 176400, 192000):
                return int(part)
        return 0

    @property
    def bit_depth(self) -> int:
        """Parse the audio bit depth from ``audio``, or return ``0``."""
        parts = self.audio.split('-')
        for part in reversed(parts):
            if part.isdigit() and int(part) in (16, 24, 32):
                return int(part)
        return 0

    @property
    def is_hi_res(self) -> bool:
        """Return ``True`` for ALAC variants with sample rate above 48 kHz."""
        return self.is_alac and self.sample_rate > 48000

    @property
    def is_atmos(self) -> bool:
        """Return ``True`` if the variant uses Dolby Atmos (``ec-3`` or ``atmos``)."""
        return 'ec-3' in self.codecs or 'atmos' in self.audio

    @property
    def is_ac3(self) -> bool:
        """Return ``True`` if the variant uses Dolby Digital (``ac-3``)."""
        return 'ac-3' in self.codecs and not self.is_atmos

    @property
    def is_aac(self) -> bool:
        """Return ``True`` if the variant uses an AAC (``mp4a``) codec."""
        return 'mp4a' in self.codecs

    def describe(self) -> str:
        """Return a human-readable summary string for this stream variant."""
        bits = [self.audio or self.codecs, str(self.bandwidth)]
        if self.resolution:
            bits.append(self.resolution)
        return ' | '.join(bits)


@dataclass(frozen=True)
class KeyInfo:
    """Encryption key metadata parsed from an ``#EXT-X-KEY`` tag."""

    method: str
    uri: str
    iv: str = ''
    keyformat: str = ''
    keyformat_versions: str = ''


@dataclass(frozen=True)
class MediaPlaylist:
    """Parsed HLS media playlist containing segments, init map, and key descriptors."""

    segments: tuple
    key: KeyInfo | None
    map_uri: str = ''
    map_range: str = ''
    parts: tuple = ()


@dataclass(frozen=True)
class MasterPlaylist:
    """Parsed HLS master playlist holding available stream variants and media renditions."""

    variants: tuple = field(default_factory=tuple)
    media: tuple = field(default_factory=tuple)

    def by_quality(self, quality: str, *, alac_max: int = 192000) -> Variant | None:
        """Select the best matching ``Variant`` for ``quality`` within ceiling limits."""
        if quality not in QUALITIES:
            raise PlaylistError('unknown quality', quality=quality)
        if quality == 'auto':
            for candidate in ('hi-res', 'alac', 'atmos', 'ac3', 'aac'):
                chosen = self.by_quality(candidate, alac_max=alac_max)
                if chosen is not None:
                    return chosen
            return None
        if quality in ('alac', 'hi-res'):
            candidates = [v for v in self.variants if v.is_alac and v.sample_rate <= alac_max]
            if quality == 'hi-res':
                candidates = [v for v in candidates if v.is_hi_res]
            if not candidates:
                return None
            return max(candidates, key=lambda v: (v.sample_rate, v.bit_depth, v.bandwidth))
        if quality == 'atmos':
            candidates = [v for v in self.variants if v.is_atmos]
            if not candidates:
                return None
            return max(candidates, key=lambda v: v.bandwidth)
        if quality == 'ac3':
            candidates = [v for v in self.variants if v.is_ac3]
            if not candidates:
                return None
            return max(candidates, key=lambda v: v.bandwidth)
        candidates = [v for v in self.variants if v.is_aac]
        if not candidates:
            return None
        return max(candidates, key=lambda v: v.bandwidth)

    def audio_renditions(self, group_id: str | None = None) -> tuple[MediaRendition, ...]:
        """Return independent ``#EXT-X-MEDIA`` audio renditions, optionally filtered by ``group_id``."""
        items = [r for r in self.media if r.is_audio and r.uri]
        if group_id is not None:
            items = [r for r in items if r.group_id == group_id]
        return tuple(items)

    def select_video(
        self,
        video_quality: str = 'best',
        *,
        prefer_hevc: bool = True,
    ) -> Variant | None:
        """Select the best matching HLS video ``Variant`` for ``video_quality``."""
        tier = (video_quality or 'best').strip().lower()
        if tier not in VIDEO_QUALITIES:
            raise PlaylistError('unknown video quality', video_quality=video_quality)
        videos = [v for v in self.variants if v.is_video]
        if not videos:
            return None
        if tier in ('4k', '2160p'):
            candidates = [v for v in videos if v.height >= 2160]
        elif tier == '1080p':
            candidates = [v for v in videos if v.height <= 1080]
        elif tier == '720p':
            candidates = [v for v in videos if v.height <= 720]
        elif tier in ('480p', 'sd'):
            candidates = [v for v in videos if v.height <= 576]
        else:
            candidates = videos
        if not candidates:
            return None
        return max(
            candidates,
            key=lambda v: (
                v.height,
                v.width,
                1 if (prefer_hevc and v.is_hevc) or (not prefer_hevc and v.is_avc) else 0,
                v.bandwidth,
            ),
        )

    def select_audio_for(self, variant: Variant) -> MediaRendition | None:
        """Select the best matching ``#EXT-X-MEDIA`` audio rendition for a video ``Variant``."""
        if variant.audio:
            group = self.audio_renditions(variant.audio)
            if group:
                return max(
                    group,
                    key=lambda r: (1 if r.default else 0, 1 if r.autoselect else 0, r.bitrate_hint),
                )
        all_audio = self.audio_renditions()
        if not all_audio:
            return None
        return max(
            all_audio,
            key=lambda r: (r.bitrate_hint, 1 if r.default else 0, 1 if r.autoselect else 0),
        )


def parse_master(text: str) -> MasterPlaylist:
    """Parse an HLS master playlist into a ``MasterPlaylist`` of variants and media renditions."""
    variants = []
    media_renditions = []
    pending = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#EXT-X-MEDIA:'):
            attrs = _attrs(line, '#EXT-X-MEDIA')
            media_renditions.append(
                MediaRendition(
                    media_type=attrs.get('TYPE', ''),
                    group_id=attrs.get('GROUP-ID', ''),
                    name=attrs.get('NAME', ''),
                    uri=attrs.get('URI', ''),
                    language=attrs.get('LANGUAGE', ''),
                    channels=attrs.get('CHANNELS', ''),
                    default=attrs.get('DEFAULT', '').upper() == 'YES',
                    autoselect=attrs.get('AUTOSELECT', '').upper() == 'YES',
                    characteristics=attrs.get('CHARACTERISTICS', ''),
                    stable_id=attrs.get('STABLE-RENDITION-ID', ''),
                )
            )
            continue
        if line.startswith('#EXT-X-STREAM-INF:'):
            pending = _attrs(line, '#EXT-X-STREAM-INF')
            continue
        if line.startswith('#'):
            continue
        if pending is not None:
            variants.append(
                Variant(
                    uri=line,
                    bandwidth=int(pending.get('BANDWIDTH', '0') or 0),
                    codecs=pending.get('CODECS', ''),
                    audio=pending.get('AUDIO', ''),
                    resolution=pending.get('RESOLUTION', ''),
                    hdcp_level=pending.get('HDCP-LEVEL', ''),
                    allowed_cpc=pending.get('ALLOWED-CPC', ''),
                    video_range=pending.get('VIDEO-RANGE', ''),
                    average_bandwidth=int(pending.get('AVERAGE-BANDWIDTH', '0') or 0),
                    frame_rate=pending.get('FRAME-RATE', ''),
                )
            )
            pending = None
    if not variants:
        raise PlaylistError('master playlist has no variants')
    return MasterPlaylist(variants=tuple(variants), media=tuple(media_renditions))


@dataclass(frozen=True)
class MediaPart:
    """Single media segment reference with optional byte range and active ``KeyInfo``."""

    uri: str
    key: 'KeyInfo | None' = None
    offset: int = -1
    length: int = -1

    @property
    def ranged(self) -> bool:
        """Return ``True`` if this media part carries an explicit byte range."""
        return self.offset >= 0 and self.length > 0


def parse_range(value: str):
    """Parse an ``EXT-X-BYTERANGE`` string into ``(offset, length)`` or ``None``."""
    # EXT-X-BYTERANGE is '<length>[@<offset>]'; the offset is relative to the
    # previous sub-range of the same URI when it is omitted.
    if not value:
        return None
    text = value.strip().strip('"')
    length, _, start = text.partition('@')
    try:
        return (int(start) if start else 0), int(length)
    except ValueError:
        return None


def parse_media(text: str) -> MediaPlaylist:
    """Parse an HLS media playlist into segments, parts, init map, and key info."""
    segments = []
    parts = []
    key = None
    key_group_locked_fps = False
    map_uri = ''
    map_range = ''
    pending_range = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#EXT-X-KEY:'):
            attrs = _attrs(line, '#EXT-X-KEY')
            method = attrs.get('METHOD', 'NONE')
            if method != 'NONE':
                candidate = KeyInfo(
                    method=method,
                    uri=attrs.get('URI', ''),
                    iv=attrs.get('IV', ''),
                    keyformat=attrs.get('KEYFORMAT', ''),
                    keyformat_versions=attrs.get('KEYFORMATVERSIONS', ''),
                )
                is_fps = (
                    candidate.keyformat.lower() == 'com.apple.streamingkeydelivery'
                    or candidate.uri.startswith('skd://')
                )
                if is_fps:
                    key = candidate
                    key_group_locked_fps = True
                elif not key_group_locked_fps:
                    key = candidate
            else:
                # METHOD=NONE ends the protection range: later segments are clear.
                key = None
                key_group_locked_fps = False
            continue
        if line.startswith('#EXT-X-MAP:'):
            attrs = _attrs(line, '#EXT-X-MAP')
            map_uri = attrs.get('URI', '')
            map_range = attrs.get('BYTERANGE', '')
            continue
        if line.startswith('#EXT-X-BYTERANGE:'):
            pending_range = parse_range(line.split(':', 1)[1])
            continue
        if line.startswith('#'):
            continue
        offset, length = pending_range if pending_range else (-1, -1)
        pending_range = None
        segments.append(line)
        parts.append(MediaPart(uri=line, key=key, offset=offset, length=length))
        key_group_locked_fps = False
    if not segments:
        raise PlaylistError('media playlist has no segments')
    return MediaPlaylist(segments=tuple(segments), key=key, map_uri=map_uri,
                         map_range=map_range, parts=tuple(parts))
