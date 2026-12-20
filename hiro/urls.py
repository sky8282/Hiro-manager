"""Store media link parsing and safe output filename/path helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from string import Formatter
from typing import Any, Iterable
from urllib.parse import parse_qs, urlparse

from .errors import ConfigError, LinkError
from .m3u8 import QUALITIES, is_audio_group_quality, validate_audio_group_name

STORE_HOST = 'music.apple.com'
SUPPORTED_KINDS = ('album', 'song', 'playlist', 'artist', 'music-video', 'station')
SUPPORTED_QUALITIES = QUALITIES
DEFAULT_NAME_TEMPLATE = '{disc}-{track:02d} {title}'
DEFAULT_PLAYLIST_NAME_TEMPLATE = '{playlist_index:02d}. {artist} - {title}'
DEFAULT_DIR_TEMPLATE = '{album_artist}/{album}'
DEFAULT_PLAYLIST_DIR_TEMPLATE = 'playlists/{playlist}'
DEFAULT_DISC_DIR_TEMPLATE = ''
DEFAULT_EXPLICIT_TAG = '[E]'
DEFAULT_CLEAN_TAG = '[C]'
DEFAULT_APPLE_MASTER_TAG = '[M]'
NAME_TEMPLATE_FIELDS = frozenset({
    'title', 'artist', 'album', 'album_artist',
    'track', 'track_total', 'disc', 'disc_total',
    'year', 'release_date', 'id', 'adam_id', 'album_id', 'artist_id',
    'genre', 'label', 'record_label', 'publisher', 'copyright', 'upc', 'isrc',
    'playlist_index', 'playlist', 'playlist_artist',
    'codec', 'quality', 'tag',
})
DIR_TEMPLATE_FIELDS = frozenset({
    'title', 'artist', 'album', 'album_artist',
    'track', 'track_total', 'disc', 'disc_total',
    'year', 'release_date', 'id', 'adam_id', 'album_id', 'artist_id',
    'genre', 'label', 'record_label', 'publisher', 'copyright', 'upc', 'isrc',
    'playlist', 'playlist_artist',
    'codec', 'quality', 'tag',
})
STREAM_TEMPLATE_FIELDS = frozenset({'codec', 'quality'})
DEFERRED_TEMPLATE_FIELDS = frozenset({'codec', 'quality', 'tag'})
DISC_DIR_TEMPLATE_FIELDS = frozenset({'disc', 'disc_total'})
_INVALID_FILENAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')
_WHITESPACE_RE = re.compile(r'\s+')
_WINDOWS_RESERVED_NAMES = frozenset({
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
})

PATH_RE = re.compile(r'^/([a-zA-Z-]{2,10})?/?([a-z-]+)/(?:[^/]+/)?([A-Za-z0-9._-]+)/?$')
_ISRC_RE = re.compile(r'^[A-Z]{2}[A-Z0-9]{3}[0-9]{7}$')


@dataclass(frozen=True)
class StoreLink:
    """Parsed store resource identifier with optional storefront and track id."""

    kind: str
    resource_id: str
    storefront: str | None
    url: str
    track_id: str | None = None

    def to_dict(self) -> dict:
        """Serialize the parsed link fields into a summary dictionary."""
        return {
            'kind': self.kind,
            'id': self.resource_id,
            'storefront': self.storefront,
            'track_id': self.track_id,
            'url': self.url,
        }


def parse_link(url: str) -> StoreLink:
    """Parse a store media URL into a ``StoreLink``, raising ``LinkError`` if invalid."""
    if not url or not isinstance(url, str):
        raise LinkError('empty link')
    raw_input = url.strip()
    if raw_input.lower().startswith('isrc:'):
        code = raw_input[5:].strip().upper()
        if not _ISRC_RE.fullmatch(code):
            raise LinkError('invalid ISRC code', isrc=code)
        return StoreLink(kind='isrc', resource_id=code, storefront=None, url=raw_input)
    parsed = urlparse(url.strip())
    if parsed.scheme not in ('http', 'https'):
        raise LinkError('link must be http(s)', scheme=parsed.scheme)
    host = (parsed.hostname or '').lower()
    if not (host == STORE_HOST or host.endswith('.' + STORE_HOST)):
        raise LinkError('unsupported host', host=host)
    match = PATH_RE.match(parsed.path)
    if not match:
        raise LinkError('unrecognised store path', path=parsed.path)
    storefront, kind, resource_id = match.group(1), match.group(2), match.group(3)
    if kind not in SUPPORTED_KINDS:
        raise LinkError('unsupported resource kind', kind=kind)
    if kind == 'playlist':
        if not resource_id.startswith('pl.'):
            resource_id = 'pl.' + resource_id
    elif kind == 'station':
        if resource_id.isdigit():
            resource_id = 'ra.' + resource_id
        elif not (resource_id.startswith('ra.') and len(resource_id) > 3):
            raise LinkError('station id must be ra.<id> or numeric', id=resource_id)
    elif not resource_id.isdigit():
        raise LinkError('resource id must be numeric', id=resource_id)
    track_id = parse_qs(parsed.query).get('i', [None])[0]
    if track_id is not None and not track_id.isdigit():
        raise LinkError('track id must be numeric', track_id=track_id)
    return StoreLink(
        kind=kind,
        resource_id=resource_id,
        storefront=storefront.lower() if storefront else None,
        url=url.strip(),
        track_id=track_id,
    )


def parse_track_selection(spec: str) -> frozenset[int]:
    """Parse a 1-based track selector like '1,3,5-7' into a set of indices."""
    if not isinstance(spec, str) or not spec.strip():
        raise ConfigError('empty --tracks specification')
    selected: set[int] = set()
    for raw_part in spec.split(','):
        part = raw_part.strip()
        if not part:
            raise ConfigError('invalid --tracks specification', tracks=spec)
        if '-' in part:
            bounds = part.split('-')
            if len(bounds) != 2 or not bounds[0].strip().isdigit() or not bounds[1].strip().isdigit():
                raise ConfigError('invalid --tracks range', part=part, tracks=spec)
            start, end = int(bounds[0].strip()), int(bounds[1].strip())
            if start <= 0 or end < start:
                raise ConfigError('invalid --tracks range', part=part, tracks=spec)
            selected.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ConfigError('invalid --tracks index', part=part, tracks=spec)
            idx = int(part)
            if idx <= 0:
                raise ConfigError('track indices must be >= 1', part=part, tracks=spec)
            selected.add(idx)
    return frozenset(selected)


def select_tracks(items, spec: str | None) -> list:
    """Filter an ordered sequence of tracks by a 1-based selector string."""
    ordered = list(items)
    if spec is None:
        return ordered
    indices = parse_track_selection(spec)
    selected = [item for idx, item in enumerate(ordered, 1) if idx in indices]
    if not selected:
        raise ConfigError(
            f'--tracks {spec!r} matched no tracks (available: 1-{len(ordered)})',
            tracks=spec,
            total=len(ordered),
        )
    return selected


def read_batch_file(path: str | Path) -> list[str]:
    """Read non-empty, non-comment URLs from a batch manifest file."""
    target = Path(path).expanduser()
    if not target.exists():
        raise ConfigError('batch file not found', path=str(target))
    if target.is_dir():
        raise ConfigError('batch file path is a directory', path=str(target))
    urls: list[str] = []
    for raw in target.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        urls.append(line)
    if not urls:
        raise ConfigError('batch file contains no URLs', path=str(target))
    return urls


def validate_quality(quality: str) -> str:
    """Validate and normalize a --quality value (tier alias or audio-* group id)."""
    if not isinstance(quality, str) or not quality.strip():
        raise ConfigError(
            f"invalid --quality {quality!r}; valid choices: {', '.join(SUPPORTED_QUALITIES)}",
            quality=quality,
            valid=list(SUPPORTED_QUALITIES),
            examples=['audio-alac-stereo-192000-24', 'audio-HE-stereo-64', 'audio-stereo-256'],
        )
    stripped = quality.strip()
    if is_audio_group_quality(stripped):
        return validate_audio_group_name(stripped)
    normalized = stripped.lower()
    if normalized not in SUPPORTED_QUALITIES:
        raise ConfigError(
            f"unsupported --quality {quality!r}; valid choices: {', '.join(SUPPORTED_QUALITIES)}"
            " or an HLS audio group id like 'audio-alac-stereo-192000-24'",
            quality=quality,
            valid=list(SUPPORTED_QUALITIES),
            examples=['audio-alac-stereo-192000-24', 'audio-HE-stereo-64', 'audio-stereo-256'],
        )
    return normalized

SUPPORTED_VIDEO_QUALITIES: tuple[str, ...] = ('best', '1080p', '720p', '480p', 'sd', 'hdmv', 'sdmv')


def validate_video_quality(quality: str) -> str:
    """Validate and normalize a --video-quality value for music-video/Classic assets."""
    from .classic import VIDEO_QUALITY_ALIASES
    if not isinstance(quality, str) or not quality.strip():
        raise ConfigError(
            f"invalid --video-quality {quality!r}; valid choices: {', '.join(SUPPORTED_VIDEO_QUALITIES)}",
            video_quality=quality,
            valid=list(SUPPORTED_VIDEO_QUALITIES),
        )
    normalized = quality.strip().lower()
    if normalized not in VIDEO_QUALITY_ALIASES:
        raise ConfigError(
            f"unsupported --video-quality {quality!r}; valid choices: {', '.join(SUPPORTED_VIDEO_QUALITIES)}",
            video_quality=quality,
            valid=list(SUPPORTED_VIDEO_QUALITIES),
        )
    return VIDEO_QUALITY_ALIASES[normalized]


def validate_quality_priority(spec) -> tuple[str, ...]:
    """Parse a comma/space separated codec fallback chain into a validated tuple.

    Each entry is validated like ``--quality`` (tier alias or audio-* group id);
    duplicate entries are collapsed while preserving the declared order.
    """
    if spec is None:
        return ()
    if isinstance(spec, (list, tuple)):
        raw_parts = [str(part) for part in spec]
    else:
        raw_parts = re.split(r'[,\s]+', str(spec).strip())
    result: list[str] = []
    for raw_part in raw_parts:
        if not raw_part.strip():
            continue
        quality = validate_quality(raw_part)
        if quality not in result:
            result.append(quality)
    return tuple(result)


def validate_name_template(template: str) -> str:
    """Validate a filename template string and its placeholder fields."""
    if not isinstance(template, str) or not template.strip():
        raise ConfigError('empty --name-template')
    if '/' in template or '\\' in template or '..' in template:
        raise ConfigError(
            '--name-template must be a filename pattern without path separators or ".."',
            template=template,
        )
    try:
        parsed = list(Formatter().parse(template))
    except ValueError as exc:
        raise ConfigError(f'invalid --name-template syntax: {exc}', template=template) from exc
    for _literal, field_name, _format_spec, _conv in parsed:
        if field_name is None:
            continue
        if not field_name or '.' in field_name or '[' in field_name:
            raise ConfigError(
                f'unsupported placeholder {{{field_name}}} in --name-template; '
                f"allowed fields: {', '.join(sorted(NAME_TEMPLATE_FIELDS))}",
                template=template,
                field=field_name,
            )
        if field_name not in NAME_TEMPLATE_FIELDS:
            raise ConfigError(
                f'unknown placeholder {{{field_name}}} in --name-template; '
                f"allowed fields: {', '.join(sorted(NAME_TEMPLATE_FIELDS))}",
                template=template,
                field=field_name,
            )
    return template


def validate_dir_template(template: str) -> str:
    """Validate a directory template (relative path pattern) and its placeholders."""
    if not isinstance(template, str) or not template.strip():
        raise ConfigError('empty --dir-template')
    if '\\' in template:
        raise ConfigError('--dir-template must use "/" separators, not backslashes', template=template)
    if template.startswith('/'):
        raise ConfigError('--dir-template must be a relative path', template=template)
    for segment in template.split('/'):
        if segment.strip() in ('.', '..'):
            raise ConfigError('--dir-template must not contain "." or ".." path segments', template=template)
    try:
        parsed = list(Formatter().parse(template))
    except ValueError as exc:
        raise ConfigError(f'invalid --dir-template syntax: {exc}', template=template) from exc
    for _literal, field_name, _format_spec, _conv in parsed:
        if field_name is None:
            continue
        if not field_name or '.' in field_name or '[' in field_name:
            raise ConfigError(
                f'unsupported placeholder {{{field_name}}} in --dir-template; '
                f"allowed fields: {', '.join(sorted(DIR_TEMPLATE_FIELDS))}",
                template=template,
                field=field_name,
            )
        if field_name not in DIR_TEMPLATE_FIELDS:
            raise ConfigError(
                f'unknown placeholder {{{field_name}}} in --dir-template; '
                f"allowed fields: {', '.join(sorted(DIR_TEMPLATE_FIELDS))}",
                template=template,
                field=field_name,
            )
    return template


def validate_disc_dir_template(template: str) -> str:
    """Validate an optional single-segment multi-disc folder template (e.g. ``CD{disc}``).

    An empty string disables multi-disc subfolders.
    """
    if not isinstance(template, str):
        raise ConfigError('invalid --disc-dir-template', template=template)
    cleaned = template.strip()
    if not cleaned:
        return ''
    if '/' in cleaned or '\\' in cleaned or '..' in cleaned:
        raise ConfigError(
            '--disc-dir-template must be a single folder name without path separators or ".."',
            template=template,
        )
    try:
        parsed = list(Formatter().parse(cleaned))
    except ValueError as exc:
        raise ConfigError(f'invalid --disc-dir-template syntax: {exc}', template=template) from exc
    has_disc = False
    for _literal, field_name, _format_spec, _conv in parsed:
        if field_name is None:
            continue
        if not field_name or '.' in field_name or '[' in field_name:
            raise ConfigError(
                f'unsupported placeholder {{{field_name}}} in --disc-dir-template; '
                f"allowed fields: {', '.join(sorted(DISC_DIR_TEMPLATE_FIELDS))}",
                template=template,
                field=field_name,
            )
        if field_name not in DISC_DIR_TEMPLATE_FIELDS:
            raise ConfigError(
                f'unknown placeholder {{{field_name}}} in --disc-dir-template; '
                f"allowed fields: {', '.join(sorted(DISC_DIR_TEMPLATE_FIELDS))}",
                template=template,
                field=field_name,
            )
        if field_name == 'disc':
            has_disc = True
    if not has_disc:
        raise ConfigError(
            '--disc-dir-template must include the {disc} placeholder (e.g. "CD{disc}" or "Disc {disc}")',
            template=template,
        )
    return cleaned


def sanitize_filename(value: str, *, max_length: int = 180) -> str:
    """Sanitize a filename stem for safe cross-platform (Windows/POSIX) use."""
    cleaned = _INVALID_FILENAME_RE.sub('_', str(value or ''))
    cleaned = _WHITESPACE_RE.sub(' ', cleaned).strip().rstrip('. ')
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip('. ')
    if cleaned.upper() in _WINDOWS_RESERVED_NAMES:
        cleaned = cleaned + '_'
    return cleaned


def template_uses_stream_fields(template: str | None) -> bool:
    """Return True when a directory or filename template references ``{codec}`` or ``{quality}``."""
    if not isinstance(template, str) or not template:
        return False
    try:
        return any(
            field_name in STREAM_TEMPLATE_FIELDS
            for _literal, field_name, _format_spec, _conv in Formatter().parse(template)
        )
    except ValueError:
        return False


def template_uses_deferred_fields(template: str | None) -> bool:
    """Return True when a template references fields that dispatch/stream resolution can populate."""
    if not isinstance(template, str) or not template:
        return False
    try:
        return any(
            field_name in DEFERRED_TEMPLATE_FIELDS
            for _literal, field_name, _format_spec, _conv in Formatter().parse(template)
        )
    except ValueError:
        return False


def _format_sample_rate_khz(sample_rate: int) -> str:
    if sample_rate % 1000 == 0:
        return f'{sample_rate // 1000}kHz'
    khz = f'{sample_rate / 1000.0:.1f}'.rstrip('0').rstrip('.')
    return f'{khz}kHz'


def _variant_bitrate_kbps(variant: Any) -> int:
    audio = str(getattr(variant, 'audio', '') or '')
    avg_bw = int(getattr(variant, 'average_bandwidth', 0) or 0)
    bw = int(getattr(variant, 'bandwidth', 0) or 0)
    bw_kbps = round((avg_bw or bw) / 1000.0) if (avg_bw or bw) > 0 else 0
    is_atmos = bool(getattr(variant, 'is_atmos', False))
    for token in reversed([tok for tok in audio.split('-') if tok]):
        if not token.isdigit():
            continue
        num = int(token)
        if 32 <= num <= 1536:
            return num
        # Apple Atmos groups carry a leading digit (e.g. audio-atmos-2768 -> 768 kbps,
        # audio-atmos-2448 -> 448 kbps); confirm the 3-digit suffix against declared bandwidth.
        if is_atmos and 2000 <= num < 3000:
            candidate = num % 1000
            if 128 <= candidate <= 999 and (
                bw_kbps <= 0 or abs(candidate - bw_kbps) <= max(32, int(candidate * 0.15))
            ):
                return candidate
    return bw_kbps


def _variant_codec_label(variant: Any) -> str:
    if getattr(variant, 'is_video', False):
        if getattr(variant, 'is_hevc', False):
            return 'HEVC'
        if getattr(variant, 'is_avc', False):
            return 'AVC'
    if getattr(variant, 'is_alac', False):
        return 'ALAC'
    if getattr(variant, 'is_atmos', False):
        return 'Atmos'
    if getattr(variant, 'is_ac3', False):
        return 'AC-3'
    codecs = str(getattr(variant, 'codecs', '') or '').lower()
    audio_tokens = set(str(getattr(variant, 'audio', '') or '').lower().split('-'))
    if getattr(variant, 'is_aac', False):
        is_he = (
            'mp4a.40.5' in codecs
            or 'mp4a.40.29' in codecs
            or bool(audio_tokens & {'he', 'he2', 'heaac'})
        )
        base = 'HE-AAC' if is_he else 'AAC'
        if getattr(variant, 'is_binaural', False):
            return f'{base}-Binaural'
        if getattr(variant, 'is_downmix', False):
            return f'{base}-Downmix'
        return base
    primary = str(getattr(variant, 'codecs', '') or '').split(',')[0].strip()
    return primary.upper() if primary else ''


def _variant_quality_label(variant: Any) -> str:
    if getattr(variant, 'is_video', False):
        height = int(getattr(variant, 'height', 0) or 0)
        if height > 0:
            return f'{height}p'
        bw = int(getattr(variant, 'average_bandwidth', 0) or getattr(variant, 'bandwidth', 0) or 0)
        return f'{round(bw / 1000.0)}kbps' if bw > 0 else ''
    if getattr(variant, 'is_alac', False):
        bit_depth = int(getattr(variant, 'bit_depth', 0) or 0)
        sample_rate = int(getattr(variant, 'sample_rate', 0) or 0)
        if bit_depth > 0 and sample_rate > 0:
            return f'{bit_depth}-bit {_format_sample_rate_khz(sample_rate)}'
        if sample_rate > 0:
            return _format_sample_rate_khz(sample_rate)
    kbps = _variant_bitrate_kbps(variant)
    if kbps > 0:
        return f'{kbps}kbps'
    return ''


_VIDEO_TIER_HEIGHTS: dict[str, int] = {
    '2160p': 2160,
    '4k': 2160,
    '1080p': 1080,
    'hdmv': 1080,
    '720p': 720,
    '480p': 480,
    'sd': 480,
    'sdmv': 480,
}


def _classic_audio_kbps(asset: Any) -> int:
    meta = getattr(asset, 'metadata', None)
    bit_rate = meta.get('bitRate') if isinstance(meta, dict) else None
    if isinstance(bit_rate, int) and not isinstance(bit_rate, bool) and bit_rate > 0:
        return round(bit_rate / 1000.0) if bit_rate >= 1000 else bit_rate
    flavor = str(getattr(asset, 'flavor', '') or '').strip()
    for raw_num in reversed(re.findall(r'\d+', flavor)):
        num = int(raw_num)
        if 32 <= num <= 1536:
            return num
    return 0


def _classic_video_height(desc: dict[str, Any], asset: Any) -> int:
    resolution = str(desc.get('resolution') or '')
    if 'x' in resolution.lower():
        _w, _, h = resolution.lower().partition('x')
        if h.isdigit():
            return int(h)
    tier = str(desc.get('quality_tier') or getattr(asset, 'flavor', '') or '').strip().lower()
    if tier in _VIDEO_TIER_HEIGHTS:
        return _VIDEO_TIER_HEIGHTS[tier]
    match = re.search(r'(\d{3,4})p', tier)
    return int(match.group(1)) if match else 0


def _classic_codec_quality_labels(asset: Any) -> tuple[str, str]:
    from .classic import describe_classic_asset
    is_video = bool(getattr(asset, 'is_video', False))
    desc = describe_classic_asset(asset)
    if is_video:
        tier = str(desc.get('quality_tier') or getattr(asset, 'flavor', '') or '').strip()
        return 'AVC', tier
    kbps = _classic_audio_kbps(asset)
    if kbps > 0:
        quality = f'{kbps}kbps'
    else:
        quality = str(getattr(asset, 'flavor', '') or '').strip()
    return 'AAC', quality


def stream_template_tags(variant: Any = None, *, classic_asset: Any = None) -> tuple[str, str]:
    """Derive human-readable ``(codec, quality)`` template tags from a selected stream."""
    if classic_asset is not None:
        return _classic_codec_quality_labels(classic_asset)
    if variant is not None:
        return _variant_codec_label(variant), _variant_quality_label(variant)
    return '', ''


def stream_template_rank(
    variant: Any = None,
    *,
    classic_asset: Any = None,
    candidate_index: int = 0,
) -> tuple[int, ...]:
    """Return a comparable rank tuple for picking a shared folder's ``(codec, quality)``."""
    priority_score = -int(candidate_index)
    if classic_asset is not None:
        from .classic import describe_classic_asset
        is_video = bool(getattr(classic_asset, 'is_video', False))
        desc = describe_classic_asset(classic_asset)
        if is_video:
            height = _classic_video_height(desc, classic_asset)
            size = int(getattr(classic_asset, 'file_size', 0) or 0)
            return (0, priority_score, 1, height, 0, size)
        return (1, priority_score, 2, 0, 0, _classic_audio_kbps(classic_asset))
    if variant is not None:
        if getattr(variant, 'is_video', False):
            codec_tier = 2 if getattr(variant, 'is_hevc', False) else 1
            height = int(getattr(variant, 'height', 0) or 0)
            width = int(getattr(variant, 'width', 0) or 0)
            bw = int(getattr(variant, 'average_bandwidth', 0) or getattr(variant, 'bandwidth', 0) or 0)
            return (0, priority_score, codec_tier, height, width, bw)
        if getattr(variant, 'is_alac', False):
            codec_tier = 5
        elif getattr(variant, 'is_atmos', False):
            codec_tier = 4
        elif getattr(variant, 'is_ac3', False):
            codec_tier = 3
        elif getattr(variant, 'is_aac', False):
            codec_label = _variant_codec_label(variant)
            codec_tier = 1 if codec_label.startswith('HE-AAC') else 2
        else:
            codec_tier = 0
        sample_rate = int(getattr(variant, 'sample_rate', 0) or 0)
        bit_depth = int(getattr(variant, 'bit_depth', 0) or 0)
        kbps = _variant_bitrate_kbps(variant)
        return (1, priority_score, codec_tier, sample_rate, bit_depth, kbps)
    return (-1, priority_score, 0, 0, 0, 0)


def select_collection_stream_tags(
    candidates: Iterable[tuple[tuple[int, ...], str, str]],
) -> tuple[str, str]:
    """Select the highest-ranked ``(codec, quality)`` pair for a shared collection folder."""
    best_rank: tuple[int, ...] | None = None
    best_tags = ('', '')
    for rank, codec_tag, quality_tag in candidates:
        if not codec_tag and not quality_tag:
            continue
        if best_rank is None or rank > best_rank:
            best_rank = rank
            best_tags = (codec_tag, quality_tag)
    return best_tags


def validate_template_tag(value: str, *, option: str = 'tag') -> str:
    """Validate an optional template badge label such as ``[E]``, ``[C]``, or ``[M]``."""
    if not isinstance(value, str):
        raise ConfigError(f'invalid {option}: expected a string', option=option, value=value)
    cleaned = value.strip()
    if not cleaned:
        return ''
    if '/' in cleaned or '\\' in cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise ConfigError(
            f'{option} must not contain path separators or control characters',
            option=option,
            value=value,
        )
    if cleaned in ('.', '..'):
        raise ConfigError(f'{option} must not be "." or ".."', option=option, value=value)
    return cleaned


def format_content_tag(
    *,
    content_rating: str = '',
    is_apple_digital_master: bool = False,
    explicit_tag: str = DEFAULT_EXPLICIT_TAG,
    clean_tag: str = DEFAULT_CLEAN_TAG,
    apple_master_tag: str = DEFAULT_APPLE_MASTER_TAG,
) -> str:
    """Build the ``{tag}`` string from Apple Digital Master and Explicit/Clean metadata."""
    master_label = validate_template_tag(apple_master_tag, option='apple_master_tag')
    explicit_label = validate_template_tag(explicit_tag, option='explicit_tag')
    clean_label = validate_template_tag(clean_tag, option='clean_tag')
    parts: list[str] = []
    if is_apple_digital_master and master_label:
        parts.append(master_label)
    rating = str(content_rating or '').strip().lower()
    if rating in ('explicit', '1') and explicit_label:
        parts.append(explicit_label)
    elif rating in ('clean', 'cleaned', '2') and clean_label:
        parts.append(clean_label)
    return ' '.join(parts)


def _resolve_track_tag(
    track: Any,
    *,
    use_album: bool,
    tag: str | None = None,
    explicit_tag: str = DEFAULT_EXPLICIT_TAG,
    clean_tag: str = DEFAULT_CLEAN_TAG,
    apple_master_tag: str = DEFAULT_APPLE_MASTER_TAG,
) -> str:
    if tag is not None:
        return str(tag).strip()

    def _get(name: str, default: Any = None) -> Any:
        if isinstance(track, dict):
            return track.get(name, default)
        return getattr(track, name, default)

    direct = _get('tag', None)
    if isinstance(direct, str) and direct.strip():
        return direct.strip()

    if use_album:
        raw_rating = _get('album_content_rating', None)
        if raw_rating is None:
            raw_rating = _get('content_rating', '')
        raw_master = _get('album_is_apple_digital_master', None)
        if raw_master is None:
            raw_master = _get('is_apple_digital_master', False)
    else:
        raw_rating = _get('content_rating', '')
        raw_master = _get('is_apple_digital_master', False)

    return format_content_tag(
        content_rating=str(raw_rating or ''),
        is_apple_digital_master=bool(raw_master),
        explicit_tag=explicit_tag,
        clean_tag=clean_tag,
        apple_master_tag=apple_master_tag,
    )


def _extract_template_values(
    track,
    *,
    playlist_index: int | None = None,
    playlist_name: str | None = None,
    playlist_artist: str | None = None,
    codec: str | None = None,
    quality: str | None = None,
    tag: str | None = None,
    use_album_tag: bool = False,
    explicit_tag: str = DEFAULT_EXPLICIT_TAG,
    clean_tag: str = DEFAULT_CLEAN_TAG,
    apple_master_tag: str = DEFAULT_APPLE_MASTER_TAG,
) -> dict:
    def _get(name: str, default=''):
        if name == 'playlist_index' and playlist_index is not None:
            return playlist_index
        if name == 'playlist' and playlist_name is not None:
            return playlist_name
        if name == 'playlist_artist' and playlist_artist is not None:
            return playlist_artist
        if name == 'codec' and codec is not None:
            return codec
        if name == 'quality' and quality is not None:
            return quality
        if isinstance(track, dict):
            return track.get(name, default)
        return getattr(track, name, default)

    title = str(_get('title', '') or '').strip()
    artist = str(_get('artist', '') or '').strip()
    album = str(_get('album', '') or '').strip()
    album_artist = str(_get('album_artist', '') or artist).strip()
    genre = str(_get('genre', '') or '').strip()
    release_date = str(_get('album_release_date', '') or _get('release_date', '') or '').strip()
    raw_year = str(_get('year', '') or '').strip()
    if not raw_year and len(release_date) >= 4 and release_date[:4].isdigit():
        raw_year = release_date[:4]
    track_num = _get('track_number', None)
    track_tot = _get('track_total', None)
    disc_num = _get('disc_number', None)
    disc_tot = _get('disc_total', None)
    label = str(_get('record_label', '') or _get('publisher', '') or _get('label', '') or '').strip()
    copyright_text = str(_get('copyright', '') or '').strip()
    upc = str(_get('upc', '') or '').strip()
    isrc = str(_get('isrc', '') or '').strip()
    album_id = str(_get('album_id', '') or '').strip()
    artist_id = str(_get('artist_id', '') or '').strip()
    playlist = str(_get('playlist', '') or _get('playlistName', '') or '').strip()
    playlist_artist_val = str(_get('playlist_artist', '') or _get('playlistCuratorName', '') or '').strip()
    adam_id = str(_get('adam_id', '') or _get('id', '') or '').strip()
    codec_val = str(_get('codec', '') or '').strip()
    quality_val = str(_get('quality', '') or '').strip()
    tag_val = _resolve_track_tag(
        track,
        use_album=use_album_tag,
        tag=tag,
        explicit_tag=explicit_tag,
        clean_tag=clean_tag,
        apple_master_tag=apple_master_tag,
    )
    return {
        'title': title,
        'artist': artist,
        'album': album,
        'album_artist': album_artist,
        'track': track_num,
        'track_total': track_tot,
        'disc': disc_num,
        'disc_total': disc_tot,
        'year': raw_year,
        'release_date': release_date,
        'id': adam_id,
        'adam_id': adam_id,
        'album_id': album_id,
        'artist_id': artist_id,
        'genre': genre,
        'label': label,
        'record_label': label,
        'publisher': label,
        'copyright': copyright_text,
        'upc': upc,
        'isrc': isrc,
        'playlist': playlist,
        'playlist_artist': playlist_artist_val,
        'playlist_index': _get('playlist_index', None),
        'codec': codec_val,
        'quality': quality_val,
        'tag': tag_val,
        '_album_fallback_playlist': playlist or album,
    }


def format_disc_dir_name(track, *, template: str = DEFAULT_DISC_DIR_TEMPLATE) -> str:
    """Render a multi-disc subfolder name when ``template`` is set and ``disc_total > 1``."""
    tmpl = validate_disc_dir_template(template)
    if not tmpl:
        return ''
    if isinstance(track, dict):
        disc_num = track.get('disc_number')
        disc_tot = track.get('disc_total')
    else:
        disc_num = getattr(track, 'disc_number', None)
        disc_tot = getattr(track, 'disc_total', None)
    try:
        disc_total_int = int(disc_tot) if disc_tot is not None and not isinstance(disc_tot, bool) else 0
        disc_num_int = int(disc_num) if disc_num is not None and not isinstance(disc_num, bool) else 0
    except (TypeError, ValueError):
        return ''
    if disc_total_int <= 1 or disc_num_int <= 0:
        return ''
    values = {'disc': disc_num_int, 'disc_total': disc_total_int}
    pieces: list[str] = []
    for literal, field_name, format_spec, conv in Formatter().parse(tmpl):
        if literal:
            pieces.append(literal)
        if field_name is None:
            continue
        val: int | str = values[field_name]
        if conv == 's':
            val = str(val)
        elif conv == 'r':
            val = repr(val)
        elif conv == 'a':
            val = ascii(val)
        try:
            pieces.append(format(val, format_spec or ''))
        except (ValueError, TypeError) as exc:
            raise ConfigError(
                f'invalid format specifier {{{field_name}:{format_spec}}} in --disc-dir-template: {exc}',
                template=tmpl,
            ) from exc
    return sanitize_filename(''.join(pieces))


def format_dir_name(
    track,
    *,
    template: str = DEFAULT_DIR_TEMPLATE,
    playlist_name: str | None = None,
    playlist_artist: str | None = None,
    codec: str | None = None,
    quality: str | None = None,
    tag: str | None = None,
    explicit_tag: str = DEFAULT_EXPLICIT_TAG,
    clean_tag: str = DEFAULT_CLEAN_TAG,
    apple_master_tag: str = DEFAULT_APPLE_MASTER_TAG,
) -> str:
    """Render a sanitized relative directory path from metadata and a --dir-template pattern."""
    tmpl = validate_dir_template(template)
    values = _extract_template_values(
        track,
        playlist_name=playlist_name,
        playlist_artist=playlist_artist,
        codec=codec,
        quality=quality,
        tag=tag,
        use_album_tag=True,
        explicit_tag=explicit_tag,
        clean_tag=clean_tag,
        apple_master_tag=apple_master_tag,
    )
    values['playlist'] = values['_album_fallback_playlist']
    rendered = _render_template(tmpl, values, directory=True)
    segments = [sanitize_filename(part) for part in rendered.split('/')]
    return '/'.join(part for part in segments if part)


def _render_template(tmpl: str, values: dict, *, directory: bool) -> str:
    """Remove a separator next to an empty field only from template literals."""
    pieces: list[str] = []
    trim_next = False
    for literal, field_name, format_spec, conv in Formatter().parse(tmpl):
        if trim_next:
            literal = re.sub(r'^\s+-(?:\s+|(?=/|$))', ' ', literal)
            trim_next = False
        if field_name is None:
            pieces.append(literal)
            continue
        val = values.get(field_name, '')
        if val is None:
            if format_spec and any(ch in format_spec for ch in 'dxXob'):
                val = 0
            else:
                val = ''
        if conv == 's':
            val = str(val)
        elif conv == 'r':
            val = repr(val)
        elif conv == 'a':
            val = ascii(val)
        try:
            value = format(val, format_spec or '')
        except (ValueError, TypeError) as exc:
            option = '--dir-template' if directory else '--name-template'
            raise ConfigError(
                f'invalid format specifier {{{field_name}:{format_spec}}} in {option}: {exc}',
                template=tmpl,
            ) from exc
        if directory:
            value = sanitize_filename(value)
        if not value.strip() and (field_name == 'tag' or not directory):
            literal, removed = re.subn(r'(?:\s+|(?<=/)|^)-\s+$', ' ', literal)
            trim_next = not removed
        pieces.extend((literal, value))
    return ''.join(pieces)


def format_track_filename(
    track,
    *,
    template: str = DEFAULT_NAME_TEMPLATE,
    ext: str | None = None,
    playlist_index: int | None = None,
    playlist_name: str | None = None,
    playlist_artist: str | None = None,
    codec: str | None = None,
    quality: str | None = None,
    tag: str | None = None,
    explicit_tag: str = DEFAULT_EXPLICIT_TAG,
    clean_tag: str = DEFAULT_CLEAN_TAG,
    apple_master_tag: str = DEFAULT_APPLE_MASTER_TAG,
) -> str:
    """Render a safe track filename from metadata and a --name-template pattern."""
    tmpl = validate_name_template(template)
    values = _extract_template_values(
        track,
        playlist_index=playlist_index,
        playlist_name=playlist_name,
        playlist_artist=playlist_artist,
        codec=codec,
        quality=quality,
        tag=tag,
        use_album_tag=False,
        explicit_tag=explicit_tag,
        clean_tag=clean_tag,
        apple_master_tag=apple_master_tag,
    )
    adam_id = values['adam_id']
    kind = str((track.get('kind', 'songs') if isinstance(track, dict) else getattr(track, 'kind', 'songs')) or 'songs')
    if ext is None:
        ext = '.mp4' if kind in ('music-video', 'music-videos') else '.m4a'
    elif ext and not ext.startswith('.'):
        ext = '.' + ext

    title = values['title']
    track_num = values['track']
    disc_num = values['disc']

    def _as_positive_int(value):
        if value is None or value == '' or isinstance(value, bool):
            return None
        try:
            number = int(value)
        except (TypeError, ValueError):
            return None
        return number if number > 0 else None

    playlist_index_int = _as_positive_int(values['playlist_index'])
    values['playlist_index'] = playlist_index_int

    if tmpl == DEFAULT_NAME_TEMPLATE:
        track_index = _as_positive_int(track_num)
        if track_index is None:
            rendered = title
        else:
            disc_index = _as_positive_int(disc_num) or 1
            rendered = f'{disc_index}-{track_index:02d} {title}'
    else:
        effective_tmpl = tmpl
        if tmpl == DEFAULT_PLAYLIST_NAME_TEMPLATE and playlist_index_int is None:
            effective_tmpl = '{artist} - {title}'
        rendered = _render_template(effective_tmpl, values, directory=False)

    stem = sanitize_filename(rendered)
    if not stem:
        stem = sanitize_filename(adam_id) or 'track'
    return f'{stem}{ext}'
