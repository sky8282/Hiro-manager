"""Store media link parsing and safe output filename/path helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from string import Formatter
from urllib.parse import parse_qs, urlparse

from .errors import ConfigError, LinkError
from .m3u8 import QUALITIES

STORE_HOST = 'music.apple.com'
SUPPORTED_KINDS = ('album', 'song', 'playlist', 'artist', 'music-video', 'station')
SUPPORTED_QUALITIES = QUALITIES
DEFAULT_NAME_TEMPLATE = '{artist} - {title}'
NAME_TEMPLATE_FIELDS = frozenset({
    'title', 'artist', 'album', 'album_artist',
    'track', 'disc', 'year', 'id', 'adam_id', 'genre',
})
_INVALID_FILENAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')
_WHITESPACE_RE = re.compile(r'\s+')
_WINDOWS_RESERVED_NAMES = frozenset({
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
})

PATH_RE = re.compile(r'^/([a-zA-Z-]{2,10})?/?([a-z-]+)/(?:[^/]+/)?([A-Za-z0-9._-]+)/?$')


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
    """Validate and normalize a --quality value against SUPPORTED_QUALITIES."""
    if not isinstance(quality, str) or not quality.strip():
        raise ConfigError(
            f"invalid --quality {quality!r}; valid choices: {', '.join(SUPPORTED_QUALITIES)}",
            quality=quality,
            valid=list(SUPPORTED_QUALITIES),
        )
    normalized = quality.strip().lower()
    if normalized not in SUPPORTED_QUALITIES:
        raise ConfigError(
            f"unsupported --quality {quality!r}; valid choices: {', '.join(SUPPORTED_QUALITIES)}",
            quality=quality,
            valid=list(SUPPORTED_QUALITIES),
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


def sanitize_filename(value: str, *, max_length: int = 180) -> str:
    """Sanitize a filename stem for safe cross-platform (Windows/POSIX) use."""
    cleaned = _INVALID_FILENAME_RE.sub('_', str(value or ''))
    cleaned = _WHITESPACE_RE.sub(' ', cleaned).strip().rstrip('. ')
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip('. ')
    if cleaned.upper() in _WINDOWS_RESERVED_NAMES:
        cleaned = cleaned + '_'
    return cleaned


def _clean_template_separators(text: str) -> str:
    out = _WHITESPACE_RE.sub(' ', text).strip()
    while out.startswith('- ') or out.startswith(' -'):
        out = out.lstrip(' -')
    while out.endswith(' -') or out.endswith('- '):
        out = out.rstrip(' -')
    return out.strip()


def format_track_filename(
    track,
    *,
    template: str = DEFAULT_NAME_TEMPLATE,
    ext: str | None = None,
) -> str:
    """Render a safe track filename from metadata and a --name-template pattern."""
    tmpl = validate_name_template(template)
    def _get(name: str, default=''):
        if isinstance(track, dict):
            return track.get(name, default)
        return getattr(track, name, default)

    adam_id = str(_get('adam_id', '') or _get('id', '') or '').strip()
    kind = str(_get('kind', 'songs') or 'songs')
    if ext is None:
        ext = '.mp4' if kind in ('music-video', 'music-videos') else '.m4a'
    elif ext and not ext.startswith('.'):
        ext = '.' + ext

    title = str(_get('title', '') or '').strip()
    artist = str(_get('artist', '') or '').strip()
    album = str(_get('album', '') or '').strip()
    album_artist = str(_get('album_artist', '') or artist).strip()
    genre = str(_get('genre', '') or '').strip()
    raw_year = str(_get('year', '') or '').strip()
    if not raw_year:
        rel = str(_get('release_date', '') or '').strip()
        if len(rel) >= 4 and rel[:4].isdigit():
            raw_year = rel[:4]
    track_num = _get('track_number', None)
    disc_num = _get('disc_number', None)

    if tmpl == DEFAULT_NAME_TEMPLATE:
        if artist and title:
            rendered = f'{artist} - {title}'
        elif title:
            rendered = title
        elif artist and adam_id:
            rendered = f'{artist} - {adam_id}'
        else:
            rendered = artist or adam_id
    else:
        values = {
            'title': title,
            'artist': artist,
            'album': album,
            'album_artist': album_artist,
            'track': track_num,
            'disc': disc_num,
            'year': raw_year,
            'id': adam_id,
            'adam_id': adam_id,
            'genre': genre,
        }
        pieces: list[str] = []
        for literal, field_name, format_spec, conv in Formatter().parse(tmpl):
            if literal:
                pieces.append(literal)
            if field_name is None:
                continue
            val = values[field_name]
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
                pieces.append(format(val, format_spec or ''))
            except (ValueError, TypeError) as exc:
                raise ConfigError(
                    f'invalid format specifier {{{field_name}:{format_spec}}} in --name-template: {exc}',
                    template=tmpl,
                ) from exc
        rendered = _clean_template_separators(''.join(pieces))

    stem = sanitize_filename(rendered)
    if not stem:
        stem = sanitize_filename(adam_id) or 'track'
    return f'{stem}{ext}'
