"""Localized text lookup as HavenCoreSchemas does it.

`resolve_text` is `LocalizationDefaults.resolveText`
(`commons/schemas/haven.core/Sources/HavenCoreSchemas/LocalizationContracts.swift`):
the language asked for, its base language, then the fallback order, then the
first language in sorted order. Keys are read in sorted order, so when two
keys normalize to the same language the same one wins in every runtime.

`is_valid_label_locale` is `GroupLabelLocale.isValid` (CellBase
`GroupLabels.swift`): the language tags a label may be keyed by.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping, Optional

DEFAULT_REQUIRED_LOCALES = ("nb-NO", "en-US")
FALLBACK_LOCALES = ("nb-NO", "nb", "en-US", "en")

# Unicode White_Space: `CharacterSet.whitespacesAndNewlines`.
_WHITE_SPACE = frozenset(
    [0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B),
     0x2028, 0x2029, 0x202F, 0x205F, 0x3000]
)


def _trim(text: str) -> str:
    start, end = 0, len(text)
    while start < end and ord(text[start]) in _WHITE_SPACE:
        start += 1
    while end > start and ord(text[end - 1]) in _WHITE_SPACE:
        end -= 1
    return text[start:end]


def normalized_locale(locale: Optional[str]) -> Optional[str]:
    """`LocalizationDefaults.normalizedLocale`: trimmed, or None when empty."""
    if locale is None:
        return None
    trimmed = _trim(locale)
    return trimmed or None


def _unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        trimmed = _trim(value)
        if not trimmed or trimmed in seen:
            continue
        seen.add(trimmed)
        out.append(trimmed)
    return out


def candidate_locales(requested: Optional[str], fallback_locales: Iterable[str] = FALLBACK_LOCALES) -> list[str]:
    candidates: list[str] = []
    requested = normalized_locale(requested)
    if requested is not None:
        candidates.append(requested)
        # Swift `split(separator: "-").first` drops empty pieces.
        base = next((piece for piece in requested.split("-") if piece), None)
        if base is not None:
            candidates.append(base)
    candidates.extend(fallback_locales)
    return _unique(candidates)


@dataclass(frozen=True)
class ResolvedLocalizedText:
    value: str
    requested_locale: Optional[str]
    resolved_locale: Optional[str]
    fallback_used: bool


def resolve_text(
    values: Mapping[str, str],
    requested_locale: Optional[str],
    fallback_locales: Iterable[str] = FALLBACK_LOCALES,
    fallback_value: Optional[str] = None,
) -> Optional[ResolvedLocalizedText]:
    """`LocalizationDefaults.resolveText`, with the keys read in sorted order."""
    normalized: dict[str, str] = {}
    for key in sorted(values):
        value = values[key]
        normalized_key = normalized_locale(key)
        if normalized_key is None or not _trim(value) or normalized_key in normalized:
            continue
        normalized[normalized_key] = value

    requested = normalized_locale(requested_locale)
    for candidate in candidate_locales(requested, fallback_locales):
        if candidate in normalized:
            return ResolvedLocalizedText(normalized[candidate], requested, normalized_locale(candidate),
                                         candidate != requested)
    if normalized:
        first = sorted(normalized)[0]
        return ResolvedLocalizedText(normalized[first], requested, normalized_locale(first), first != requested)
    if fallback_value is None:
        return None
    return ResolvedLocalizedText(fallback_value, requested, None, True)


LABEL_LOCALE_MAXIMUM_LENGTH = 35


def _is_ascii_letter(char: str) -> bool:
    return "a" <= char <= "z" or "A" <= char <= "Z"


def _is_ascii_digit(char: str) -> bool:
    return "0" <= char <= "9"


def is_valid_label_locale(tag: str) -> bool:
    """`GroupLabelLocale.isValid`: two or three ASCII letters, then any number
    of `-` and one to eight ASCII letters or digits. Checked as given."""
    data = tag.encode("utf-8")
    if len(data) > LABEL_LOCALE_MAXIMUM_LENGTH:
        return False
    if not tag.isascii():
        return False
    parts = tag.split("-")
    first = parts[0]
    if not 2 <= len(first) <= 3 or not all(_is_ascii_letter(c) for c in first):
        return False
    return all(1 <= len(part) <= 8 and all(_is_ascii_letter(c) or _is_ascii_digit(c) for c in part)
               for part in parts[1:])
