"""Pure vault note rules, mirrored from Swift CellBase ``VaultNoteText`` and ``VaultArchive``.

PDD notathvelv WP6 (test.hvelv.interop-fixtures). Every function here must give
the same answer as Swift for ``tests/fixtures/vault/vault_notebook_text.v1.json``,
which is copied unchanged from CellProtocol
``Tests/CellBaseTests/Fixtures/VaultNotebook/``.
"""

from __future__ import annotations

import base64
import io
import struct
import time
import zipfile
import zlib
from dataclasses import dataclass
from typing import Any

WORKBENCH_PREFIX = "wb:"
TRASH_RETENTION_DAYS = 30
DAY_MS = 86_400_000


@dataclass
class WikiReference:
    target: str
    heading: str | None
    alias: str | None
    start: int
    end: int

    def to_json(self) -> dict[str, Any]:
        return {"target": self.target, "heading": self.heading, "alias": self.alias}


def _strip_spaces(text: str) -> str:
    # Swift .whitespaces: spaces and tabs, not newlines.
    return text.strip(" \t\u00a0")


def _bracket_spans(text: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    search = 0
    while True:
        open_at = text.find("[[", search)
        if open_at < 0:
            break
        close_at = text.find("]]", open_at + 2)
        if close_at < 0:
            break
        inner = text[open_at + 2 : close_at]
        if "\n" in inner or "[[" in inner:
            search = open_at + 2
            continue
        spans.append((open_at, close_at + 2, inner))
        search = close_at + 2
    return spans


def wiki_references(text: str) -> list[WikiReference]:
    result: list[WikiReference] = []
    for start, end, inner in _bracket_spans(text):
        body = inner
        alias = None
        if "|" in body:
            bar = body.index("|")
            alias = _strip_spaces(body[bar + 1 :])
            body = body[:bar]
        heading = None
        if "#" in body:
            hash_at = body.index("#")
            heading = _strip_spaces(body[hash_at + 1 :])
            body = body[:hash_at]
        target = _strip_spaces(body)
        if not target:
            continue
        result.append(WikiReference(target, heading, alias, start, end))
    return result


def external_target(target: str) -> str | None:
    if not target.lower().startswith(WORKBENCH_PREFIX):
        return None
    ident = _strip_spaces(target[len(WORKBENCH_PREFIX) :])
    return ident or None


def normalized_path(raw: str | None) -> str:
    if raw is None:
        return ""
    parts = [_strip_spaces(part) for part in raw.split("/") if part]
    return "/".join(part for part in parts if part and part not in (".", ".."))


def key(text: str) -> str:
    return _strip_spaces(text).lower()


def keys(title: str, path: str) -> list[str]:
    t = key(title)
    p = normalized_path(path)
    return [t] if not p else [t, key(f"{p}/{_strip_spaces(title)}")]


def rewriting_references(text: str, old_keys: set[str], new_target: str) -> str:
    refs = [ref for ref in wiki_references(text) if key(ref.target) in old_keys]
    output = text
    for ref in reversed(refs):
        replacement = "[[" + new_target
        if ref.heading:
            replacement += "#" + ref.heading
        if ref.alias:
            replacement += "|" + ref.alias
        replacement += "]]"
        output = output[: ref.start] + replacement + output[ref.end :]
    return output


def text_outside_links(text: str) -> str:
    output = text
    for start, end, _ in reversed(_bracket_spans(text)):
        output = output[:start] + " " * (end - start) + output[end:]
    return output


def _is_word(ch: str) -> bool:
    return ch.isalpha() or ch.isnumeric() or ch == "_"


def _is_tag_char(ch: str) -> bool:
    return _is_word(ch) or ch in "-/"


def _find_whole_phrase(needle: str, haystack: str) -> int | None:
    lowered = haystack.lower()
    wanted = needle.lower()
    search = 0
    while True:
        found = lowered.find(wanted, search)
        if found < 0:
            return None
        end = found + len(wanted)
        before_ok = found == 0 or not _is_word(haystack[found - 1])
        after_ok = end == len(haystack) or not _is_word(haystack[end])
        if before_ok and after_ok:
            return found
        search = end


def mention_snippet(title: str, text: str) -> str | None:
    needle = _strip_spaces(title)
    if len(needle) < 3:
        return None
    haystack = text_outside_links(text)
    found = _find_whole_phrase(needle, haystack)
    if found is None:
        return None
    end = found + len(needle)
    start = max(0, found - 40)
    stop = min(len(haystack), end + 40)
    core = " ".join(part for part in haystack[start:stop].replace("\t", " ").replace("\n", " ").split(" ") if part)
    return ("…" if start > 0 else "") + core + ("…" if stop < len(haystack) else "")


def linking_first_mention(title: str, text: str) -> str | None:
    needle = _strip_spaces(title)
    if len(needle) < 3:
        return None
    haystack = text_outside_links(text)
    found = _find_whole_phrase(needle, haystack)
    if found is None:
        return None
    end = found + len(needle)
    wording = text[found:end]
    link = f"[[{needle}]]" if wording == needle else f"[[{needle}|{wording}]]"
    return text[:found] + link + text[end:]


def inline_tags(text: str) -> list[str]:
    plain = text_outside_links(text)
    tags: list[str] = []
    previous = "\n"
    index = 0
    while index < len(plain):
        ch = plain[index]
        if ch == "#" and not _is_word(previous) and previous != "#":
            end = index + 1
            while end < len(plain) and _is_tag_char(plain[end]):
                end += 1
            tag = plain[index + 1 : end]
            if tag and any(not c.isnumeric() for c in tag):
                tags.append(tag)
            previous = plain[end - 1] if end > 0 else ch
            index = end
            continue
        previous = ch
        index += 1
    return tags


# MARK: archive

_FORBIDDEN = set('/\\:*?"<>|#^[]')


def safe_file_name(title: str) -> str:
    cleaned = "".join("-" if c in _FORBIDDEN else c for c in title).strip()
    return cleaned or "Uten tittel"


def _yaml_scalar(value: str) -> str:
    needs = (not value) or any(c in ":#[]{},\"'&*!|>%@`" for c in value) or value.startswith(" ") or value.endswith(" ")
    if not needs:
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def markdown(note: dict[str, Any], file_title: str | None = None) -> str:
    lines = ["---", f"id: {_yaml_scalar(note['id'])}"]
    if file_title is not None and file_title != note["title"]:
        lines.append(f"title: {_yaml_scalar(note['title'])}")
    tags = note.get("tags") or []
    if tags:
        lines.append("tags: [" + ", ".join(_yaml_scalar(t) for t in tags) + "]")
    lines.append("---")
    return "\n".join(lines) + "\n" + note.get("content", "")


def export_files(notes: list[dict[str, Any]]) -> list[dict[str, str]]:
    used: set[str] = set()
    files: list[dict[str, str]] = []
    for note in sorted(notes, key=lambda n: (n.get("path") or "", n["title"], n["id"])):
        folder = normalized_path(note.get("path"))
        base = safe_file_name(note["title"])
        name = base
        counter = 2
        while key(f"{folder}/{name}" if folder else name) in used:
            name = f"{base} ({counter})"
            counter += 1
        relative = f"{folder}/{name}.md" if folder else f"{name}.md"
        used.add(key(f"{folder}/{name}" if folder else name))
        files.append({"path": relative, "content": markdown(note, file_title=name)})
    return files


def _unquote(value: str) -> str:
    if len(value) >= 2 and ((value[0] == value[-1] == '"') or (value[0] == value[-1] == "'")):
        return value[1:-1]
    return value


def _unquote_yaml(value: str) -> str:
    if not (len(value) >= 2 and value[0] == '"' and value[-1] == '"'):
        return _unquote(value)
    output = []
    escaped = False
    for ch in value[1:-1]:
        if escaped:
            output.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        else:
            output.append(ch)
    return "".join(output)


def split_front_matter(content: str) -> tuple[str | None, str | None, list[str], str]:
    normalized = content.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return None, None, [], normalized
    rest = normalized[4:]
    end = rest.find("\n---\n")
    if end >= 0:
        yaml, body = rest[:end], rest[end + 5 :]
    elif rest.endswith("\n---"):
        end = rest.rfind("\n---")
        yaml, body = rest[:end], rest[end + 4 :]
    else:
        return None, None, [], normalized
    ident = title = None
    tags: list[str] = []
    kept: list[str] = []
    in_list = False
    for line in yaml.split("\n"):
        trimmed = _strip_spaces(line)
        if in_list and trimmed.startswith("- "):
            tags.append(_unquote(trimmed[2:]))
            continue
        in_list = False
        low = trimmed.lower()
        if low.startswith("id:"):
            ident = _unquote_yaml(_strip_spaces(trimmed[3:])) or None
        elif low.startswith("title:"):
            title = _unquote_yaml(_strip_spaces(trimmed[6:])) or None
        elif low.startswith("tags:"):
            value = _strip_spaces(trimmed[5:])
            if not value:
                in_list = True
            else:
                inner = value[1:-1] if value.startswith("[") and value.endswith("]") else value
                tags.extend(_unquote(_strip_spaces(part)) for part in inner.split(","))
        elif trimmed:
            kept.append(line)
    if kept:
        body = "---\n" + "\n".join(kept) + "\n---\n" + body
    cleaned = [t[1:] if t.startswith("#") else t for t in tags]
    return ident, title, [t for t in cleaned if t], body


def imported_note(path: str, content: str) -> dict[str, Any] | None:
    normalized = normalized_path(path)
    if not normalized.lower().endswith(".md"):
        return None
    components = normalized.split("/")
    file_name = components.pop()
    file_title = _strip_spaces(file_name[:-3])
    ident, front_title, tags, body = split_front_matter(content)
    title = _strip_spaces(front_title if front_title is not None else file_title)
    if not title:
        return None
    unique = sorted({_strip_spaces(t) for t in tags if _strip_spaces(t)})
    return {"id": ident, "title": title, "path": "/".join(components), "content": body, "tags": unique}


# MARK: zip (stored, no compression), byte-identical to Swift VaultArchive.zip

def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _dos_date_time(epoch_seconds: float) -> tuple[int, int]:
    t = time.gmtime(epoch_seconds)
    year = max(1980, t.tm_year)
    dos_time = (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec // 2)
    dos_date = ((year - 1980) << 9) | (t.tm_mon << 5) | t.tm_mday
    return dos_time & 0xFFFF, dos_date & 0xFFFF


def zip_stored(files: list[dict[str, str]], modified_epoch_seconds: float = 0) -> bytes:
    dos_time, dos_date = _dos_date_time(modified_epoch_seconds)
    local = bytearray()
    central = bytearray()
    for entry in files:
        name = entry["path"].encode("utf-8")
        data = entry["content"].encode("utf-8")
        crc = crc32(data)
        offset = len(local)
        local += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0800, 0, dos_time, dos_date, crc, len(data), len(data), len(name), 0)
        local += name + data
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0x0800, 0, dos_time, dos_date, crc, len(data), len(data), len(name), 0, 0, 0, 0, 0, offset
        )
        central += name
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(files), len(files), len(central), len(local), 0)
    return bytes(local + central + end)


def unzip_stored(data: bytes) -> list[dict[str, str]] | None:
    files: list[dict[str, str]] = []
    at = 0
    while at + 30 <= len(data) and struct.unpack_from("<I", data, at)[0] == 0x04034B50:
        method = struct.unpack_from("<H", data, at + 8)[0]
        size = struct.unpack_from("<I", data, at + 18)[0]
        name_len, extra_len = struct.unpack_from("<HH", data, at + 26)
        if method != 0:
            return None
        start = at + 30 + name_len + extra_len
        if start + size > len(data):
            return None
        name = data[at + 30 : at + 30 + name_len].decode("utf-8")
        files.append({"path": name, "content": data[start : start + size].decode("utf-8")})
        at = start + size
    return files


def zip_base64(files: list[dict[str, str]], modified_epoch_seconds: float = 0) -> str:
    return base64.b64encode(zip_stored(files, modified_epoch_seconds)).decode("ascii")


def unzip(data: bytes) -> list[dict[str, str]] | None:
    """Any ordinary zip (stored or DEFLATE), like Swift ``VaultArchive.unzip``: folders,
    ``__MACOSX/`` and dot-file components are left out, a single shared top folder is
    dropped, and entries that are not UTF-8 come back with empty content."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        entries = []
        for info in archive.infolist():
            name = info.filename
            components = [c for c in name.split("/") if c]
            if name.endswith("/") or any(c.startswith(".") or c == "__MACOSX" for c in components):
                continue
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                return None
            entries.append((name, archive.read(info)))
    except (zipfile.BadZipFile, OSError, ValueError, zlib.error):
        return None
    tops = {name.split("/")[0] for name, _ in entries}
    drop_top = len(tops) == 1 and all("/" in name for name, _ in entries)
    files = []
    for name, body in entries:
        path = name.split("/", 1)[1] if drop_top else name
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            text = ""
        files.append({"path": path, "content": text})
    return files
