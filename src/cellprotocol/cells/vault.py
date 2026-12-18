from __future__ import annotations

import base64
import time
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from ..general_cell import FlowElement, GeneralCell
from ..value import from_json_value
from . import vault_text as vt


def _now_ms() -> int:
    return int(time.time() * 1000)


@dataclass
class VaultNoteRecord:
    id: str
    title: str
    content: str
    slug: str | None = None
    tags: list[str] = field(default_factory=list)
    createdAtEpochMs: int = field(default_factory=_now_ms)
    updatedAtEpochMs: int = field(default_factory=_now_ms)
    path: str | None = None

    def to_json(self) -> dict[str, Any]:
        encoded = {
            "id": self.id,
            "slug": self.slug,
            "title": self.title,
            "content": self.content,
            "tags": self.tags,
            "createdAtEpochMs": self.createdAtEpochMs,
            "updatedAtEpochMs": self.updatedAtEpochMs,
        }
        if self.path:
            encoded["path"] = self.path
        return encoded


NOTEBOOK_OPERATIONS = [
    "vault.note.rename",
    "vault.note.move",
    "vault.note.delete",
    "vault.note.restore",
    "vault.note.daily",
    "vault.mentions.unlinked",
    "vault.mentions.link",
    "vault.export",
    "vault.import",
]


class VaultCell(GeneralCell):
    schema_version = "haven.vault.state.v1"
    mutation_schema_version = "haven.vault.mutation.v1"

    def __init__(self, owner: Any | None = None, name: str = "Vault", uuid: str | None = None) -> None:
        super().__init__(owner=owner, name=name, uuid=uuid)
        self.notes: dict[str, VaultNoteRecord] = {}
        self.links: list[dict[str, Any]] = []
        self.operations: list[dict[str, Any]] = []
        self.trash: dict[str, dict[str, Any]] = {}
        self.state_version = 0
        self.agreement_template.add_grant("rw--", "vault")
        self._get_handlers["vault.state"] = self._get_state
        for key in [
            "vault.note.create",
            "vault.note.update",
            "vault.note.get",
            "vault.note.list",
            "vault.link.add",
            "vault.links.forward",
            "vault.links.backlinks",
            *NOTEBOOK_OPERATIONS,
        ]:
            self._set_handlers[key] = self._set_vault

    async def _get_state(self, keypath: str, requester: Any | None) -> dict[str, Any]:
        _ = keypath, requester
        return self._state_payload()

    async def _set_vault(self, keypath: str, value: Any, requester: Any | None) -> dict[str, Any]:
        payload = from_json_value(value)
        if not isinstance(payload, dict):
            return self._error(keypath, "invalid_payload", "Vault payload must be an object")
        if keypath == "vault.note.create":
            return self._create_note(payload, requester)
        if keypath == "vault.note.update":
            return self._update_note(payload, requester)
        if keypath == "vault.note.get":
            return self._get_note(payload)
        if keypath == "vault.note.list":
            return self._list_notes(payload)
        if keypath == "vault.link.add":
            return self._add_link(payload, requester)
        if keypath == "vault.links.forward":
            return self._links(payload, "fromNoteID", "toNoteID")
        if keypath == "vault.links.backlinks":
            return self._links(payload, "toNoteID", "fromNoteID")
        if keypath in NOTEBOOK_OPERATIONS:
            return self._notebook(keypath, payload, requester)
        return self._error(keypath, "unknown_operation", keypath)

    def _create_note(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        title = _string(payload.get("title"))
        content = _string(payload.get("content"))
        if not title or content is None:
            return self._error("vault.note.create", "field_errors", "title and content are required", {"title": "required", "content": "required"})
        note_id = _string(payload.get("id")) or _string(payload.get("slug")) or str(uuid4())
        if note_id in self.trash:
            return self._error("vault.note.create", "conflict", "A note with this id is in the trash", {"id": "in_trash"})
        now = _now_ms()
        note = VaultNoteRecord(
            id=note_id,
            slug=_string(payload.get("slug")),
            title=title,
            content=content,
            tags=[item for item in payload.get("tags", []) if isinstance(item, str)],
            createdAtEpochMs=now,
            updatedAtEpochMs=now,
            path=vt.normalized_path(_string(payload.get("path"))) or None,
        )
        self.notes[note.id] = note
        self._purge_expired_trash(now)
        self._resync_wiki_links(now)
        self._mutate("note.create", "note", note.id, requester)
        return {"status": "ok", "note": note.to_json()}

    def _update_note(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        note_id = _string(payload.get("id"))
        if not note_id or note_id not in self.notes:
            return self._error("vault.note.update", "not_found", "note not found")
        note = self.notes[note_id]
        if isinstance(payload.get("title"), str):
            note.title = payload["title"]
        if isinstance(payload.get("content"), str):
            note.content = payload["content"]
        if isinstance(payload.get("tags"), list):
            note.tags = [item for item in payload["tags"] if isinstance(item, str)]
        if "path" in payload:
            note.path = vt.normalized_path(_string(payload.get("path"))) or None
        now = _now_ms()
        note.updatedAtEpochMs = now
        self._purge_expired_trash(now)
        self._resync_wiki_links(now)
        self._mutate("note.update", "note", note.id, requester)
        return {"status": "ok", "note": note.to_json()}

    def _get_note(self, payload: dict[str, Any]) -> dict[str, Any]:
        note_id = _string(payload.get("id"))
        note = self.notes.get(note_id or "")
        if note is None:
            return self._error("vault.note.get", "not_found", "note not found")
        return {"status": "ok", "note": note.to_json()}

    def _list_notes(self, payload: dict[str, Any]) -> dict[str, Any]:
        notes = list(self.notes.values())
        ids = [item for item in payload.get("ids", []) if isinstance(item, str)]
        if ids:
            wanted = set(ids)
            notes = [note for note in notes if note.id in wanted]
        text = _string(payload.get("text"))
        if text:
            needle = text.lower()
            notes = [note for note in notes if needle in note.title.lower() or needle in note.content.lower()]
        if isinstance(payload.get("path"), str):
            folder = vt.normalized_path(payload["path"])
            below = payload.get("includeSubfolders") is True
            notes = [
                note
                for note in notes
                if vt.normalized_path(note.path) == folder
                or (below and (not folder or vt.normalized_path(note.path).startswith(folder + "/")))
            ]
        tags = [item for item in payload.get("tags", []) if isinstance(item, str)]
        if tags:
            required = {tag.lower() for tag in tags}
            notes = [
                note
                for note in notes
                if required.issubset({t.lower() for t in note.tags} | {t.lower() for t in vt.inline_tags(note.content)})
            ]
        sort_by = _string(payload.get("sortBy")) or "id"
        reverse = bool(payload.get("descending", False))
        notes.sort(key=lambda note: getattr(note, _sort_field(sort_by)), reverse=reverse)
        offset = int(payload.get("offset", 0) or 0)
        limit = int(payload.get("limit", len(notes)) or len(notes))
        sliced = notes[offset : offset + limit]
        return {"status": "ok", "notes": [note.to_json() for note in sliced], "count": len(sliced)}

    def _add_link(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        from_id = _string(payload.get("fromNoteID") or payload.get("from"))
        to_id = _string(payload.get("toNoteID") or payload.get("to"))
        to_ref = _string(payload.get("toRef"))
        if to_id and to_ref:
            return self._error("vault.link.add", "conflict", "Give toNoteID or toRef, not both", {"toRef": "conflict"})
        if not from_id or not (to_id or to_ref):
            return self._error("vault.link.add", "field_errors", "fromNoteID and toNoteID (or toRef) are required")
        link: dict[str, Any] = {
            "fromNoteID": from_id,
            "toNoteID": to_id or "",
            "relationship": _string(payload.get("relationship")) or "wiki",
            "createdAtEpochMs": _now_ms(),
        }
        if to_ref:
            link["toRef"] = to_ref
        existing = next((item for item in self.links if _link_key(item) == _link_key(link)), None)
        if existing is None:
            self.links.append(link)
            self._mutate("link.add", "link", f"{from_id}->{to_ref or to_id}", requester)
            return {"status": "ok", "link": link}
        return {"status": "ok", "link": existing}

    def _links(self, payload: dict[str, Any], source_key: str, target_key: str) -> dict[str, Any]:
        note_id = _string(payload.get("id") or payload.get("noteID") or payload.get("note_id"))
        if not note_id:
            return self._error("vault.links", "field_errors", "id is required")
        links = [link for link in self.links if link[source_key] == note_id]
        return {"status": "ok", "links": links, "ids": [link[target_key] for link in links]}

    # MARK: notebook operations (PDD notathvelv WP2-WP4, mirrors Swift VaultCell+Notebook)

    def _notebook(self, keypath: str, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        handler = {
            "vault.note.rename": self._rename,
            "vault.note.move": self._move,
            "vault.note.delete": self._delete,
            "vault.note.restore": self._restore,
            "vault.note.daily": self._daily,
            "vault.mentions.unlinked": self._unlinked_mentions,
            "vault.mentions.link": self._link_mention,
            "vault.export": self._export,
            "vault.import": self._import,
        }[keypath]
        return handler(payload, requester)

    def _resolve(self, target: str, source: VaultNoteRecord) -> str | None:
        wanted = vt.key(target)
        candidates = [note for note in self.notes.values() if wanted in vt.keys(note.title, note.path or "")]
        if len(candidates) <= 1:
            return candidates[0].id if candidates else None
        folder = vt.normalized_path(source.path)
        local = sorted(note.id for note in candidates if vt.normalized_path(note.path) == folder)
        if local:
            return local[0]
        return min(note.id for note in candidates)

    def _resync_wiki_links(self, now: int) -> bool:
        desired: dict[str, dict[str, Any]] = {}
        for note in self.notes.values():
            for ref in vt.wiki_references(note.content):
                external = vt.external_target(ref.target)
                if external:
                    link = {"fromNoteID": note.id, "toNoteID": "", "relationship": "wiki", "createdAtEpochMs": now,
                            "toRef": vt.WORKBENCH_PREFIX + external}
                else:
                    target_id = self._resolve(ref.target, note)
                    if not target_id or target_id == note.id:
                        continue
                    link = {"fromNoteID": note.id, "toNoteID": target_id, "relationship": "wiki", "createdAtEpochMs": now}
                desired[_link_key(link)] = link
        current = {_link_key(link): link for link in self.links}
        kept = [link for link in self.links if link["relationship"] != "wiki" or _link_key(link) in desired]
        added = [link for key, link in desired.items() if key not in current]
        changed = len(kept) != len(self.links) or bool(added)
        self.links = kept + added
        return changed

    def _unresolved_references(self) -> dict[str, list[str]]:
        result: dict[str, list[str]] = {}
        for note in self.notes.values():
            missing = {
                ref.target
                for ref in vt.wiki_references(note.content)
                if vt.external_target(ref.target) is None and self._resolve(ref.target, note) is None
            }
            if missing:
                result[note.id] = sorted(missing)
        return result

    def _purge_expired_trash(self, now: int) -> None:
        for note_id in [key for key, entry in self.trash.items() if entry["purgeAtEpochMs"] <= now]:
            del self.trash[note_id]

    def _rewrite_references(self, old_keys: set[str], new_target: str, now: int) -> list[str]:
        rewritten = []
        for note in self.notes.values():
            updated = vt.rewriting_references(note.content, old_keys, new_target)
            if updated != note.content:
                note.content = updated
                note.updatedAtEpochMs = max(now, note.updatedAtEpochMs + 1)
                rewritten.append(note.id)
        return sorted(rewritten)

    def _finish(self, operation: str, note: VaultNoteRecord, now: int, requester: Any | None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        self._purge_expired_trash(now)
        self._resync_wiki_links(now)
        current = self.notes.get(note.id, note)
        self._mutate(operation, "note", current.id, requester)
        result = current.to_json()
        result.update(extra or {})
        return _success(operation, result)

    def _note_for(self, operation: str, payload: dict[str, Any]) -> VaultNoteRecord | dict[str, Any]:
        note_id = _string(payload.get("id") or payload.get("noteID"))
        note = self.notes.get(note_id or "")
        if note is None:
            return self._error(operation, "not_found", "Note not found", {"id": "not_found"})
        return note

    def _rename(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        operation = "vault.note.rename"
        note = self._note_for(operation, payload)
        if isinstance(note, dict):
            return note
        new_title = (_string(payload.get("title")) or "").strip()
        if not new_title:
            return self._error(operation, "validation_failed", "title is required", {"title": "missing"})
        now = _now_ms()
        old_keys = set(vt.keys(note.title, note.path or ""))
        note.title = new_title
        note.updatedAtEpochMs = max(now, note.updatedAtEpochMs + 1)
        rewritten = self._rewrite_references(old_keys, new_title, now)
        return self._finish(operation, note, now, requester, {"rewrittenNoteIDs": rewritten})

    def _move(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        operation = "vault.note.move"
        note = self._note_for(operation, payload)
        if isinstance(note, dict):
            return note
        now = _now_ms()
        old_path = vt.normalized_path(note.path)
        new_path = vt.normalized_path(_string(payload.get("path")))
        rewritten: list[str] = []
        if old_path != new_path:
            note.path = new_path or None
            note.updatedAtEpochMs = max(now, note.updatedAtEpochMs + 1)
            if old_path:
                qualified = {vt.key(f"{old_path}/{note.title}")}
                rewritten = self._rewrite_references(qualified, f"{new_path}/{note.title}" if new_path else note.title, now)
        return self._finish(operation, note, now, requester, {"rewrittenNoteIDs": rewritten})

    def _delete(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        operation = "vault.note.delete"
        note = self._note_for(operation, payload)
        if isinstance(note, dict):
            return note
        now = _now_ms()
        touching = [link for link in self.links if note.id in (link["fromNoteID"], link["toNoteID"])]
        self.links = [link for link in self.links if link not in touching]
        del self.notes[note.id]
        entry = {
            "note": note.to_json(),
            "links": sorted(touching, key=_link_key),
            "deletedAtEpochMs": now,
            "purgeAtEpochMs": now + vt.TRASH_RETENTION_DAYS * vt.DAY_MS,
        }
        self.trash[note.id] = entry
        self._purge_expired_trash(now)
        self._resync_wiki_links(now)
        self._mutate(operation, "note", note.id, requester)
        return _success(operation, entry)

    def _restore(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        operation = "vault.note.restore"
        now = _now_ms()
        self._purge_expired_trash(now)
        note_id = _string(payload.get("id") or payload.get("noteID")) or ""
        entry = self.trash.get(note_id)
        if entry is None:
            return self._error(operation, "not_found", "Note not found", {"id": "not_found"})
        if note_id in self.notes:
            return self._error(operation, "conflict", "A note with this id exists again", {"id": "duplicate"})
        del self.trash[note_id]
        raw = entry["note"]
        note = VaultNoteRecord(
            id=raw["id"], title=raw["title"], content=raw["content"], slug=raw.get("slug"), tags=list(raw.get("tags", [])),
            createdAtEpochMs=raw["createdAtEpochMs"], updatedAtEpochMs=raw["updatedAtEpochMs"], path=raw.get("path"),
        )
        self.notes[note_id] = note
        for link in entry["links"]:
            if link["relationship"] == "wiki":
                continue
            other = link["toNoteID"] if link["fromNoteID"] == note_id else link["fromNoteID"]
            if link.get("toRef") or other in self.notes:
                self.links.append(link)
        self._resync_wiki_links(now)
        return self._finish(operation, note, now, requester)

    def _daily(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        operation = "vault.note.daily"
        now = _now_ms()
        date = _string(payload.get("date"))
        if not (date and _is_iso_date(date)):
            date = time.strftime("%Y-%m-%d", time.gmtime(now / 1000))
        note_id = f"daily-{date}"
        if note_id in self.notes:
            return _success(operation, self.notes[note_id].to_json())
        if note_id in self.trash:
            return self._error(operation, "in_trash", "Today's note is in the trash; restore it instead", {"id": "in_trash"})
        prefix = (_string(payload.get("titlePrefix")) or "").strip()
        note = VaultNoteRecord(
            id=note_id,
            title=f"{prefix} {date}" if prefix else date,
            content=_string(payload.get("content")) or "",
            tags=sorted({t.strip() for t in payload.get("tags", []) if isinstance(t, str) and t.strip()}),
            createdAtEpochMs=now,
            updatedAtEpochMs=now,
            path=vt.normalized_path(_string(payload.get("path"))) or None,
        )
        self.notes[note_id] = note
        return self._finish(operation, note, now, requester)

    def _unlinked_mentions(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        operation = "vault.mentions.unlinked"
        target = self._note_for(operation, payload)
        if isinstance(target, dict):
            return target
        linked_from = {link["fromNoteID"] for link in self.links if link["toNoteID"] == target.id}
        rows = []
        for note in sorted(self.notes.values(), key=lambda n: (n.title, n.id)):
            if note.id == target.id or note.id in linked_from:
                continue
            snippet = vt.mention_snippet(target.title, note.content)
            if snippet is not None:
                rows.append({"id": note.id, "title": note.title, "snippet": snippet})
        return _success(operation, {"id": target.id, "count": len(rows), "mentions": rows})

    def _link_mention(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        operation = "vault.mentions.link"
        target = self._note_for(operation, payload)
        if isinstance(target, dict):
            return target
        source = self.notes.get(_string(payload.get("fromID")) or "")
        if source is None:
            return self._error(operation, "not_found", "Note not found", {"id": "not_found"})
        updated = vt.linking_first_mention(target.title, source.content)
        if updated is None:
            return self._error(operation, "not_found", "The note no longer mentions this title", {"fromID": "no_mention"})
        now = _now_ms()
        source.content = updated
        source.updatedAtEpochMs = max(now, source.updatedAtEpochMs + 1)
        return self._finish(operation, source, now, requester)

    def _export(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        _ = requester
        notes = list(self.notes.values())
        if isinstance(payload.get("path"), str):
            folder = vt.normalized_path(payload["path"])
            if folder:
                notes = [n for n in notes if vt.normalized_path(n.path) == folder or vt.normalized_path(n.path).startswith(folder + "/")]
        files = vt.export_files([n.to_json() for n in notes])
        data = vt.zip_stored(files, _now_ms() / 1000)
        return _success("vault.export", {
            "fileName": vt.safe_file_name(_string(payload.get("fileName")) or "vault") + ".zip",
            "mimeType": "application/zip",
            "base64": base64.b64encode(data).decode("ascii"),
            "byteCount": len(data),
            "noteCount": len(files),
            "files": [{"path": f["path"]} for f in files],
        })

    def _import(self, payload: dict[str, Any], requester: Any | None) -> dict[str, Any]:
        operation = "vault.import"
        raw_files = payload.get("files") if isinstance(payload.get("files"), list) else []
        archive = payload.get("archiveBase64")
        if isinstance(archive, str):
            try:
                unpacked = vt.unzip(base64.b64decode(archive, validate=True))
            except (ValueError, TypeError):
                unpacked = None
            if unpacked is None:
                return self._error(operation, "validation_failed", "The zip file could not be read", {"archiveBase64": "unreadable_archive"})
            raw_files = list(raw_files) + unpacked
        if not raw_files and not isinstance(payload.get("files"), list):
            return self._error(operation, "validation_failed", "Expected files or archiveBase64", {"files": "missing"})
        now = _now_ms()
        created: list[str] = []
        updated: list[str] = []
        issues: list[dict[str, Any]] = []
        for raw in raw_files:
            if not isinstance(raw, dict) or not isinstance(raw.get("path"), str):
                continue
            imported = vt.imported_note(raw["path"], _string(raw.get("content")) or "")
            if imported is None:
                issues.append({"path": raw["path"], "code": "not_markdown", "message": "Only Markdown notes are imported; the file was left out."})
                continue
            existing = self.notes.get(imported["id"]) if imported["id"] else None
            if existing is None and imported["id"] is None:
                existing = next(
                    (n for n in self.notes.values()
                     if vt.normalized_path(n.path) == imported["path"] and vt.key(n.title) == vt.key(imported["title"])),
                    None,
                )
            if existing is not None:
                existing.title = imported["title"]
                existing.content = imported["content"]
                existing.tags = imported["tags"]
                existing.path = imported["path"] or None
                existing.updatedAtEpochMs = max(now, existing.updatedAtEpochMs + 1)
                updated.append(existing.id)
            else:
                note_id = imported["id"] or str(uuid4())
                if note_id in self.notes or note_id in self.trash:
                    note_id = str(uuid4())
                self.notes[note_id] = VaultNoteRecord(
                    id=note_id, title=imported["title"], content=imported["content"], tags=imported["tags"],
                    createdAtEpochMs=now, updatedAtEpochMs=now, path=imported["path"] or None,
                )
                created.append(note_id)
        self._resync_wiki_links(now)
        touched = set(created) | set(updated)
        for note_id, targets in sorted(self._unresolved_references().items()):
            if note_id in touched:
                for target in targets:
                    issues.append({"noteID": note_id, "target": target, "code": "unresolved_link",
                                   "message": "The link points to a note that is not in the vault."})
        result = {
            "created": len(created),
            "updated": len(updated),
            "createdIDs": sorted(created),
            "updatedIDs": sorted(updated),
            "linkCount": len([link for link in self.links if link["fromNoteID"] in touched]),
            "issues": issues,
        }
        if touched:
            self._mutate(operation, "import", "import", requester)
        return _success(operation, result)

    def _state_payload(self) -> dict[str, Any]:
        return {
            "status": "ready",
            "cell": self.name,
            "schemaVersion": self.schema_version,
            "stateVersion": self.state_version,
            "noteCount": len(self.notes),
            "linkCount": len(self.links),
            "note_count": len(self.notes),
            "link_count": len(self.links),
            "notes": [note.to_json() for note in sorted(self.notes.values(), key=lambda item: item.id)],
            "links": list(self.links),
            "trash": [self.trash[key] for key in sorted(self.trash)],
            "operations": list(self.operations),
            "updatedAtEpochMs": _now_ms(),
        }

    def _mutate(self, operation: str, record_kind: str, record_id: str, requester: Any | None) -> None:
        self.state_version += 1
        event = {
            "schemaVersion": self.mutation_schema_version,
            "stateVersion": self.state_version,
            "operation": operation,
            "recordKind": record_kind,
            "recordID": record_id,
            "result": "ok",
            "emittedAtEpochMs": _now_ms(),
        }
        self.operations.append(event)
        self.push_flow_element(
            FlowElement(title="VaultMutationEvent", content=event, topic="vault.mutation", origin=self.uuid)
        )
        _ = requester

    def _error(self, operation: str, code: str, message: str, field_errors: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "status": "error",
            "operation": operation,
            "code": code,
            "message": message,
            "field_errors": field_errors or {},
        }


def _success(operation: str, result: Any) -> dict[str, Any]:
    return {"status": "ok", "operation": operation, "result": result}


def _link_key(link: dict[str, Any]) -> str:
    if link.get("toRef"):
        return f"{link['fromNoteID']}|{link['relationship']}|ref:{link['toRef']}"
    return f"{link['fromNoteID']}|{link['relationship']}|{link['toNoteID']}"


def _is_iso_date(text: str) -> bool:
    parts = text.split("-")
    return len(parts) == 3 and [len(p) for p in parts] == [4, 2, 2] and all(p.isdigit() for p in parts)


def _string(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _sort_field(sort_by: str) -> str:
    return {
        "id": "id",
        "title": "title",
        "createdAt": "createdAtEpochMs",
        "updatedAt": "updatedAtEpochMs",
    }.get(sort_by, "id")
