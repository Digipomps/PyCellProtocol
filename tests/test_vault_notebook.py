"""PDD notathvelv WP6: Python VaultCell notebook operations behave like Swift VaultNotebookTests."""

import asyncio
import base64

import pytest

from cellprotocol.cells import VaultCell
from cellprotocol.cells import vault_text as vt
from cellprotocol.identity import InMemoryIdentityVault

import json
from pathlib import Path

FIXTURE_ZIP = json.loads((Path(__file__).parent / "fixtures" / "vault" / "vault_notebook_text.v1.json").read_text("utf-8"))["unzip"]["base64"]


@pytest.fixture
def env():
    async def make():
        owner = await InMemoryIdentityVault().identity("owner")
        return owner, VaultCell(owner=owner)

    return asyncio.run(make())


def run(coro):
    return asyncio.run(coro)


def call(env, key, value):
    owner, cell = env
    return run(cell.set(key, value, owner))


def ok(env, key, value):
    response = call(env, key, value)
    assert response["status"] == "ok", response
    return response.get("result", response)


def create(env, note_id, title, content="", path=None, tags=None):
    payload = {"id": note_id, "title": title, "content": content, "tags": tags or []}
    if path is not None:
        payload["path"] = path
    ok(env, "vault.note.create", payload)


def update(env, note_id, content):
    ok(env, "vault.note.update", {"id": note_id, "content": content})


def state(env):
    owner, cell = env
    return run(cell.get("vault.state", owner))


def edges(env, relationship="wiki"):
    return sorted(
        f"{l['fromNoteID']}>ref:{l['toRef']}" if l.get("toRef") else f"{l['fromNoteID']}>{l['toNoteID']}"
        for l in state(env)["links"]
        if l["relationship"] == relationship
    )


def content(env, note_id):
    return ok(env, "vault.note.get", {"id": note_id})["note"]["content"]


def test_wiki_links_follow_the_text(env):
    create(env, "a", "Aktør-nettverksteori")
    create(env, "b", "Latour 2005")
    create(env, "c", "Utkast", "Se [[Latour 2005]] og [[aktør-nettverksteori|ANT]] og [[Finnes ikke]].")
    assert edges(env) == ["c>a", "c>b"]
    update(env, "c", "Bare [[Latour 2005#Kapittel 1]] nå.")
    assert edges(env) == ["c>b"]
    create(env, "d", "Finnes ikke")
    update(env, "c", "[[Latour 2005]] [[Finnes ikke]]")
    assert edges(env) == ["c>b", "c>d"]


def test_hand_made_and_workbench_links(env):
    create(env, "a", "A", "Se [[wb:HD-0741]].")
    create(env, "b", "B", "ingen lenker")
    ok(env, "vault.link.add", {"fromNoteID": "b", "toNoteID": "a", "relationship": "related"})
    update(env, "b", "fortsatt ingen lenker")
    assert edges(env, "related") == ["b>a"]
    assert edges(env) == ["a>ref:wb:HD-0741"]
    ok(env, "vault.link.add", {"fromNoteID": "a", "toRef": "wb:P-sara", "relationship": "workbench"})
    assert edges(env, "workbench") == ["a>ref:wb:P-sara"]
    assert call(env, "vault.link.add", {"fromNoteID": "a", "toNoteID": "a", "toRef": "wb:x"})["status"] == "error"


def test_rename_rewrites_links_keeping_heading_and_alias(env):
    create(env, "t", "Unik representasjon")
    create(env, "u", "Bruker", "[[Unik representasjon]], [[unik representasjon#Kilder|kildene]] og [[Annet]]")
    result = ok(env, "vault.note.rename", {"id": "t", "title": "Unik representasjon av personer"})
    assert result["title"] == "Unik representasjon av personer"
    assert result["rewrittenNoteIDs"] == ["u"]
    assert content(env, "u") == "[[Unik representasjon av personer]], [[Unik representasjon av personer#Kilder|kildene]] og [[Annet]]"
    assert edges(env) == ["u>t"]


def test_move_to_folder_and_list_by_folder(env):
    create(env, "a", "A", path="Lesenotater")
    create(env, "b", "B", "[[Lesenotater/A]]", path="/Utkast//")
    create(env, "c", "C", path="Lesenotater/2025")
    assert next(n for n in state(env)["notes"] if n["id"] == "b")["path"] == "Utkast"
    moved = ok(env, "vault.note.move", {"id": "a", "path": "Begreper"})
    assert moved["path"] == "Begreper"
    assert content(env, "b") == "[[Begreper/A]]"
    assert edges(env) == ["b>a"]
    assert ok(env, "vault.note.list", {"path": "Lesenotater"})["count"] == 0
    assert ok(env, "vault.note.list", {"path": "Lesenotater", "includeSubfolders": True})["count"] == 1
    assert ok(env, "vault.note.list", {"path": ""})["count"] == 0


def test_delete_to_trash_and_restore(env):
    create(env, "a", "A")
    create(env, "b", "B", "[[A]]")
    ok(env, "vault.link.add", {"fromNoteID": "a", "toNoteID": "b", "relationship": "related"})
    trashed = ok(env, "vault.note.delete", {"id": "a"})
    assert trashed["purgeAtEpochMs"] - trashed["deletedAtEpochMs"] == vt.TRASH_RETENTION_DAYS * vt.DAY_MS
    snapshot = state(env)
    assert [n["id"] for n in snapshot["notes"]] == ["b"]
    assert [t["note"]["id"] for t in snapshot["trash"]] == ["a"]
    assert snapshot["links"] == []
    assert call(env, "vault.note.create", {"id": "a", "title": "Ny", "content": ""})["status"] == "error"
    ok(env, "vault.note.restore", {"id": "a"})
    snapshot = state(env)
    assert sorted(n["id"] for n in snapshot["notes"]) == ["a", "b"]
    assert snapshot["trash"] == []
    assert edges(env) == ["b>a"]
    assert edges(env, "related") == ["a>b"]


def test_unlinked_mentions_and_linking_one(env):
    create(env, "t", "Unik representasjon")
    create(env, "m", "Metode", "Vi spør om unik representasjon av personer.")
    create(env, "l", "Lenket", "[[Unik representasjon]] og unik representasjon igjen")
    create(env, "w", "Ord", "Ikke unikrepresentasjon.")
    mentions = ok(env, "vault.mentions.unlinked", {"id": "t"})
    assert [row["id"] for row in mentions["mentions"]] == ["m"]
    ok(env, "vault.mentions.link", {"id": "t", "fromID": "m"})
    assert content(env, "m") == "Vi spør om [[Unik representasjon|unik representasjon]] av personer."
    assert edges(env) == ["l>t", "m>t"]


def test_daily_note_once_per_day(env):
    first = ok(env, "vault.note.daily", {"date": "2026-12-18", "titlePrefix": "Dagbok", "path": "Dagbok"})
    assert (first["id"], first["title"], first["path"]) == ("daily-2026-12-18", "Dagbok 2026-12-18", "Dagbok")
    update(env, "daily-2026-12-18", "skrevet")
    again = ok(env, "vault.note.daily", {"date": "2026-12-18", "titlePrefix": "Dagbok"})
    assert again["content"] == "skrevet"
    assert len(state(env)["notes"]) == 1


def test_export_then_import_round_trips(env):
    create(env, "a", "Latour 2005", "Om [[ANT]] #lesing", path="Lesenotater", tags=["kilde"])
    create(env, "b", "ANT", "Begrep", path="Begreper")
    create(env, "c", "Samme navn", "1", path="X")
    create(env, "d", "Samme navn", "2", path="X")
    export = ok(env, "vault.export", {"fileName": "hvelv"})
    assert export["fileName"] == "hvelv.zip"
    files = vt.unzip_stored(base64.b64decode(export["base64"]))
    assert sorted(f["path"] for f in files) == ["Begreper/ANT.md", "Lesenotater/Latour 2005.md", "X/Samme navn (2).md", "X/Samme navn.md"]
    latour = next(f for f in files if f["path"] == "Lesenotater/Latour 2005.md")
    assert latour["content"] == "---\nid: a\ntags: [kilde]\n---\nOm [[ANT]] #lesing"

    owner, _ = env
    other = (owner, VaultCell(owner=owner))
    result = ok(other, "vault.import", {"files": files})
    assert result["created"] == 4

    def summary(s):
        return sorted(f"{n['id']}|{n.get('path') or ''}|{n['title']}|{','.join(n['tags'])}|{n['content']}" for n in s["notes"])

    assert summary(state(other)) == summary(state(env))
    assert edges(other) == edges(env)


def test_import_of_an_obsidian_folder(env):
    files = [
        {"path": "Master/Lesing/Habermas.md", "content": "---\ntags:\n  - kilde\naliases: [H]\n---\nSe [[Metode]] og [[Mangler]]. #teori"},
        {"path": "Master/Metode.md", "content": "# Metode\nIngen tagger her, bare overskrift."},
        {"path": "Master/bilder/figur.png", "content": ""},
    ]
    result = ok(env, "vault.import", {"files": files})
    assert result["created"] == 2
    assert sorted(issue["code"] for issue in result["issues"]) == ["not_markdown", "unresolved_link"]
    notes = state(env)["notes"]
    habermas = next(n for n in notes if n["title"] == "Habermas")
    assert habermas["path"] == "Master/Lesing"
    assert habermas["tags"] == ["kilde"]
    assert habermas["content"].startswith("---\naliases: [H]\n---\n")
    assert ok(env, "vault.note.list", {"tags": ["teori"]})["count"] == 1
    assert len(edges(env)) == 1
    again = ok(env, "vault.import", {"files": files})
    assert (again["created"], again["updated"]) == (0, 2)


def test_import_of_a_zipped_obsidian_vault(env):
    archive = FIXTURE_ZIP
    result = ok(env, "vault.import", {"archiveBase64": archive})
    assert result["created"] == 4
    habermas = next(n for n in state(env)["notes"] if n["title"] == "Habermas")
    assert habermas["path"] == "Lesing"
    assert len(edges(env)) == 1
    assert call(env, "vault.import", {"archiveBase64": "aGVp"})["status"] == "error"
