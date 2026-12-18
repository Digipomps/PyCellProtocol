"""test.hvelv.interop-fixtures (Python): the vault text rules match Swift exactly.

fixtures/vault/vault_notebook_text.v1.json is copied unchanged from CellProtocol
Tests/CellBaseTests/Fixtures/VaultNotebook/ (written by VaultNotebookFixtureTests).
"""

import base64
import json
from pathlib import Path

from cellprotocol.cells import vault_text as vt

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "vault" / "vault_notebook_text.v1.json").read_text("utf-8"))


def test_schema_and_constants():
    assert FIXTURE["schema"] == "haven.vault.notebook.fixtures.v1"
    assert FIXTURE["workbenchPrefix"] == vt.WORKBENCH_PREFIX
    assert FIXTURE["trashRetentionDays"] == vt.TRASH_RETENTION_DAYS


def test_wiki_references_external_and_outside_links():
    for case in FIXTURE["wikiReferences"]:
        refs = vt.wiki_references(case["text"])
        assert [r.to_json() for r in refs] == case["references"], case["text"]
        assert [vt.external_target(r.target) for r in refs] == case["external"], case["text"]
        assert vt.text_outside_links(case["text"]) == case["outsideLinks"], case["text"]


def test_paths_and_keys():
    for case in FIXTURE["normalizedPath"]:
        assert vt.normalized_path(case["input"]) == case["normalized"], case
    for case in FIXTURE["keys"]:
        assert vt.keys(case["title"], case["path"]) == case["keys"], case


def test_rewriting_references():
    for case in FIXTURE["rewritingReferences"]:
        assert vt.rewriting_references(case["text"], set(case["oldKeys"]), case["newTarget"]) == case["output"], case


def test_mentions_and_linking():
    for case in FIXTURE["mentions"]:
        assert vt.mention_snippet(case["title"], case["text"]) == case["snippet"], case
        assert vt.linking_first_mention(case["title"], case["text"]) == case["linked"], case


def test_inline_tags():
    for case in FIXTURE["inlineTags"]:
        assert vt.inline_tags(case["text"]) == case["tags"], case


def test_file_names_export_import():
    for case in FIXTURE["safeFileName"]:
        assert vt.safe_file_name(case["title"]) == case["fileName"], case
    assert vt.export_files(FIXTURE["export"]["notes"]) == FIXTURE["export"]["files"]
    for case in FIXTURE["import"]:
        assert vt.imported_note(case["path"], case["content"]) == case["note"], case["path"]


def test_zip_is_byte_identical():
    zf = FIXTURE["zip"]
    assert vt.zip_base64(zf["files"]) == zf["base64"]
    assert vt.crc32(zf["files"][0]["content"].encode("utf-8")) == zf["crc32OfFirst"]
    assert vt.unzip_stored(base64.b64decode(zf["base64"])) == zf["files"]


def test_unzip_of_a_deflate_zip_matches_swift():
    case = FIXTURE["unzip"]
    assert vt.unzip(base64.b64decode(case["base64"])) == case["files"]
