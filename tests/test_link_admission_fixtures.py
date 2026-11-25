# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors
"""test.utvidelse.parity-fixtures (Python).

fixtures/entity-link/v1/link-fixtures.v1.json is written by the Swift test
EntityLinkParityFixturesTests and copied here unchanged. Every row names the
verdict Swift reaches; Python must reach the same one.
"""

import base64
import json
from pathlib import Path

import pytest

from cellprotocol.interop.identity_link import VCClaim, VCPresentation, parse_iso8601
from cellprotocol.interop.link_admission import (
    AdmissionFailure,
    EntityLinkStatusEnvelope,
    LinkStatusBook,
    StatusFailure,
    admitted_link_id,
    verify_link_admission,
)
from cellprotocol.interop.models import IdentityPublicKeyDescriptor

FILE = json.loads((Path(__file__).parent / "fixtures" / "entity-link" / "v1" / "link-fixtures.v1.json").read_text("utf-8"))


def _epoch(text: str) -> float:
    moment = parse_iso8601(text)
    assert moment is not None, text
    return moment.timestamp()


def test_the_file_is_the_one_swift_wrote() -> None:
    assert FILE["version"] == 1
    assert len(FILE["admission"]) == 13
    assert len(FILE["status"]) == 9


@pytest.mark.parametrize("row", FILE["admission"], ids=lambda row: row["id"])
def test_admission_row_gets_the_verdict_swift_names(row: dict) -> None:
    accepts = row["verifierAccepts"]
    try:
        verify_link_admission(
            VCClaim.from_wire(row["credential"]),
            VCPresentation.from_wire(row["presentation"]),
            IdentityPublicKeyDescriptor.from_wire(row["issuer"]),
            owner=IdentityPublicKeyDescriptor.from_wire(row["owner"]),
            identity_domain=FILE["identityDomain"],
            presentation_challenge=base64.b64decode(row["challenge"]),
            presentation_domain=FILE["presentationDomain"],
            now=_epoch(FILE["verifyAt"]),
            require_fresh_auth_evidence=row["requireFreshAuthEvidence"],
            fresh_auth_verifier=lambda evidence, subject, issuer: accepts,
        )
        verdict = "admitted"
    except AdmissionFailure as failure:
        verdict = failure.code
    assert verdict == row["expect"], row["description"]


@pytest.mark.parametrize("row", FILE["status"], ids=lambda row: row["id"])
def test_status_row_gets_the_verdict_swift_names(row: dict) -> None:
    owner_key = IdentityPublicKeyDescriptor.from_wire(row["ownerKey"])
    now = _epoch(row["now"])
    book = LinkStatusBook()
    try:
        book.accept(EntityLinkStatusEnvelope.from_wire(row["envelope"]), owner_key=owner_key, now=now)
        verdict = book.standing(admitted_link_id(row["credentialID"]), owner_uuid=owner_key.uuid, now=now)
    except StatusFailure as failure:
        verdict = failure.code
    assert verdict == row["expect"], row["description"]


def test_a_link_made_here_needs_no_list_and_an_admitted_one_does() -> None:
    book = LinkStatusBook()
    assert book.standing("apr-made-on-this-host", owner_uuid="owner", now=0.0) == "made_here"
    assert book.standing(admitted_link_id("credential-1"), owner_uuid="owner", now=0.0) == "no_fresh_list"
    assert LinkStatusBook.reason_code("no_fresh_list") == "linked_identity_status_list_stale"
    assert LinkStatusBook.reason_code("not_on_list") == "linked_identity_not_on_status_list"
    assert LinkStatusBook.usable("made_here") and LinkStatusBook.usable("on_fresh_list")
    assert not LinkStatusBook.usable("no_fresh_list") and not LinkStatusBook.usable("not_on_list")


def test_a_host_never_goes_back_to_an_older_list() -> None:
    fresh = next(row for row in FILE["status"] if row["id"] == "status.on-fresh-list")
    newer = next(row for row in FILE["status"] if row["id"] == "status.not-on-list")
    owner_key = IdentityPublicKeyDescriptor.from_wire(fresh["ownerKey"])
    now = _epoch(FILE["verifyAt"])
    book = LinkStatusBook()
    book.accept(EntityLinkStatusEnvelope.from_wire(newer["envelope"]), owner_key=owner_key, now=now)
    with pytest.raises(StatusFailure) as refused:
        book.accept(EntityLinkStatusEnvelope.from_wire(fresh["envelope"]), owner_key=owner_key, now=now)
    assert refused.value.code == "link_status_list_older_than_held"
    with pytest.raises(StatusFailure) as unknown:
        book.accept(EntityLinkStatusEnvelope.from_wire(fresh["envelope"]), owner_key=None, now=now)
    assert unknown.value.code == "link_status_owner_key_unknown"
