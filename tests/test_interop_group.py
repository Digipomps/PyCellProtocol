"""test.interop.group (Python): group entities reproduce Swift byte for byte.

Every `group.*` case in fixtures/interop/v1 (copied from CellProtocol) is run
through `cellprotocol.interop.group`: the canonical bytes, their SHA-256
where the type gives it a meaning, the verdict, the signature of a ledger
head and the derived values under `related`. A case whose type this test does
not know fails; nothing is skipped.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cellprotocol.interop import group as g
from cellprotocol.interop import verify as v
from cellprotocol.interop.canonical import canonical_json
from cellprotocol.interop.identity_link import parse_iso8601
from cellprotocol.interop.models import IdentityPublicKeyDescriptor

FIXTURES = Path(__file__).parent / "fixtures" / "interop" / "v1"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
GROUP_ENTRIES = [entry for entry in MANIFEST["cases"] if entry["flow"] == "group"]
CASES = {entry["id"]: json.loads((FIXTURES / entry["file"]).read_text(encoding="utf-8")) for entry in GROUP_ENTRIES}
PARTY = {p["name"]: IdentityPublicKeyDescriptor.from_wire(p["descriptor"]) for p in MANIFEST["parties"]}
SEEDS = {p["name"]: bytes.fromhex(p["seedHex"]) for p in MANIFEST["parties"]}


def _b(text: str) -> bytes:
    return base64.b64decode(text)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@pytest.fixture(scope="module")
def table_digest() -> str:
    return g.text_rules_table_sha256_hex()


# ---------------------------------------------------------------------------
# One handler per fixture type: (canonical bytes, verdict, related checks)
# ---------------------------------------------------------------------------


def _definition(case, encoded):
    definition = g.GroupDefinition.decode(encoded)
    related = case.get("related", {})
    derived = {
        "definitionHashBase64": lambda: _b64(definition.definition_hash()),
        "expectedSealHashBase64": lambda: _b64(definition.expected_seal_hash()),
        "ownerContext": lambda: definition.anchor.owner_context,
        "custodianContext": lambda: definition.anchor.custodian_context,
        "groupEndpoint": lambda: definition.names.group_endpoint,
        "vaultEndpoint": lambda: definition.names.vault_endpoint,
        "foldedDisplayName": lambda: definition.folded_display_name,
    }
    return definition.canonical_file_data(), g.definition_verdict(encoded), {k: derived[k]() for k in related}


def _definition_refused(case, encoded):
    return encoded, g.definition_verdict(encoded), {}


def _definition_hash(case, encoded):
    definition = g.GroupDefinition.decode(encoded)
    return definition.definition_hash_input(), "valid", {"definitionHashBase64": _b64(definition.definition_hash())}


def _seal(case, encoded):
    definition = g.GroupDefinition.decode(encoded)
    return definition.unsigned_seal().canonical_payload(), "valid", {
        "expectedSealHashBase64": _b64(definition.expected_seal_hash()),
        "initialPolicyHashBase64": _b64(definition.initial_policy().policy_hash()),
    }


def _names(case, encoded):
    obj = json.loads(encoded)
    names = g.GroupNames(obj["group"], obj["vault"])
    anchor = g.GroupAnchor(case["related"]["anchorID"])
    if case["id"].endswith(".derived"):
        assert g.GroupNames.derived_from(anchor) == names
    return canonical_json(names.to_wire()), g.names_verdict(encoded), {
        "anchorID": anchor.id, "groupEndpoint": names.group_endpoint, "vaultEndpoint": names.vault_endpoint,
    }


def _names_refused(case, encoded):
    return encoded, g.names_verdict(encoded), {}


def _catalogue(case, encoded):
    catalogue = g.GroupRoleCatalogue.from_wire(json.loads(encoded))
    return canonical_json(catalogue.to_wire()), "valid", {
        "allowsStudent": str(catalogue.allows("student")).lower(),
        "allowsModerator": str(catalogue.allows("moderator")).lower(),
    }


def _challenge(case, encoded):
    obj = json.loads(encoded)
    fields = (_b(obj["proposalHash"]), obj["decision"], obj["approverUUID"], _b(obj["nonce"]))
    return g.approval_challenge_message(*fields), "valid", {"challengeBase64": _b64(g.approval_challenge(*fields))}


def _proposal_event(case, encoded):
    event = g.GroupProposalEvent.from_wire(json.loads(encoded))
    assert event.to_json_bytes() == encoded
    return event.hash_input(), "valid", {"eventHashBase64": _b64(event.event_hash())}


def _display_name(case, encoded):
    return g.fold_display_name(json.loads(encoded)["displayName"]).encode("utf-8"), "valid", {}


def _role_template(case, encoded):
    rest, conditions = g.decode_group_role_template(encoded)
    related = case.get("related", {})
    derived = {
        "conditionType": lambda: g.GROUP_ROLE_CONDITION_TYPE,
        "issuerDID": lambda: conditions[0].issuer_did,
        "trustContextID": lambda: conditions[0].trust_context_id,
    }
    return g.encode_group_role_template(rest, conditions), g.group_role_template_verdict(encoded), \
        {k: derived[k]() for k in related}


def _role_template_refused(case, encoded):
    return encoded, g.group_role_template_verdict(encoded), {}


def _ledger_record(case, encoded):
    record = g.GroupLedgerRecord.from_wire(json.loads(encoded))
    assert record.to_json_bytes() == encoded
    return record.hash_input(), "valid" if record.is_well_formed else "malformed_record", {
        "recordHashBase64": _b64(record.record_hash()), "sequence": str(record.sequence),
    }


def _ledger_head(case, encoded):
    head = g.GroupLedgerHead.from_wire(json.loads(encoded))
    assert head.to_json_bytes() == encoded
    signer = IdentityPublicKeyDescriptor.from_wire(case["signer"])
    assert v.verify_signature(_b(case["signatureBase64"]), head.signing_data(), signer) is head.signature_is_valid()
    assert head.signature_is_valid() is case["expect"]["signatureValid"]
    return head.signing_data(), "valid" if head.signature_is_valid() else "bad_signature", {
        "sequence": str(head.sequence),
    }


def _ledger_input(obj):
    records = [g.GroupLedgerRecord.from_wire(item) for item in obj["records"]]
    head = g.GroupLedgerHead.from_wire(obj["head"])
    node_key = IdentityPublicKeyDescriptor.from_wire(obj["nodeKey"])
    return records, head, node_key


def _ledger_verdict(case, encoded):
    obj = json.loads(encoded)
    records, head, node_key = _ledger_input(obj)
    known = [g.GroupLedgerHead.from_wire(item) for item in obj["knownHeads"]]
    canonical = canonical_json({
        "records": [r.to_wire() for r in records], "head": head.to_wire(), "nodeKey": node_key.to_wire(),
        "knownHeads": [k.to_wire() for k in known],
    })
    return canonical, g.verify_group_ledger(records, head, node_key, known), {
        "records": str(len(records)), "headSequence": str(head.sequence),
    }


def _receipt_verdict(case, encoded):
    obj = json.loads(encoded)
    records, head, node_key = _ledger_input(obj)
    receipt = g.GroupFoundingReceipt.from_wire(obj["receipt"])
    canonical = canonical_json({
        "receipt": receipt.to_wire(), "records": [r.to_wire() for r in records], "head": head.to_wire(),
        "nodeKey": node_key.to_wire(),
    })
    return canonical, g.receipt_verdict(receipt, records, head, node_key), {}


HANDLERS = {
    "GroupDefinition": _definition,
    "GroupDefinitionRefused": _definition_refused,
    "GroupDefinitionHashInput": _definition_hash,
    "GroupDefinitionSeal": _seal,
    "GroupNames": _names,
    "GroupNamesRefused": _names_refused,
    "GroupRoleCatalogue": _catalogue,
    "GroupApprovalChallengeInput": _challenge,
    "GroupProposalEvent": _proposal_event,
    "GroupDisplayName": _display_name,
    "GroupRoleAgreementTemplate": _role_template,
    "GroupRoleAgreementTemplateRefused": _role_template_refused,
    "GroupLedgerRecord": _ledger_record,
    "GroupLedgerHead": _ledger_head,
    "GroupLedgerVerdictInput": _ledger_verdict,
    "GroupReceiptVerdictInput": _receipt_verdict,
    # GroupContract has its own handler below: it needs the table digest.
}
# Types whose canonicalSHA256Hex is a value with a meaning, and the related
# key that carries the same value in base64.
HASHED = {
    "GroupDefinitionHashInput": "definitionHashBase64",
    "GroupDefinitionSeal": "expectedSealHashBase64",
    "GroupApprovalChallengeInput": "challengeBase64",
    "GroupProposalEvent": "eventHashBase64",
    "GroupLedgerRecord": "recordHashBase64",
}
REFUSED_TYPES = {"GroupDefinitionRefused", "GroupNamesRefused", "GroupRoleAgreementTemplateRefused"}


def test_manifest_holds_only_group_types_this_port_knows():
    types = {entry["type"] for entry in GROUP_ENTRIES}
    unknown = types - set(HANDLERS) - {"GroupContract"}
    assert not unknown, f"group case types with no Python handler: {sorted(unknown)}"
    assert len(GROUP_ENTRIES) >= 96
    assert all(entry["id"].startswith("group.") for entry in GROUP_ENTRIES)


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_group_case_matches_swift(case_id, table_digest):
    case = CASES[case_id]
    kind = case["type"]
    encoded = _b(case["encodedBase64"])
    if kind == "GroupContract":
        produced = canonical_json(g.group_contract(table_digest))
        verdict, related = "valid", {}
    elif kind in HANDLERS:
        produced, verdict, related = HANDLERS[kind](case, encoded)
    else:
        pytest.fail(f"{case_id}: unknown group case type {kind}")
    canonical = _b(case["canonicalBase64"])
    assert produced == canonical, produced[:400]
    assert hashlib.sha256(produced).hexdigest() == case["canonicalSHA256Hex"]
    assert verdict == case["expect"]["verdict"]
    if kind in REFUSED_TYPES:
        assert verdict != "valid"
    for key, value in related.items():
        assert case["related"][key] == value, key
    if kind in HASHED:
        assert case["related"][HASHED[kind]] == _b64(hashlib.sha256(produced).digest())
    if "signatureBase64" not in case:
        assert case["expect"]["signatureValid"] is False


def test_text_rules_table_matches_swift(table_digest):
    contract = json.loads(_b(CASES["group.contract"]["encodedBase64"]))
    assert table_digest == contract["textRules"]["tableSHA256Hex"]


# ---------------------------------------------------------------------------
# Python builds what Swift built
# ---------------------------------------------------------------------------

VALID = CASES["group.definition-validate.valid"]


def _swift_definition() -> g.GroupDefinition:
    return g.GroupDefinition.decode(_b(VALID["encodedBase64"]))


def _python_definition() -> g.GroupDefinition:
    """`InteropFixturesV1Tests.groupDraft()`, built in Python."""
    return g.GroupDefinition.validating(
        anchor=g.GroupAnchor("entity:interop-group"),
        names=g.GroupNames("InteropGroup", "InteropVault"),
        display_name="Interop Group (test)",
        credential_type="InteropRoleCredential",
        ownership_template_id="roles-one-governance-all",
        sealed_at="2026-10-01T00:00:00Z",
        time_zone_id="Europe/Oslo",
        initial_roles=g.GroupRoleCatalogue((g.GroupRole("student", "Student"),
                                            g.GroupRole("researcher", "Forsker (researcher)"))),
        purpose_prefix="purpose://test.interop-group.",
        founders=[PARTY["alice"], PARTY["bob"]],
        custodian_key=PARTY["custodian"],
        cell_owner_key=PARTY["group-cell-owner"],
        key_custody="softwareTestKeyAllowed",
        messages=g.GroupMessageTable.validating({
            "requires.all": "alle eiere",
            "proposal.rule": "Regel «{rule}» krever {requires}. {approved} har godkjent.",
        }),
        genesis_open_until="2026-10-08T00:00:00Z",
    )


def test_python_builds_the_definition_swift_wrote():
    definition = _python_definition()
    assert definition.canonical_file_data() == _b(VALID["canonicalBase64"])
    assert definition == _swift_definition()
    assert _b64(definition.definition_hash()) == VALID["related"]["definitionHashBase64"]
    assert definition.issuer_did() == CASES["group.role-condition.valid"]["related"]["issuerDID"]
    assert definition.genesis_is_open(datetime(2026, 10, 7, tzinfo=timezone.utc))
    assert not definition.genesis_is_open(datetime(2026, 10, 8, tzinfo=timezone.utc))


def test_identity_contexts_are_cell_owner_then_custodian():
    definition = _swift_definition()
    contexts = g.identity_contexts([definition])
    assert [(c.context, c.role, c.key) for c in contexts] == [
        ("entity:interop-group", "cellOwner", PARTY["group-cell-owner"]),
        ("entity:interop-group:custodian", "custodian", PARTY["custodian"]),
    ]


def test_definition_conflicts():
    definition = _swift_definition()
    assert definition.conflict(definition) == "duplicate_anchor"
    other = g.GroupDefinition.decode(_b(CASES["group.definition-validate.derived-names"]["encodedBase64"]))
    assert other.conflict(definition) == "duplicate_anchor"
    moved = g.GroupDefinition.validating(**{**definition._draft(), "anchor": g.GroupAnchor("entity:interop-other")})
    assert moved.conflict(definition) == "duplicate_cell_name"
    assert g.first_conflict([definition, moved]) == (definition.anchor, moved.anchor, "duplicate_cell_name")


def test_a_recorded_definition_has_no_genesis_window():
    with pytest.raises(g.GroupDefinitionError) as refused:
        g.GroupDefinition.decode_recorded(_b(VALID["encodedBase64"]))
    assert refused.value.reason_code == "genesis_window_not_allowed"


def test_message_table_renders_like_swift():
    table = _swift_definition().messages
    assert table.sentence("proposal.rule", {"rule": table.rule_name(g.ROLES_RULE_ID), "requires": "alle eiere",
                                            "approved": "Alice"}) == \
        "Regel «roles» krever alle eiere. Alice har godkjent."
    assert table.rule_name("custom") == "custom"
    assert table.pattern(g.NEW_ROLE_VALID_UNTIL_PLACEHOLDER) == "yyyy-mm-dd"
    worded = g.GroupMessageTable.validating({"format.date": "dd.MM.yyyy"})
    assert worded.pattern(g.NEW_ROLE_VALID_UNTIL_PLACEHOLDER) == "dd.mm.yyyy"
    # A value is never read as a pattern; a stray brace is kept as text.
    assert g.NEUTRAL_ENGLISH.sentence("journal.created", {"summary": "{x}"}) == "Proposal: {x}"
    for sentences, reason in (({"requires.count": "{count"}, "unknown_placeholder"),
                              ({"separator.names": "{}"}, "unknown_placeholder"),
                              ({"format.day-month-time": "dd.MM"}, "invalid_date_pattern"),
                              ({"owner.about": " \n"}, "empty_sentence")):
        with pytest.raises(g.GroupMessageTableError) as refused:
            g.GroupMessageTable.validating(sentences)
        assert refused.value.reason_code == reason


def test_role_condition_requirement_is_read_trimmed():
    rest, conditions = g.decode_group_role_template(_b(CASES["group.role-condition.keypath-padded"]["encodedBase64"]))
    assert conditions[0].credential_path == "claims.house_staff"
    assert conditions[0].requirement()["credentialType"] == "InteropRoleCredential"



@pytest.mark.parametrize("after", ["\u0301", "\u200d", "\u0903", "\u200c", "\U0001f3fb", "\uff9e", "\U000e0020"])
def test_role_condition_prefix_is_a_character_prefix(after):
    """Swift's `hasPrefix` works on Characters: a scalar that joins the prefix's
    last character (checked on Swift 6.1 and 6.4) makes the prefix false."""
    _, conditions = g.decode_group_role_template(_b(CASES["group.role-condition.valid"]["encodedBase64"]))
    condition = conditions[0]
    assert condition.fault is None
    issuer = condition.issuer_did
    condition.issuer_did = "did:key:" + after + "z"
    assert condition.fault == "issuer_not_did_key"
    condition.issuer_did = issuer
    condition.credential_keypath = "identity." + after + "claims.role"
    assert condition.fault == "keypath_not_requesters"
    assert condition.requirement() is None


@pytest.mark.parametrize("after", ["z", "\u1100", "\u102b", "\u0e01"])
def test_role_condition_prefix_holds_before_a_new_character(after):
    _, conditions = g.decode_group_role_template(_b(CASES["group.role-condition.valid"]["encodedBase64"]))
    condition = conditions[0]
    condition.issuer_did = "did:key:" + after
    condition.credential_keypath = "identity." + after
    assert condition.fault is None
    assert condition.credential_path == after


def test_role_condition_refuses_an_unassigned_scalar_after_the_prefix():
    # Unassigned in Unicode 15; Swift 6.1's tables (Unicode 16) call it a mark.
    _, conditions = g.decode_group_role_template(_b(CASES["group.role-condition.valid"]["encodedBase64"]))
    condition = conditions[0]
    condition.issuer_did = "did:key:\u0897z"
    assert condition.fault == "issuer_not_did_key"


# ---------------------------------------------------------------------------
# Approval nonces and the proposal log
# ---------------------------------------------------------------------------


def test_python_challenge_matches_swift():
    case = json.loads(_b(CASES["group.approval-challenge.reject"]["encodedBase64"]))
    challenge = g.approval_challenge(_b(case["proposalHash"]), "reject", case["approverUUID"], _b(case["nonce"]))
    assert _b64(challenge) == CASES["group.approval-challenge.reject"]["related"]["challengeBase64"]


def test_nonce_book_uses_a_nonce_once_within_two_minutes():
    book = g.GroupApprovalNonceBook()
    proposal = b"\x01" * 32
    issued = book.issue(proposal, "approve", "A", now=1000.0)
    assert len(issued.nonce) == g.NONCE_LENGTH and issued.expires_at == 1120.0
    with pytest.raises(g.GroupApprovalNonceRefusal) as refused:
        book.redeem(issued.challenge, proposal, "reject", "A", now=1001.0)
    assert refused.value.code == "fresh_auth_nonce_missing"
    with pytest.raises(g.GroupApprovalNonceRefusal) as refused:
        book.redeem(b"\x00" * 32, proposal, "approve", "A", now=1001.0)
    assert refused.value.code == "fresh_auth_challenge_mismatch"
    book.redeem(issued.challenge, proposal, "approve", "A", now=1001.0)
    with pytest.raises(g.GroupApprovalNonceRefusal):
        book.redeem(issued.challenge, proposal, "approve", "A", now=1002.0)
    late = book.issue(proposal, "approve", "A", now=2000.0)
    with pytest.raises(g.GroupApprovalNonceRefusal) as refused:
        book.redeem(late.challenge, proposal, "approve", "A", now=2120.0)
    assert refused.value.code == "fresh_auth_nonce_expired"


def test_nonce_book_drops_the_approvers_own_oldest():
    book = g.GroupApprovalNonceBook()
    first = book.issue(b"\x00" * 32, "approve", "A", now=0.0)
    for index in range(1, g.MAXIMUM_OUTSTANDING_PER_APPROVER + 1):
        book.issue(bytes([index]) * 32, "approve", "A", now=float(index))
    book.issue(b"\x00" * 32, "approve", "B", now=20.0)
    assert book.outstanding_count == g.MAXIMUM_OUTSTANDING_PER_APPROVER + 1
    with pytest.raises(g.GroupApprovalNonceRefusal):
        book.redeem(first.challenge, b"\x00" * 32, "approve", "A", now=21.0)


def test_python_proposal_log_chains_like_swift():
    first = g.GroupProposalEvent.from_wire(json.loads(_b(CASES["group.proposal-event-hash.first"]["encodedBase64"])))
    second = g.GroupProposalEvent.from_wire(json.loads(_b(CASES["group.proposal-event-hash.chained"]["encodedBase64"])))
    assert second.previous_event_hash == first.event_hash()
    log = g.GroupProposalLog([first, second])
    assert log.is_intact()
    log.append("signed", "prop-interop-group", PARTY["custodian"].uuid, "x", now=1793102400.0)
    assert log.is_intact() and log.events[-1].previous_event_hash == second.event_hash()
    with pytest.raises(g.GroupProposalLogError):
        log.append("deleted", None, "a", "x", now=1793102400.0)
    log.events[0].detail = "changed"
    assert not log.is_intact()


# ---------------------------------------------------------------------------
# The node ledger, built in Python
# ---------------------------------------------------------------------------


def _ledger_definition(slug, number, display_name, founder):
    custodian, _ = _party_key(f"{slug}-custodian", f"0D9A0000-0000-4000-8000-0000000C0{number}57")
    cell_owner, _ = _party_key(f"{slug}-cell-owner", f"0D9A0000-0000-4000-8000-0000000C0{number}11")
    return g.GroupDefinition.validating(
        anchor=g.GroupAnchor.from_slug(slug), display_name=display_name,
        credential_type="InteropLedgerRoleCredential", ownership_template_id="one-alone",
        sealed_at="2026-10-01T00:00:00Z", time_zone_id="UTC", initial_roles=g.OPEN_CATALOGUE,
        purpose_prefix=f"purpose://test.{slug}.", founders=[PARTY[founder]], custodian_key=custodian,
        cell_owner_key=cell_owner, key_custody="softwareTestKeyAllowed", trust=g.TRUST_NODE_LEDGER)


def _party_key(name, uuid):
    """`InteropFixturesV1Tests.party`: the seed is SHA-256("haven-interop-v1/<name>")."""
    seed = hashlib.sha256(f"haven-interop-v1/{name}".encode("utf-8")).digest()
    sign, public = v.ed25519_signer(seed)
    return IdentityPublicKeyDescriptor(uuid=uuid, public_key=public, display_name=name), sign


def test_party_seeds_are_derived_like_swift():
    for name in ("group-node-owner", "group-cell-owner", "custodian"):
        assert hashlib.sha256(f"haven-interop-v1/{name}".encode()).digest() == SEEDS[name]


def test_python_appends_the_ledger_swift_wrote():
    node = PARTY["group-node-owner"]
    sign, _ = v.ed25519_signer(SEEDS["group-node-owner"])
    definition = _swift_definition()
    second = _ledger_definition("interop-second", 2, "Interop Second (test)", "bob")
    third = _ledger_definition("interop-third-group", 3, "Interop Third (test)", "alice")
    start = parse_iso8601("2026-10-02T09:00:00Z").timestamp()

    ledger = g.GroupLedger.empty(node, sign(g.GroupLedger.empty_signing_data(node)))
    assert ledger.head.to_json_bytes() == _b(CASES["group.ledger-head.empty"]["encodedBase64"])
    steps = [
        (("genesisOpened", definition), 0, None),
        (("cells", definition, "5C0FFA1D-0000-4000-8000-000000000001", "5C0FFA1D-0000-4000-8000-000000000002"), 60, None),
        (("active", definition), 120, None),
        (("declared", second), 180, None),
        (("stopped", definition.anchor, "Nøkkelbytte pågår – stoppet av drift"), 240, None),
        (("resumed", definition.anchor), 300, None),
        (("reserved", third), 360, PARTY["alice"]),
        (("released", third.anchor), 400, None),
        (("abandoned", second.anchor), 460, None),
    ]
    for entry, seconds, actor in steps:
        ledger = ledger.appending(entry, sign, node, start + seconds, actor=actor)

    valid = json.loads(_b(CASES["group.ledger-verdict.valid"]["encodedBase64"]))
    assert [r.to_wire() for r in ledger.records] == valid["records"]
    assert ledger.head.to_json_bytes() == _b(CASES["group.ledger-head.nine-records"]["encodedBase64"])
    verdict, view = ledger.read(node)
    assert verdict == "valid"
    assert view.group(definition.anchor.id).is_active
    assert view.group(second.anchor.id).is_abandoned
    assert view.group(third.anchor.id).declaration is None

    # What may not follow.
    for entry, code in ((("active", definition), "already_active"),
                        (("resumed", definition.anchor), "not_stopped"),
                        (("declared", second), "anchor_abandoned"),
                        (("declared", definition.with_trust(g.TRUST_NODE_LEDGER)), "already_declared"),
                        (("declared", definition), "definition_not_for_ledger"),
                        (("stopped", definition.anchor, "short"), "malformed_record")):
        with pytest.raises(g.GroupLedgerError) as refused:
            ledger.prepare(entry, node, node, start + 500)
        assert (refused.value.kind, refused.value.code) == ("refused", code)
    with pytest.raises(g.GroupLedgerError) as refused:
        ledger.prepare(("stopped", definition.anchor, "Stoppet for vedlikehold"), node, node, start + 10)
    assert refused.value.code == "time_went_back"

    # The founder's receipt from the founding, held against the whole ledger.
    founded = g.GroupLedger(ledger.records[:3], None)  # type: ignore[arg-type]
    receipt_case = json.loads(_b(CASES["group.ledger-receipt.valid"]["encodedBase64"]))
    receipt = g.GroupFoundingReceipt.from_wire(receipt_case["receipt"])
    assert receipt.record == founded.records[2]
    assert view.receipt_verdict(receipt) == "valid"
