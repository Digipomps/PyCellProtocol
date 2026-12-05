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
from cellprotocol.interop import group_labels as gl
from cellprotocol.interop import localization as loc
from cellprotocol.interop import organization as org
from cellprotocol.interop import verify as v
from cellprotocol.interop.canonical import canonical_json
from cellprotocol.interop.identity_link import did_key, parse_iso8601
from cellprotocol.interop.models import IdentityPublicKeyDescriptor

FIXTURES = Path(__file__).parent / "fixtures" / "interop" / "v1"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
GROUP_ENTRIES = [entry for entry in MANIFEST["cases"] if entry["flow"] == "group"]
CASES = {entry["id"]: json.loads((FIXTURES / entry["file"]).read_text(encoding="utf-8")) for entry in GROUP_ENTRIES}
PARTY = {p["name"]: IdentityPublicKeyDescriptor.from_wire(p["descriptor"]) for p in MANIFEST["parties"]}
SEEDS = {p["name"]: bytes.fromhex(p["seedHex"]) for p in MANIFEST["parties"]}

# The role ids Swift's tests use (`TestRole`). They mean nothing: which role
# owns the group and which one a member holds is said by the policy.
OWNER_ROLE = "q7f2k9m4x1ta"
MODERATOR_ROLE = "m8c3v6n2p5wb"
MEMBER_ROLE = "h4j9s2d7l3ec"
STUDENT_ROLE = "t6g1b8z5r2nd"
RESEARCHER_ROLE = "y3w7e1u9i4of"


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
        "allowsStudent": str(catalogue.allows(STUDENT_ROLE)).lower(),
        "allowsModerator": str(catalogue.allows(MODERATOR_ROLE)).lower(),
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


def _summary_context(obj) -> gl.GroupSummaryContext:
    return gl.GroupSummaryContext(
        locale=obj["locale"],
        catalogue=g.GroupRoleCatalogue.from_wire(obj["catalogue"]),
        policy=org.GovernancePolicy.from_wire(obj["policy"]) if "policy" in obj else None,
        next_policy=org.GovernancePolicy.from_wire(obj["nextPolicy"]) if "nextPolicy" in obj else None,
        names=obj.get("names", {}),
        credentials={id: gl.GroupSummaryCredential(value.get("roleID", ""), value.get("holder", ""))
                     for id, value in obj.get("credentials", {}).items()},
        time_zone_id=obj["timeZoneID"],
        previous_catalogue=(g.GroupRoleCatalogue.from_wire(obj["previousCatalogue"])
                            if "previousCatalogue" in obj else None),
        now=obj.get("now"),
        journal=bool(obj.get("journal", False)),
    )


def _summary_text(case, encoded):
    obj = json.loads(encoded)
    shown = gl.SHIPPED.render(obj["payloadSummary"], _summary_context(obj))
    return canonical_json(shown.to_wire()), "valid", {"fingerprint": gl.fingerprint(obj["payloadSummary"])}


def _membership_contract(case, encoded):
    """The keys, template and condition verdicts of the membership cell, built
    in Python: the policies by the Python template builder, the verdicts by the
    Python conditions. Nothing is copied from the file but the inputs' names."""
    obj = json.loads(encoded)
    since, anchor = "2026-10-01T00:00:00Z", "entity:interop-membership"
    alice, carol, bob, mallory = PARTY["alice"], PARTY["carol"], PARTY["bob"], PARTY["mallory"]
    common = dict(policy_id=anchor, owners=[alice], agreement=org.ROLES_ONE_GOVERNANCE_ALL,
                  owner_role_id=OWNER_ROLE, valid_from=since)
    owners_only = org.owner_group_policy(**common)
    moderated = org.owner_group_policy(**common, moderator_role_id=MODERATOR_ROLE, member_role_id=MEMBER_ROLE,
                                       moderators=[carol])
    no_moderators = org.owner_group_policy(**common, moderator_role_id=MODERATOR_ROLE,
                                           member_role_id=MEMBER_ROLE, admits_members=True)
    wildcard = org.GovernancePolicy.from_wire(owners_only.to_wire())
    for rule in wildcard.rules:
        rule.action_classes = [org.WILDCARD_ACTION]
    policies = {"owners-only": owners_only, "moderated": moderated, "no-moderators": no_moderators,
                "wildcard": wildcard}

    def variant(uuid=None, label=None, key=None):
        return IdentityPublicKeyDescriptor(uuid=uuid or carol.uuid, display_name=label or carol.display_name,
                                           public_key=(key or carol).public_key, algorithm=(key or carol).algorithm,
                                           curve_type=(key or carol).curve_type)

    presented = {"owner": alice, "moderator": carol, "stranger": mallory,
                 "moderator-other-uuid": variant(uuid=bob.uuid), "moderator-other-key": variant(key=mallory),
                 "moderator-relabelled": variant(label="Carol the Moderator"),
                 "holder": bob,
                 "holder-other-key": IdentityPublicKeyDescriptor(
                     uuid=bob.uuid, display_name=bob.display_name, public_key=mallory.public_key,
                     algorithm=mallory.algorithm, curve_type=mallory.curve_type)}
    # What the group issued, built here: Bob's credential, and Carol's, revoked.
    issued = [{"credentialSubject": {"id": did_key(bob)}, "revoked": False},
              {"credentialSubject": {"id": did_key(carol)}, "revoked": True}]
    subjects = g.issued_subject_ids(issued)

    def verdict(row):
        policy, descriptor = policies[row["policy"]], presented[row["presented"]]
        return {"policy": row["policy"], "presented": row["presented"],
                "membershipAdmitted": g.membership_cell_admits(policy, descriptor),
                "groupAdmitted": g.group_cell_admits(policy, descriptor),
                "holder": g.membership_holder(descriptor, subjects),
                "agreementAdmitted": g.membership_agreement_admits(policy, subjects, descriptor)}

    verdicts = [verdict(row) for row in obj["verdicts"]]
    built = {
        **g.membership_contract(),
        "policies": {name: {"policy": json.loads(policy.canonical_payload()),
                            "policyHashBase64": _b64(policy.policy_hash())} for name, policy in policies.items()},
        "presented": {name: descriptor.to_wire() for name, descriptor in presented.items()},
        "issued": issued,
        "verdicts": verdicts,
    }
    return canonical_json(built), "valid", {}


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
    "GroupSummaryText": _summary_text,
    "GroupMembershipContract": _membership_contract,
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
        ownership_template_id=org.ROLES_ONE_GOVERNANCE_ALL.template_id,
        owner_role_id=OWNER_ROLE,
        sealed_at="2026-10-01T00:00:00Z",
        time_zone_id="Europe/Oslo",
        initial_roles=g.GroupRoleCatalogue((
            g.GroupRole(STUDENT_ROLE, {"en-US": "Student", "nb-NO": "Student"}),
            g.GroupRole(RESEARCHER_ROLE, {"en-US": "Researcher", "nb-NO": "Forsker"}))),
        purpose_prefix="purpose://test.interop-group.",
        founders=[PARTY["alice"], PARTY["bob"]],
        custodian_key=PARTY["custodian"],
        cell_owner_key=PARTY["group-cell-owner"],
        key_custody="softwareTestKeyAllowed",
        messages=g.GroupMessageTable.validating({
            "requires.all": "alle eiere",
            "proposal.rule": "«{rule}» krever {requires}. {approved} har godkjent.",
        }),
        locale="nb-NO",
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


def test_the_proposal_rule_line_of_the_approved_v2_image():
    # gruppe-forslag-*-v2.png: «Krever alle eiere, det er bare deg nå. Ingen har godkjent ennå.»
    worded = g.GroupMessageTable.validating({
        "requires.all": "alle eiere",
        "requires.all-only-you": "alle eiere, det er bare deg nå",
        "proposal.rule": "Krever {requires}. {approved} har godkjent.",
        "proposal.rule.none-approved": "Krever {requires}. Ingen har godkjent ennå.",
    })
    assert worded.sentence("proposal.rule.none-approved", {"requires": worded.sentence("requires.all-only-you")}) == \
        "Krever alle eiere, det er bare deg nå. Ingen har godkjent ennå."
    assert worded.sentence("proposal.rule", {"requires": "alle eiere", "approved": "1"}) == "Krever alle eiere. 1 har godkjent."
    # A group worded before the two codes keeps its own words for them.
    older = g.GroupMessageTable.validating({
        "requires.all": "alle eiere",
        "proposal.rule": "{rule}: krever {requires}. {approved} har godkjent.",
    })
    assert older.sentence("requires.all-only-you") == "alle eiere"
    assert older.sentence("proposal.rule.none-approved", {"rule": "R", "requires": "én eier", "approved": "0"}) == \
        "R: krever én eier. 0 har godkjent."
    assert g.NEUTRAL_ENGLISH.sentence("proposal.rule.none-approved", {
        "rule": "Change policy or owners", "requires": g.NEUTRAL_ENGLISH.sentence("requires.all-only-you")}) == \
        "Change policy or owners: needs all owners, which is only you now. Nobody has approved yet."
    for sentences, reason in (({"proposal.rule": "{rule}: {approved} approved."}, "missing_placeholder"),
                              ({"proposal.rule.none-approved": "{rule}: nobody yet."}, "missing_placeholder"),
                              ({"proposal.rule.none-approved": "Needs {requires}. {approved}."}, "unknown_placeholder")):
        with pytest.raises(g.GroupMessageTableError) as refused:
            g.GroupMessageTable.validating(sentences)
        assert refused.value.reason_code == reason
    g.GroupMessageTable.validating({"proposal.rule": "Needs {requires}. {approved} approved."})


def test_message_table_renders_like_swift():
    table = _swift_definition().messages
    # {rule} is the action class's name from the labels CellBase ships, never a rule id.
    rule = gl.SHIPPED.action_name(org.ROLE_ISSUE, _swift_definition().display_locale).text
    assert table.sentence("proposal.rule", {"rule": rule, "requires": "alle eiere", "approved": "Alice"}) == \
        "«Gi eller trekke rolle» krever alle eiere. Alice har godkjent."
    # The operator's table cannot name a rule or a template any more.
    for code in ("rule.roles", "rule.governance", "agreement.template." + org.ROLES_ONE_GOVERNANCE_ALL.template_id):
        with pytest.raises(g.GroupMessageTableError) as refused:
            g.GroupMessageTable.validating({code: "Regel A"})
        assert refused.value.reason_code == "unknown_message_code"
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
        credential_type="InteropLedgerRoleCredential", ownership_template_id=org.ONE_ALONE.template_id,
        owner_role_id=OWNER_ROLE,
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


# ---------------------------------------------------------------------------
# Iteration 6: ids before genesis, labels, the membership cell (Python column)
# ---------------------------------------------------------------------------


def test_shipped_labels_are_the_fixture_byte_for_byte():
    assert gl.shipped_json() == (FIXTURES / "group-labels.v1.json").read_bytes()
    assert set(gl.SHIPPED.messages) == set(json.loads(gl.shipped_json())["messages"])


def test_resolve_text_reads_keys_in_sorted_order():
    # Two keys that normalize to the same language: the first in sorted order wins, whatever the insertion order.
    for values in ({"nb-NO": "b", " nb-NO": "a"}, {" nb-NO": "a", "nb-NO": "b"}):
        assert loc.resolve_text(values, "nb-NO").value == "a"
    assert loc.resolve_text({"en-US": "x"}, "de-DE").resolved_locale == "en-US"
    assert loc.resolve_text({"sv": "x", "da": "y"}, "de-DE").value == "y"
    assert loc.resolve_text({}, "nb-NO") is None


def test_label_locale_is_checked_as_given():
    for tag in ("nb-NO", "en-US", "nb", "zh-Hant-TW"):
        assert loc.is_valid_label_locale(tag)
    for tag in ("", "n", "norsk", "nb_NO", " nb-NO", "nb-", "nb-NO-", "nø-NO", "nb-NOOOOOOOO"):
        assert not loc.is_valid_label_locale(tag), tag


def test_a_role_word_is_never_an_id():
    definition = _swift_definition()
    for word in ("owner", "moderator", "member", "student", " q7f2k9m4x1t", "q7f2k9m4x1tå", "Q7F2K9M4X1TA"):
        with pytest.raises(g.GroupDefinitionError) as refused:
            g.GroupDefinition.validating(**{**definition._draft(), "owner_role_id": word})
        assert refused.value.reason_code == "invalid_owner_role_id"
        assert not g.GroupRoleCatalogue(None).allows(word)


def test_a_new_label_changes_no_hash():
    definition = _swift_definition()
    relabelled = g.GroupDefinition.validating(**{**definition._draft(), "initial_roles": g.GroupRoleCatalogue((
        g.GroupRole(STUDENT_ROLE, {"nb-NO": "Elev", "en-US": "Pupil", "se": "Oahppi"}),
        g.GroupRole(RESEARCHER_ROLE, {"nb-NO": "Forskar"}))), "locale": "en-US"})
    assert relabelled.definition_hash() == definition.definition_hash()
    assert relabelled.expected_seal_hash() == definition.expected_seal_hash()
    assert relabelled.initial_policy().policy_hash() == definition.initial_policy().policy_hash()


def test_random_role_ids_give_the_verdicts_swift_gave():
    """Templates built with fresh random ids for owner, moderator and member
    give the same verdicts and structure as Swift's fixtures with TestRole ids."""
    for _ in range(5):
        owner, moderator, member = (org.random_group_id() for _ in range(3))
        assert len({owner, moderator, member}) == 3 and all(map(org.is_valid_group_id, (owner, moderator, member)))
        definition = _swift_definition()
        policy = g.GroupDefinition.validating(**{**definition._draft(), "owner_role_id": owner}).initial_policy()
        assert policy.owners == definition.initial_policy().owners
        assert policy.validation_verdict() == "valid"
        moderated = org.owner_group_policy(policy_id="entity:interop-membership", owners=[PARTY["alice"]],
                                           agreement=org.ROLES_ONE_GOVERNANCE_ALL, owner_role_id=owner,
                                           moderator_role_id=moderator, member_role_id=member,
                                           valid_from="2026-10-01T00:00:00Z", moderators=[PARTY["carol"]])
        swift = json.loads(_b(CASES["group.membership-contract"]["encodedBase64"]))
        for row in swift["verdicts"]:
            if row["policy"] != "moderated" or row["presented"] not in ("owner", "moderator", "stranger"):
                continue
            presented = {"owner": PARTY["alice"], "moderator": PARTY["carol"], "stranger": PARTY["mallory"]}
            assert g.membership_cell_admits(moderated, presented[row["presented"]]) is row["membershipAdmitted"]
            assert g.group_cell_admits(moderated, presented[row["presented"]]) is row["groupAdmitted"]


def test_summary_text_is_language_neutral_until_shown():
    """The same signed summary in two languages: the same fingerprint, and the
    operator's message table takes no part in it."""
    case = json.loads(_b(CASES["group.summary-text.role-issue.nb"]["encodedBase64"]))
    nb = gl.SHIPPED.render(case["payloadSummary"], _summary_context(case))
    en = gl.SHIPPED.render(case["payloadSummary"], _summary_context({**case, "locale": "en-US"}))
    assert nb.fingerprint == en.fingerprint and nb.text != en.text
    assert org.OrganizationSummary.decode(case["payloadSummary"]).code == org.SUMMARY_ROLE_ISSUE
    assert org.OrganizationSummary.decode("Gruppa gir rollen «student» til Alice.") is None
    assert RESEARCHER_ROLE not in nb.text and RESEARCHER_ROLE not in en.text


def test_labels_are_unique_as_shown_not_per_raw_key():
    """Uniqueness is on what `resolve_text` shows, through the fallback order;
    every label is checked before any two are compared (Swift and Go alike)."""
    shown_the_same = [
        ({"nb-NO": "Student"}, {"nb": "Student", "en-US": "Pupil"}),
        ({"nb-NO": "Student"}, {"NB-NO": "Student"}),
        ({"nb-NO": "Student"}, {"en-US": "Student"}),
    ]
    for first, second in shown_the_same:
        catalogue = g.GroupRoleCatalogue((g.GroupRole(STUDENT_ROLE, first), g.GroupRole(RESEARCHER_ROLE, second)))
        with pytest.raises(g.GroupDefinitionError) as refused:
            catalogue.validate()
        assert refused.value.reason_code == "duplicate_role_label", (first, second)
    # The bad label decides, whatever order the keys are in.
    for second in ({"nb-NO": "Student", "en-US": " x"}, {"en-US": " x", "nb-NO": "Student"}):
        catalogue = g.GroupRoleCatalogue((g.GroupRole(STUDENT_ROLE, {"nb-NO": "Student"}),
                                          g.GroupRole(RESEARCHER_ROLE, second)))
        with pytest.raises(g.GroupDefinitionError) as refused:
            catalogue.validate()
        assert refused.value.reason_code == "invalid_role_catalogue"


def test_a_member_whose_roles_and_key_change_is_named_as_changed():
    owner, mona = PARTY["alice"], PARTY["carol"]
    rekeyed = IdentityPublicKeyDescriptor.from_wire({**mona.to_wire(), "publicKey": base64.b64encode(bytes([10]) * 32).decode()})
    current = org.owner_group_policy(policy_id="entity:interop-rekey", owners=[owner, mona],
                                     agreement=org.ROLES_ONE_GOVERNANCE_ALL, owner_role_id=OWNER_ROLE,
                                     moderator_role_id=MODERATOR_ROLE, member_role_id=MEMBER_ROLE,
                                     valid_from="2026-12-01T00:00:00Z", admits_members=True)
    nxt = org.owner_group_policy(policy_id="entity:interop-rekey", owners=[owner],
                                 agreement=org.ROLES_ONE_GOVERNANCE_ALL, owner_role_id=OWNER_ROLE,
                                 moderator_role_id=MODERATOR_ROLE, member_role_id=MEMBER_ROLE,
                                 version=2, previous_policy_hash=current.policy_hash(),
                                 valid_from="2026-12-01T00:00:00Z", moderators=[rekeyed], admits_members=True)
    summary = org.OrganizationSummary.decode(org.amendment_summary(current, nxt))
    assert summary.list("granted") == [f"{MODERATOR_ROLE} {mona.uuid}"]
    assert summary.list("withdrawn") == [f"{OWNER_ROLE} {mona.uuid}"]
    assert summary.list("membersChanged") == [mona.uuid]
