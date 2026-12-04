"""test.ge.interop (Python): an organization owned by a group, against Swift.

For every `org.*` case in fixtures/interop/v1 (copied from CellProtocol):
decode the wire JSON, re-encode it, compare the signed bytes and the
signature verdict, and reach the same verdict as Swift for the seal, the
approvals, the evaluator's decision on each approval bundle, the role
credential and the status list.

The native tests below repeat the Swift scenarios in OrganizationGenesisTests
and OrganizationVaultTests (test.ge.*), so a Python node decides like a Swift
node: one owner gives roles at the start, adding an owner needs every owner,
a revoked or stale role fails closed.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from cellprotocol.interop import identity_link as il
from cellprotocol.interop import models as m
from cellprotocol.interop import organization as org
from cellprotocol.interop import verify as v

FIXTURES = Path(__file__).parent / "fixtures" / "interop" / "v1"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
CASES = {
    entry["id"]: json.loads((FIXTURES / entry["file"]).read_text(encoding="utf-8"))
    for entry in MANIFEST["cases"]
    if entry["flow"] == "org"
}
SEEDS = {party["name"]: bytes.fromhex(party["seedHex"]) for party in MANIFEST["parties"]}
PARTY = {party["name"]: m.IdentityPublicKeyDescriptor.from_wire(party["descriptor"]) for party in MANIFEST["parties"]}
NOW = float(MANIFEST["verifyAtEpoch"])
TYPES = {**org.ORGANIZATION_WIRE_TYPES, "VCClaim": il.VCClaim}

# The role ids Swift's tests use (`TestRole`). They mean nothing: which role
# owns the group and which one a member holds is said by the policy.
OWNER_ROLE = "q7f2k9m4x1ta"
MODERATOR_ROLE = "m8c3v6n2p5wb"
MEMBER_ROLE = "h4j9s2d7l3ec"
RESEARCHER_ROLE = "y3w7e1u9i4of"
SUPERVISOR_ROLE = "p2a6s9d4f8gh"
ROLES_RULE = org.OwnershipAgreement.ROLES_RULE_ID
GOVERNANCE_RULE = org.OwnershipAgreement.GOVERNANCE_RULE_ID
MEMBERSHIP_RULE = org.OwnershipAgreement.MEMBERSHIP_RULE_ID


def _b(text: str) -> bytes:
    return base64.b64decode(text)


def _decode(case: dict):
    return TYPES[case["type"]].from_wire(json.loads(_b(case["encodedBase64"])))


def _policy(case: dict) -> org.GovernancePolicy:
    return _decode(CASES[case["related"]["policy"]])


def test_org_cases_present():
    assert len(CASES) == 48
    assert {case["type"] for case in CASES.values()} == set(TYPES)


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_wire_and_signed_bytes_match_swift(case_id):
    case = CASES[case_id]
    model = _decode(case)
    assert model.to_json_bytes() == _b(case["encodedBase64"])
    assert model.canonical_payload() == _b(case["canonicalBase64"]), model.canonical_payload().decode("utf-8")
    if "signer" in case:
        signer = m.IdentityPublicKeyDescriptor.from_wire(case["signer"])
        signature = _b(case["signatureBase64"]) if "signatureBase64" in case else None
        assert v.verify_signature(signature, model.canonical_payload(), signer) is case["expect"]["signatureValid"]


def _verdict(case: dict) -> str:
    model = _decode(case)
    kind = case["type"]
    if kind == "GovernancePolicy":
        return model.validation_verdict()
    if kind == "OrganizationActionProposal":
        return "valid"
    if kind == "OrganizationGenesisSeal":
        return org.seal_verdict(model, _policy(case))
    if kind == "OrganizationApproval":
        return "valid" if model.signature_is_valid() else "bad_signature"
    if kind == "ApprovalBundle":
        return org.bundle_verdict(_policy(case), model, NOW)
    if kind == "VCClaim":
        return "valid" if org.verify_role_credential(model) else "invalid"
    if kind == "OrganizationRoleStatusList":
        return "valid" if model.signature_is_valid() else "bad_signature"
    raise AssertionError(kind)


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_verdict_matches_swift(case_id):
    assert _verdict(CASES[case_id]) == CASES[case_id]["expect"]["verdict"]


def test_derived_hashes_and_summaries_match_swift():
    for case_id in ("org.policy.v1", "org.policy.v2", "org.policy.all-two", "org.policy.two-amend-rules"):
        assert _decode(CASES[case_id]).policy_hash() == _b(CASES[case_id]["related"]["policyHashBase64"])
    seal = _decode(CASES["org.genesis.valid"])
    assert seal.seal_hash() == _b(CASES["org.genesis.valid"]["related"]["sealHashBase64"])
    proposal = _decode(CASES["org.proposal.role-issue"])
    assert proposal.proposal_hash() == _b(CASES["org.proposal.role-issue"]["related"]["proposalHashBase64"])

    role = CASES["org.role.valid"]
    credential = _decode(role)
    assert org.role_payload_hash(credential) == _b(role["related"]["payloadHashBase64"])
    assert org.role_payload_hash(credential) == proposal.payload_hash
    assert org.role_summary(credential, seal.display_name) == role["related"]["summary"] == proposal.payload_summary
    assert credential.issuer == role["related"]["issuerDID"] == il.did_key(PARTY["custodian"])

    v1, v2 = _decode(CASES["org.policy.v1"]), _decode(CASES["org.policy.v2"])
    amend = _decode(CASES["org.bundle.amend-v2.alice"])
    assert org.amendment_summary(v1, v2) == amend.proposal.payload_summary
    assert amend.proposal.payload_hash == v2.policy_hash()
    assert v2.previous_policy_hash == v1.policy_hash()


def test_python_builds_the_same_policy_seal_and_role_as_swift():
    """Ed25519 is deterministic, so Python's signatures equal Swift's."""
    alice_sign, _ = v.ed25519_signer(SEEDS["alice"])
    custodian_sign, _ = v.ed25519_signer(SEEDS["custodian"])
    v1 = org.owner_group_policy(policy_id="entity:interop-gruppe", owners=[PARTY["alice"]],
                                agreement=org.ROLES_ONE_GOVERNANCE_ALL, owner_role_id=OWNER_ROLE,
                                valid_from="2026-10-01T00:00:00Z")
    assert v1.to_json_bytes() == _b(CASES["org.policy.v1"]["encodedBase64"])

    seal = org.OrganizationGenesisSeal(
        anchor_id="entity:interop-gruppe", display_name="Interop-gruppa (test)",
        initial_policy_hash=v1.policy_hash(), custodian_key=PARTY["custodian"],
        founders=[PARTY["alice"]], sealed_at="2026-10-27T11:58:00Z")
    seal.sign(PARTY["alice"], alice_sign, "2026-10-27T11:58:00Z")
    assert seal.to_json_bytes() == _b(CASES["org.genesis.valid"]["encodedBase64"])
    seal.verify(v1)

    credential = org.unsigned_role_credential(
        organization_anchor_id="entity:interop-gruppe", credential_type="InteropGruppeRoleCredential",
        custodian=PARTY["custodian"], subject=PARTY["bob"], role=RESEARCHER_ROLE, cohort="MasterHAVEN26",
        valid_until="2027-06-30", policy_hash=v1.policy_hash(),
        issued_at=il.parse_iso8601("2026-10-27T11:59:45Z").timestamp(),
        claim_uuid="0201E000-0000-4000-8000-000000000001", member_role_id=None)
    credential.proof.signature_data = custodian_sign(credential.unsigned_bytes())
    assert credential.to_json_bytes() == _b(CASES["org.role.valid"]["encodedBase64"])

    status = org.OrganizationRoleStatusList.make(
        organization_anchor_id="entity:interop-gruppe", issuer_did=il.did_key(PARTY["custodian"]),
        sequence=2, issued_at="2026-10-27T11:59:50Z", revoked_credential_ids=[credential.id, credential.id])
    status.signature = custodian_sign(status.canonical_payload())
    assert status.to_json_bytes() == _b(CASES["org.status.v2"]["encodedBase64"])


# ---------------------------------------------------------------------------
# Native scenarios (test.ge.*), same as the Swift suites
# ---------------------------------------------------------------------------

ANCHOR = "entity:interop-gruppe"
T0 = "2026-10-27T11:59:00Z"
T_END = "2026-10-27T12:09:00Z"
T_APPROVE = "2026-10-27T11:59:30Z"


def _signer(name: str):
    return v.ed25519_signer(SEEDS[name])[0]


def _policy_for(names, agreement=org.ROLES_ONE_GOVERNANCE_ALL, version=1, previous=None, owner_role=OWNER_ROLE):
    return org.owner_group_policy(policy_id=ANCHOR, owners=[PARTY[n] for n in names], agreement=agreement,
                                  owner_role_id=owner_role, valid_from="2026-10-01T00:00:00Z", version=version,
                                  previous_policy_hash=previous.policy_hash() if previous else None)


def _proposal(policy, action=org.ROLE_ISSUE, proposer="alice", label="p"):
    return org.OrganizationActionProposal(
        proposal_id=f"prop-{label}", organization_anchor_id=ANCHOR, policy_hash=policy.policy_hash(),
        action_class=action, payload_hash=b"\x01" * 32, payload_summary="test", audience=ANCHOR,
        created_at=T0, expires_at=T_END, nonce=label.encode(), proposer=PARTY[proposer])


def _bundle(proposal, names, role=OWNER_ROLE):
    return org.ApprovalBundle(proposal, [org.OrganizationApproval.signed(proposal, PARTY[n], _signer(n), T_APPROVE, role)
                                         for n in names])


def _amend(current, nxt, names, label, role=OWNER_ROLE):
    proposal = org.amendment_proposal(current, nxt, organization_anchor_id=ANCHOR, proposer=PARTY["alice"],
                                      proposal_id=f"amend-{label}", created_at=T0, expires_at=T_END, nonce=label.encode())
    return _bundle(proposal, names, role)


def test_ge_start_one_owner_gives_roles_and_outsider_cannot():
    v1 = _policy_for(["alice"])
    assert org.evaluate(v1, _bundle(_proposal(v1), ["alice"]), NOW).rule_id == ROLES_RULE
    with pytest.raises(org.OrganizationFailure) as refused:
        org.evaluate(v1, _bundle(_proposal(v1, proposer="mallory"), ["mallory"]), NOW)
    assert refused.value.code == "approverNotMember"


def test_ge_owner_change_is_a_new_version_needing_all_owners():
    v1 = _policy_for(["alice"])
    v2 = _policy_for(["alice", "bob"], version=2, previous=v1)
    org.verify_amendment(v1, v2, _amend(v1, v2, ["alice"], "v2"), ANCHOR)
    v3 = _policy_for(["alice", "bob", "mallory"], version=3, previous=v2)
    with pytest.raises(org.OrganizationFailure) as refused:
        org.verify_amendment(v2, v3, _amend(v2, v3, ["alice"], "v3"), ANCHOR)
    assert (refused.value.code, str(refused.value)) == ("approvalsRefused", "approvalsRefused: clauseNotSatisfied")
    org.verify_amendment(v2, v3, _amend(v2, v3, ["alice", "bob"], "v3b"), ANCHOR)

    skipped = _policy_for(["alice", "bob"], version=3, previous=v1)
    with pytest.raises(org.OrganizationFailure) as refused:
        org.verify_amendment(v1, skipped, _amend(v1, skipped, ["alice"], "skip"), ANCHOR)
    assert refused.value.code == "versionNotNext"
    role_bundle = _bundle(_proposal(v1), ["alice"])
    with pytest.raises(org.OrganizationFailure) as refused:
        org.verify_amendment(v1, v2, role_bundle, ANCHOR)
    assert refused.value.code == "proposalIsNotAnAmendment"


@pytest.mark.parametrize("agreement,owners,approvers,action,expected", [
    (org.ROLES_ONE_GOVERNANCE_ALL, ["alice", "bob"], ["alice"], org.ROLE_ISSUE, f"met:{ROLES_RULE}:0"),
    (org.ROLES_ONE_GOVERNANCE_ALL, ["alice", "bob"], ["alice"], org.POLICY_AMEND, "clauseNotSatisfied"),
    (org.ALL_TWO, ["alice", "bob"], ["alice"], org.ROLE_ISSUE, "clauseNotSatisfied"),
    (org.ALL_TWO, ["alice", "bob"], ["alice", "bob"], org.POLICY_AMEND, f"met:{GOVERNANCE_RULE}:0"),
    (org.ONE_ALONE, ["alice", "bob"], ["bob"], org.POLICY_AMEND, f"met:{GOVERNANCE_RULE}:0"),
    (org.TWO_OF_THREE, ["alice", "bob", "mallory"], ["alice"], org.ROLE_REVOKE, "clauseNotSatisfied"),
    (org.TWO_OF_THREE, ["alice", "bob", "mallory"], ["bob", "mallory"], org.ROLE_REVOKE, f"met:{ROLES_RULE}:0"),
    (org.TWO_OF_THREE, ["alice", "bob", "mallory"], ["alice", "mallory"], org.POLICY_AMEND, f"met:{GOVERNANCE_RULE}:0"),
])
def test_ge_agreement_templates(agreement, owners, approvers, action, expected):
    policy = _policy_for(owners, agreement)
    assert org.bundle_verdict(policy, _bundle(_proposal(policy, action, label=action), approvers), NOW) == expected


def test_ge_impossible_quorum_is_refused_when_the_policy_is_built():
    with pytest.raises(org.OrganizationFailure) as refused:
        _policy_for(["alice"], org.ALL_TWO)
    assert refused.value.code == "quorumCannotBeMet"


def test_ge_genesis_founders_must_be_the_owners():
    v1 = _policy_for(["alice", "bob"])
    seal = org.OrganizationGenesisSeal(anchor_id=ANCHOR, display_name="G", initial_policy_hash=v1.policy_hash(),
                                       custodian_key=PARTY["custodian"], founders=[PARTY["alice"]], sealed_at=T0)
    seal.sign(PARTY["alice"], _signer("alice"), T0)
    assert org.seal_verdict(seal, v1) == "ownerNotFounder"
    seal.founders.append(PARTY["bob"])
    assert org.seal_verdict(seal, v1) == "founderSignatureInvalid"  # Alice signed the old founder list
    seal.sign(PARTY["alice"], _signer("alice"), T0)
    assert org.seal_verdict(seal, v1) == "founderSignatureMissing"
    seal.sign(PARTY["bob"], _signer("bob"), T0)
    assert org.seal_verdict(seal, v1) == "valid"


def _rig():
    """The Swift fixture's role credential, a trusted issuer and a fresh mirror."""
    credential = _decode(CASES["org.role.valid"])
    issuer = CASES["org.role.valid"]["related"]["issuerDID"]
    registry = org.CredentialStatusRegistry()
    registry.accept(_decode(CASES["org.status.v1"]), now=NOW)
    return credential, issuer, registry


def _access(credential, issuer, registry, now=NOW, expected_role=RESEARCHER_ROLE, trusted=True):
    return org.role_access(
        credential, trusted_issuers={issuer: ["informasjonssystemer.researcher"]} if trusted else {},
        context_id="informasjonssystemer.researcher", requester_did=il.did_key(PARTY["bob"]),
        required_type="InteropGruppeRoleCredential", expected_role=expected_role, registry=registry, now=now)


def test_ge_role_opens_until_revoked_and_stale_mirror_fails_closed():
    credential, issuer, registry = _rig()
    granted = _access(credential, issuer, registry)
    assert granted.decision == "trusted", granted.reasons
    assert "revocation_status_valid" in granted.reasons
    assert _access(credential, issuer, registry, expected_role=SUPERVISOR_ROLE).decision == "untrusted"

    stale = _access(credential, issuer, registry, now=NOW + org.DEFAULT_MAXIMUM_AGE + 1)
    assert stale.decision == "untrusted" and "revocation_status_unknown" in stale.reasons

    registry.accept(_decode(CASES["org.status.v2"]), now=NOW)
    revoked = _access(credential, issuer, registry)
    assert revoked.decision == "untrusted" and "revocation_check_failed" in revoked.reasons

    with pytest.raises(org.OrganizationFailure) as refused:
        registry.accept(_decode(CASES["org.status.v1"]), now=NOW)
    assert refused.value.code == "sequenceNotNewer"
    with pytest.raises(org.OrganizationFailure) as refused:
        registry.accept(_decode(CASES["org.status.wrong-key"]), now=NOW)
    assert refused.value.code == "signatureInvalid"


def test_ge_untrusted_issuer_expired_role_and_tampered_role_are_refused():
    credential, issuer, registry = _rig()
    assert _access(credential, issuer, registry, trusted=False).reasons == ["issuer_not_registered_or_inactive"]

    after_end = il.parse_iso8601("2027-07-01T00:00:00Z").timestamp()
    registry.accept(_decode(CASES["org.status.v1"]), now=after_end)  # same list again refreshes the mirror
    expired = _access(credential, issuer, registry, now=after_end)
    assert expired.decision == "untrusted" and "vc_subject_validity_expired" in expired.reasons

    tampered = _decode(CASES["org.role.tampered"])
    refused = _access(tampered, issuer, registry, expected_role=SUPERVISOR_ROLE)
    assert refused.decision == "untrusted" and "vc_signature_invalid" in refused.reasons


def test_ge_status_list_is_deduplicated_and_sorted_like_swift():
    status = org.OrganizationRoleStatusList.make(organization_anchor_id=ANCHOR, issuer_did="did:key:z", sequence=3,
                                                 issued_at=T0, revoked_credential_ids=["b", "a", "b"])
    assert status.revoked_credential_ids == ["a", "b"]
    # What the owners approve is a code with ids, never a sentence.
    assert status.summary("G", ["b", "a"]) == \
        '{"args":{"count":"2","credentials":["a","b"],"group":"G","sequence":"3"},"code":"summary.role-revoke"}'


# ---------------------------------------------------------------------------
# test.ge.condition-interop: the shared access table (Python column)
# ---------------------------------------------------------------------------

MATRIX = json.loads((FIXTURES / "org.access-matrix.json").read_text(encoding="utf-8"))
# The credential's subject (bob) presents it, or a stranger (mallory, as in the other group tests) does.
REQUESTERS = {None: "bob", "stranger": "mallory"}


def test_access_matrix_has_the_five_condition_interop_scenarios():
    assert len(MATRIX["scenarios"]) == 8
    assert {"valid", "stranger", "wrong-role", "revoked", "expired"} <= {s["id"] for s in MATRIX["scenarios"]}


@pytest.mark.parametrize("scenario", MATRIX["scenarios"], ids=lambda s: s["id"])
def test_access_matrix_matches_shared_table(scenario):
    credential = _decode(CASES["org.role.tampered" if scenario["credential"] == "tampered" else "org.role.valid"])
    issuer = CASES["org.role.valid"]["related"]["issuerDID"]
    # "expired": check after the signed validUntil (2027-06-30) instead of issuing a new credential.
    now = il.parse_iso8601("2027-07-01T00:00:00Z").timestamp() if scenario["credential"] == "expired" else NOW
    registry = org.CredentialStatusRegistry()
    mirrored_at = now - MATRIX["maximumMirrorAgeSeconds"] - 1 if scenario["status"] == "stale" else now
    registry.accept(_decode(CASES["org.status.v1"]), now=mirrored_at)
    if scenario["status"] == "revoked":
        registry.accept(_decode(CASES["org.status.v2"]), now=mirrored_at)
    result = org.role_access(
        credential,
        trusted_issuers={issuer: [MATRIX["contextId"]]} if scenario["issuerTrusted"] else {},
        context_id=MATRIX["contextId"], requester_did=il.did_key(PARTY[REQUESTERS[scenario.get("requester")]]),
        required_type="InteropGruppeRoleCredential", expected_role=scenario["expectedRole"],
        registry=registry, now=now)
    assert ("met" if result.decision == "trusted" else "unresolved") == scenario["decision"], result.reasons
    assert scenario["reason"] in result.reasons


# ---------------------------------------------------------------------------
# Membership (PDD_medlemsbevis-gruppe_2026-11-24): moderator, admittedVia,
# the national-ID pseudonym and the shared access table (Python column)
# ---------------------------------------------------------------------------

CAROL = PARTY["carol"]


def _moderated(**changes):
    args = dict(policy_id=ANCHOR, owners=[PARTY["alice"]], agreement=org.ROLES_ONE_GOVERNANCE_ALL,
                owner_role_id=OWNER_ROLE, moderator_role_id=MODERATOR_ROLE, member_role_id=MEMBER_ROLE,
                valid_from="2026-10-01T00:00:00Z", moderators=[CAROL])
    args.update(changes)
    return org.owner_group_policy(**args)


def test_membership_policy_and_credentials_build_like_swift():
    custodian_sign, _ = v.ed25519_signer(SEEDS["custodian"])
    moderated = _moderated()
    assert moderated.to_json_bytes() == _b(CASES["org.policy.moderated"]["encodedBase64"])
    swift_policy_hash = _b(CASES["org.policy.moderated"]["related"]["policyHashBase64"])
    assert moderated.policy_hash() == swift_policy_hash
    assert [rule.rule_id for rule in moderated.rules] == [ROLES_RULE, GOVERNANCE_RULE, MEMBERSHIP_RULE]

    for case_id, via, serial in (("org.membership.moderator", org.ADMITTED_BY_MODERATOR, "0101"),
                                 ("org.membership.national-id", org.ADMITTED_BY_NATIONAL_ID_NO, "0102")):
        credential = org.unsigned_role_credential(
            organization_anchor_id=ANCHOR, credential_type="InteropGruppeRoleCredential",
            custodian=PARTY["custodian"], subject=PARTY["bob"], role=moderated.member_role_id, cohort=None,
            valid_until="2027-06-30", policy_hash=swift_policy_hash,
            issued_at=il.parse_iso8601("2026-10-27T11:59:45Z").timestamp(),
            claim_uuid=f"0201E000-0000-4000-8000-00000000{serial}", member_role_id=moderated.member_role_id,
            admitted_via=via)
        credential.proof.signature_data = custodian_sign(credential.unsigned_bytes())
        assert credential.to_json_bytes() == _b(CASES[case_id]["encodedBase64"]), case_id
        assert org.role_summary(credential, "Interop-gruppa (test)") == CASES[case_id]["related"]["summary"]
        assert org.role_payload_hash(credential) == _b(CASES[case_id]["related"]["payloadHashBase64"])
        assert org.is_membership(credential, moderated.member_role_id)
        assert "pseudonym" not in json.dumps(credential.credential_subject)


def test_policy_without_moderators_is_unchanged():
    plain = _policy_for(["alice"])
    assert [rule.rule_id for rule in plain.rules] == [ROLES_RULE, GOVERNANCE_RULE]
    assert plain.member_role_id is None
    assert plain.to_json_bytes() == _b(CASES["org.policy.v1"]["encodedBase64"])


def test_admitted_via_only_on_membership():
    common = dict(organization_anchor_id=ANCHOR, credential_type="X", custodian=PARTY["custodian"],
                  subject=PARTY["bob"], cohort=None, valid_until="2027-06-30", policy_hash=b"\0" * 32,
                  issued_at=0.0, claim_uuid="c", member_role_id=MEMBER_ROLE)
    with pytest.raises(org.OrganizationFailure):
        org.unsigned_role_credential(role=RESEARCHER_ROLE, admitted_via=org.ADMITTED_BY_MODERATOR, **common)
    with pytest.raises(org.OrganizationFailure):
        org.unsigned_role_credential(role=MEMBER_ROLE, **common)
    with pytest.raises(org.OrganizationFailure):
        org.unsigned_role_credential(role=MEMBER_ROLE, admitted_via="national-id:SE", **common)
    # Without a member role nothing can carry admittedVia.
    with pytest.raises(org.OrganizationFailure):
        org.unsigned_role_credential(role=MEMBER_ROLE, admitted_via=org.ADMITTED_BY_MODERATOR,
                                     **{**common, "member_role_id": None})


def test_moderator_admits_members_but_gives_no_other_role():
    policy = _decode(CASES["org.policy.moderated"])
    assert org.bundle_verdict(policy, _decode(CASES["org.bundle.membership-admit.moderator"]), NOW) == \
        f"met:{MEMBERSHIP_RULE}:0"
    assert org.bundle_verdict(policy, _decode(CASES["org.bundle.role-issue.moderator"]), NOW) == \
        CASES["org.bundle.role-issue.moderator"]["expect"]["verdict"]
    # The owner may still admit by the roles quorum (clause 1).
    owner_admit = _bundle(_proposal(policy, action=org.MEMBERSHIP_ADMIT, label="owner-admit"), ["alice"])
    assert org.bundle_verdict(policy, owner_admit, NOW) == f"met:{MEMBERSHIP_RULE}:1"


def test_owner_who_is_moderator_is_one_member_with_both_roles():
    policy = _moderated(moderators=[PARTY["alice"]])
    assert [member.roles for member in policy.members] == [[OWNER_ROLE, MODERATOR_ROLE]]
    with pytest.raises(org.OrganizationFailure):
        _moderated(moderators=[CAROL, CAROL])
    for changes, code in (({"moderator_role_id": None}, "membershipRolesMissing"),
                          ({"member_role_id": None}, "membershipRolesMissing"),
                          ({"moderator_role_id": OWNER_ROLE}, "moderatorRoleIsOwnerRole"),
                          ({"member_role_id": OWNER_ROLE}, "invalidPolicy"),
                          ({"member_role_id": "member"}, "invalidPolicy")):
        with pytest.raises(org.OrganizationFailure) as refused:
            _moderated(**changes)
        assert refused.value.code == code


MEMBERSHIP_MATRIX = json.loads((FIXTURES / "org.membership.access-matrix.json").read_text(encoding="utf-8"))
REQUIREMENTS = {
    "member": (org.FIELD_ROLE, MEMBER_ROLE),
    "national-id": (org.FIELD_ADMITTED_VIA, org.ADMITTED_BY_NATIONAL_ID_NO),
}


@pytest.mark.parametrize("scenario", MEMBERSHIP_MATRIX["scenarios"], ids=lambda s: s["id"])
def test_membership_access_matrix_matches_shared_table(scenario):
    if scenario["tamper"]:
        case_id = "org.membership.tampered"
    elif scenario["admittedVia"] == org.ADMITTED_BY_MODERATOR:
        case_id = "org.membership.moderator"
    else:
        case_id = "org.membership.national-id"
    credential = _decode(CASES[case_id])
    issuer = CASES[case_id]["related"]["issuerDID"]
    registry = org.CredentialStatusRegistry()
    mirrored_at = NOW - MEMBERSHIP_MATRIX["maximumMirrorAgeSeconds"] - 1 if scenario["status"] == "stale" else NOW
    registry.accept(_decode(CASES["org.status.v1"]), now=mirrored_at)
    if scenario["status"] == "revoked":
        registry.accept(_decode(CASES["org.status.membership-revoked"]), now=mirrored_at)
    path, value = REQUIREMENTS[scenario["requirement"]]
    result = org.role_access(
        credential,
        trusted_issuers={issuer: [MEMBERSHIP_MATRIX["contextId"]]} if scenario["issuerTrusted"] else {},
        context_id=MEMBERSHIP_MATRIX["contextId"], requester_did=il.did_key(PARTY["bob"]),
        required_type="InteropGruppeRoleCredential", expected_role=value, subject_path=path,
        registry=registry, now=NOW)
    assert ("met" if result.decision == "trusted" else "unresolved") == scenario["decision"], result.reasons
    assert scenario["reason"] in result.reasons


PSEUDONYMS = json.loads((FIXTURES / "org.membership.pseudonym-vectors.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", PSEUDONYMS["vectors"], ids=lambda x: x["id"])
def test_national_id_pseudonym_matches_swift(vector):
    assert PSEUDONYMS["domain"] == org.NATIONAL_ID_PSEUDONYM_DOMAIN
    assert org.group_national_id_pseudonym(
        key=bytes.fromhex(vector["keyHex"]), group_anchor_id=vector["groupAnchorID"],
        country=vector["country"], number=vector["number"]) == vector["pseudonym"]


def test_national_id_pseudonym_refuses_bad_input():
    key = bytes.fromhex(PSEUDONYMS["vectors"][0]["keyHex"])
    for bad in PSEUDONYMS["malformed"]:
        with pytest.raises(org.OrganizationFailure) as failure:
            org.group_national_id_pseudonym(key=key, group_anchor_id="entity:a", number=bad["number"])
        assert failure.value.args[0] == bad["error"]
    with pytest.raises(org.OrganizationFailure) as failure:
        org.group_national_id_pseudonym(key=bytes.fromhex(PSEUDONYMS["shortKey"]["keyHex"]),
                                        group_anchor_id="entity:a", number="01017012345")
    assert failure.value.args[0] == PSEUDONYMS["shortKey"]["error"]


# ---------------------------------------------------------------------------
# Iteration 6 (test.ge.role-node, test.ge.quorum-per-access): the same
# verdicts with role ids nobody chose, and an amendment decided only under the
# rule amendmentRuleID names
# ---------------------------------------------------------------------------


def _validation_variants(owner, moderator, member):
    """Swift's `org.policy-validate.*` cases, rebuilt on the given role ids."""
    def moderated(change=None):
        policy = org.owner_group_policy(policy_id=ANCHOR, owners=[PARTY["alice"]],
                                        agreement=org.ROLES_ONE_GOVERNANCE_ALL, owner_role_id=owner,
                                        moderator_role_id=moderator, member_role_id=member,
                                        valid_from="2026-10-01T00:00:00Z", moderators=[CAROL])
        if change:
            change(policy)
        return policy

    def owner_not_required(policy):
        for rule in policy.rules:
            if rule.rule_id == policy.amendment_rule_id:
                rule.any_of = [org.ApprovalClause([org.RoleCount(moderator, 1)])]

    def setter(name, value):
        return lambda policy: setattr(policy, name, value)

    def rule_id(index, value):
        return lambda policy: setattr(policy.rules[index], "rule_id", value)

    return {
        "sole-proprietorship": org.sole_proprietorship(policy_id=ANCHOR, owner=PARTY["alice"], owner_role_id=owner,
                                                       valid_from="2026-10-01T00:00:00Z"),
        "owners-without-members": _policy_for(["alice"], owner_role=owner),
        "moderated": moderated(),
        "member-is-owner": moderated(setter("member_role_id", owner)),
        "member-approves": moderated(setter("member_role_id", moderator)),
        "owner-not-held": moderated(setter("owner_role_id", "x9k2m4p6r8tq")),
        "owner-not-required": moderated(owner_not_required),
        "membership-without-member-role": moderated(setter("member_role_id", None)),
        "amendment-rule-missing": moderated(setter("amendment_rule_id", "nowhere")),
        "role-id-non-ascii": moderated(lambda p: p.members[0].roles.append(owner[:-1] + "å")),
        "role-id-padded": moderated(setter("member_role_id", " " + member[:-1])),
        "rule-id-duplicate": moderated(lambda p: setattr(p.rules[2], "rule_id", p.rules[0].rule_id)),
        "rule-id-word": moderated(rule_id(0, "roles")),
        "rule-id-non-ascii": moderated(rule_id(0, ROLES_RULE[:-1] + "ø")),
    }


def test_python_builds_swifts_policy_validation_cases():
    for name, policy in _validation_variants(OWNER_ROLE, MODERATOR_ROLE, MEMBER_ROLE).items():
        case = CASES[f"org.policy-validate.{name}"]
        assert policy.to_json_bytes() == _b(case["encodedBase64"]), name
        assert policy.validation_verdict() == case["expect"]["verdict"], name


def test_random_role_ids_give_the_same_verdicts():
    for _ in range(5):
        owner, moderator, member = (org.random_group_id() for _ in range(3))
        if len({owner, moderator, member, "x9k2m4p6r8tq"}) < 4:
            continue
        for name, policy in _validation_variants(owner, moderator, member).items():
            assert policy.validation_verdict() == CASES[f"org.policy-validate.{name}"]["expect"]["verdict"], name
        for agreement, owners, approvers, action, expected in [
            (org.ROLES_ONE_GOVERNANCE_ALL, ["alice", "bob"], ["alice"], org.ROLE_ISSUE, f"met:{ROLES_RULE}:0"),
            (org.ROLES_ONE_GOVERNANCE_ALL, ["alice", "bob"], ["alice"], org.POLICY_AMEND, "clauseNotSatisfied"),
            (org.ALL_TWO, ["alice", "bob"], ["alice", "bob"], org.POLICY_AMEND, f"met:{GOVERNANCE_RULE}:0"),
            (org.TWO_OF_THREE, ["alice", "bob", "mallory"], ["bob", "mallory"], org.ROLE_REVOKE,
             f"met:{ROLES_RULE}:0"),
        ]:
            policy = _policy_for(owners, agreement, owner_role=owner)
            bundle = _bundle(_proposal(policy, action, label=action), approvers, role=owner)
            assert org.bundle_verdict(policy, bundle, NOW) == expected
            # A word in place of the id grants nothing.
            worded = _bundle(_proposal(policy, action, label=action), approvers, role="owner")
            assert org.bundle_verdict(policy, worded, NOW) == "approverLacksRole"


def test_an_amendment_is_decided_only_under_the_amendment_rule():
    policy = _decode(CASES["org.policy.two-amend-rules"])
    assert [rule.rule_id for rule in policy.rules_covering(org.POLICY_AMEND)][0] != policy.amendment_rule_id
    for case_id in ("org.bundle.amend-two-rules.only-alice", "org.bundle.amend-two-rules.both"):
        bundle = _decode(CASES[case_id])
        assert org.bundle_verdict(policy, bundle, NOW) == CASES[case_id]["expect"]["verdict"]
    # The first covering rule alone would let Alice through; decide does not.
    only_alice = _decode(CASES["org.bundle.amend-two-rules.only-alice"])
    assert org.evaluate(policy, only_alice, NOW).rule_id != policy.amendment_rule_id
    nxt = _policy_for(["alice"], version=2, previous=policy)
    with pytest.raises(org.OrganizationFailure) as refused:
        org.verify_amendment(policy, nxt, _amend(policy, nxt, ["alice"], "two-rules"), ANCHOR)
    assert refused.value.code == "approvalsRefused"
    org.verify_amendment(policy, nxt, _amend(policy, nxt, ["alice", "bob"], "two-rules-both"), ANCHOR)


def test_an_amended_policy_must_validate():
    v1 = _policy_for(["alice"])
    worded = _policy_for(["alice", "bob"], version=2, previous=v1)
    worded.owner_role_id = "owner"
    with pytest.raises(org.OrganizationFailure) as refused:
        org.verify_amendment(v1, worded, _amend(v1, worded, ["alice"], "worded"), ANCHOR)
    assert (refused.value.code, str(refused.value)) == ("invalidPolicy", "invalidPolicy: invalidRoleID")


def test_amendment_summary_names_every_change_as_a_code():
    v1, v2 = _decode(CASES["org.policy.v1"]), _decode(CASES["org.policy.v2"])
    summary = org.OrganizationSummary.decode(org.amendment_summary(v1, v2))
    assert summary.code == org.SUMMARY_POLICY_AMEND
    assert summary.list("granted") == [f"{OWNER_ROLE} {PARTY['bob'].uuid}"]
    assert (summary.text("from"), summary.text("to")) == ("1", "2")
    moderated = _decode(CASES["org.policy.moderated"])
    added = org.OrganizationSummary.decode(org.amendment_summary(v1, moderated))
    assert added.text("membershipRule") == "added" and added.text("memberRoleID") == MEMBER_ROLE
    assert added.list("rolesAdded") == sorted([MODERATOR_ROLE, MEMBER_ROLE])
