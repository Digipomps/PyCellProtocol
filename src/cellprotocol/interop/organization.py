"""Organizations owned by a group, as CellProtocol Swift does it.

An organization (`EntityKind.organization`) is sealed to a signed
`GovernancePolicy` that names its owners. Which actions one owner may take
alone and which need more is an ownership agreement, and it is data: the
agreement only builds the policy's signing rules. Changing owners or the
agreement is a new policy version in a hash chain, approved under the
previous version's amendment rule. The organization key never changes.

Owners approve a concrete `OrganizationActionProposal` with their own keys.
The organization key (held by the vault) signs role credentials and status
lists only once `evaluate` says a rule holds. A node checks a role
credential locally against a mirrored, signed status list; a missing or
stale mirror gives `unknown`, which fails closed.

Verdicts and error codes are the Swift case names, so every answer can be
compared case by case with `fixtures/interop/v1/org.*`.

Swift sources (CellProtocol `Sources/CellBase/Organization`):
`GovernancePolicy.swift`, `GovernancePolicyEvaluator.swift`,
`OrganizationApproval.swift`, `OwnershipAgreement.swift`,
`OrganizationGenesis.swift`, `OrganizationRoles.swift`; the role access check
follows `VerifiableCredentials/TrustedIssuerCell.swift`.
"""

from __future__ import annotations

import dataclasses

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

from .canonical import canonical_payload
from .identity_link import VCClaim, VCProof, did_key, iso8601, parse_iso8601, public_key_from_did_key
from .models import (
    IdentityLinkFreshAuthEvidence,
    IdentityPublicKeyDescriptor,
    WireModel,
    _s,
)
from .verify import Signer, VerificationFailure, verify_signature


class OrganizationFailure(VerificationFailure):
    """A Swift `GovernanceEvaluationError`, `OrganizationGenesisError`,
    `GovernancePolicyChainError` or `OwnershipAgreementError` case name."""


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ---------------------------------------------------------------------------
# Action classes and roles
# ---------------------------------------------------------------------------

ROLE_ISSUE = "role.issue"
ROLE_REVOKE = "role.revoke"
ROLE_STATUS_PUBLISH = "role.status.publish"
POLICY_AMEND = "policy.amend"
ROLE_ACTIONS = [ROLE_ISSUE, ROLE_REVOKE, ROLE_STATUS_PUBLISH]
# Admit or revoke a member (role `member`) and nothing else, so a moderator
# cannot give any other role. purpose://candidate.medlemsbevis-gruppe.moderator-admits
MEMBERSHIP_ADMIT = "membership.admit"
MEMBERSHIP_REVOKE = "membership.revoke"
MEMBERSHIP_ACTIONS = [MEMBERSHIP_ADMIT, MEMBERSHIP_REVOKE]
MEMBERSHIP_ACTION_PREFIX = "membership."
WILDCARD_ACTION = "*"


# ---------------------------------------------------------------------------
# Ids that mean nothing (GroupIdentifier.swift)
# ---------------------------------------------------------------------------
#
# purpose://candidate.informasjonssystemer-gruppeentitet.role-node
# A role, a rule or a template a group or a template makes is pointed at by an
# id that means nothing: ASCII [a-z0-9-], exactly GROUP_ID_LENGTH characters.
# Which role owns the group and which role a member holds is said by the
# policy (`owner_role_id`, `member_role_id`), never by a word this code knows.
# Checked on the string as given: nothing is trimmed, folded or normalised.

GROUP_ID_LENGTH = 12
GROUP_ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-"
_GROUP_ID_ALLOWED = frozenset(GROUP_ID_ALPHABET)


def is_valid_group_id(value: str) -> bool:
    """`GroupIdentifier.isValid`: exactly GROUP_ID_LENGTH bytes, each in the alphabet."""
    return isinstance(value, str) and len(value) == GROUP_ID_LENGTH and all(c in _GROUP_ID_ALLOWED for c in value)


def random_group_id() -> str:
    """`GroupIdentifier.random`: a fresh id from the letters and digits of the alphabet."""
    import secrets

    pool = GROUP_ID_ALPHABET[:-1]
    return "".join(secrets.choice(pool) for _ in range(GROUP_ID_LENGTH))


# ---------------------------------------------------------------------------
# Policy models
# ---------------------------------------------------------------------------


@dataclass
class MonetaryAmount(WireModel):
    minor_units: int
    currency: str

    SPECS = {"minor_units": _s("minorUnits", "int"), "currency": _s("currency")}


@dataclass
class ActionLimits(WireModel):
    max_amount: Optional[MonetaryAmount] = None

    SPECS = {"max_amount": _s("maxAmount", "model", model=MonetaryAmount, optional=True)}


@dataclass
class RoleCount(WireModel):
    role: str
    minimum: int

    SPECS = {"role": _s("role"), "minimum": _s("minimum", "int")}


@dataclass
class ApprovalClause(WireModel):
    requirements: list[RoleCount]
    distinct_persons: bool = True

    SPECS = {
        "requirements": _s("requirements", "models", model=RoleCount),
        "distinct_persons": _s("distinctPersons", "bool"),
    }


@dataclass
class SigningRule(WireModel):
    rule_id: str
    any_of: list[ApprovalClause]
    action_classes: list[str]
    excluded_actions: list[str] = field(default_factory=list)
    limits: Optional[ActionLimits] = None
    requires_fresh_auth: bool = False

    SPECS = {
        "rule_id": _s("ruleID"),
        "any_of": _s("anyOf", "models", model=ApprovalClause),
        "action_classes": _s("actionClasses", "strs"),
        "excluded_actions": _s("excludedActions", "strs"),
        "limits": _s("limits", "model", model=ActionLimits, optional=True),
        "requires_fresh_auth": _s("requiresFreshAuth", "bool"),
    }


@dataclass
class PolicyEvidenceReference(WireModel):
    kind: str
    reference: str

    SPECS = {"kind": _s("kind"), "reference": _s("reference")}


@dataclass
class OrganizationMember(WireModel):
    identity: IdentityPublicKeyDescriptor
    roles: list[str]
    valid_from: str
    valid_until: Optional[str] = None

    SPECS = {
        "identity": _s("identity", "model", model=IdentityPublicKeyDescriptor),
        "roles": _s("roles", "strs"),
        "valid_from": _s("validFrom"),
        "valid_until": _s("validUntil", optional=True),
    }


class GovernancePolicyValidationError(OrganizationFailure):
    """`GovernancePolicyValidationError`: `code` is the Swift case name (what
    the `org.policy-validate.*` fixtures carry), `reason_code` its snake-case
    reason code."""

    REASON_CODES = {
        "invalidRoleID": "invalid_role_id",
        "ownerRoleNotHeld": "owner_role_not_held",
        "invalidRuleID": "invalid_rule_id",
        "duplicateRuleID": "duplicate_rule_id",
        "amendmentRuleMissing": "amendment_rule_missing",
        "ownerRoleNotRequiredByAmendmentRule": "owner_role_not_required_by_amendment_rule",
        "memberRoleMissing": "member_role_missing",
        "memberRoleIsOwnerRole": "member_role_is_owner_role",
        "memberRoleApproves": "member_role_approves",
    }

    @property
    def reason_code(self) -> str:
        return self.REASON_CODES[self.code]


def covers(rule: "SigningRule", action_class: str) -> bool:
    """`GovernancePolicyEvaluator.covers`: the rule names the class or the
    wildcard. The one filter for the evaluator and for surfaces."""
    return action_class in rule.action_classes or WILDCARD_ACTION in rule.action_classes


def _names_membership(rule: "SigningRule") -> bool:
    return any(action.startswith(MEMBERSHIP_ACTION_PREFIX) for action in rule.action_classes)


def _counted_roles(rules: Iterable["SigningRule"]) -> list[str]:
    return [requirement.role for rule in rules for clause in rule.any_of for requirement in clause.requirements]


@dataclass
class GovernancePolicy(WireModel):
    policy_id: str
    version: int
    members: list[OrganizationMember]
    rules: list[SigningRule]
    amendment_rule_id: str
    owner_role_id: str
    valid_from: str
    member_role_id: Optional[str] = None
    evidence: list[PolicyEvidenceReference] = field(default_factory=list)
    previous_policy_hash: Optional[bytes] = None

    SPECS = {
        "policy_id": _s("policyID"),
        "version": _s("version", "int"),
        "previous_policy_hash": _s("previousPolicyHash", "bytes", optional=True),
        "members": _s("members", "models", model=OrganizationMember),
        "rules": _s("rules", "models", model=SigningRule),
        "amendment_rule_id": _s("amendmentRuleID"),
        "owner_role_id": _s("ownerRoleID"),
        "member_role_id": _s("memberRoleID", optional=True),
        "evidence": _s("evidence", "models", model=PolicyEvidenceReference),
        "valid_from": _s("validFrom"),
    }

    def policy_hash(self) -> bytes:
        return sha256(self.canonical_payload())

    def rule(self, rule_id: str) -> Optional[SigningRule]:
        """The rule with this id. Ids are unique in a valid policy."""
        return next((rule for rule in self.rules if rule.rule_id == rule_id), None)

    def rules_covering(self, action_class: str) -> list[SigningRule]:
        """`rules(covering:)`: every rule covering the class, in policy order."""
        return [rule for rule in self.rules if covers(rule, action_class)]

    @property
    def owners(self) -> list[IdentityPublicKeyDescriptor]:
        """The members holding `owner_role_id`."""
        return [member.identity for member in self.members if self.owner_role_id in member.roles]

    @property
    def covers_membership(self) -> bool:
        """A rule names a `membership.*` class. A wildcard rule does not count."""
        return any(_names_membership(rule) for rule in self.rules)

    @property
    def moderator_role_ids(self) -> list[str]:
        """Every role other than `owner_role_id` a rule for `membership.*` requires, sorted."""
        admitting = set(_counted_roles(rule for rule in self.rules if _names_membership(rule)))
        admitting.discard(self.owner_role_id)
        return sorted(admitting)

    @property
    def moderators(self) -> list[IdentityPublicKeyDescriptor]:
        admitting = set(self.moderator_role_ids)
        return [member.identity for member in self.members if any(role in admitting for role in member.roles)]

    @property
    def role_ids(self) -> set[str]:
        """Every role id the policy names: held, counted, or owner or member role."""
        ids = {role for member in self.members for role in member.roles}
        ids.update(_counted_roles(self.rules))
        ids.add(self.owner_role_id)
        if self.member_role_id is not None:
            ids.add(self.member_role_id)
        return ids

    def validate(self) -> None:
        """`GovernancePolicy.validate`: fails closed on a policy that does not
        say, in ids of the right format, who owns the group and which role a
        member holds. Check for check in Swift's order."""
        def refuse(code: str, detail: str = "") -> GovernancePolicyValidationError:
            return GovernancePolicyValidationError(code, detail)

        for role in (role for member in self.members for role in member.roles):
            if not is_valid_group_id(role):
                raise refuse("invalidRoleID", role)
        counted = _counted_roles(self.rules)
        for role in counted:
            if not is_valid_group_id(role):
                raise refuse("invalidRoleID", role)
        if not is_valid_group_id(self.owner_role_id):
            raise refuse("invalidRoleID", self.owner_role_id)
        rule_ids: set[str] = set()
        for rule in self.rules:
            if not is_valid_group_id(rule.rule_id):
                raise refuse("invalidRuleID", rule.rule_id)
            if rule.rule_id in rule_ids:
                raise refuse("duplicateRuleID", rule.rule_id)
            rule_ids.add(rule.rule_id)
        if not any(self.owner_role_id in member.roles for member in self.members):
            raise refuse("ownerRoleNotHeld")
        amendment_rule = self.rule(self.amendment_rule_id)
        if amendment_rule is None:
            raise refuse("amendmentRuleMissing")
        if not any(requirement.role == self.owner_role_id
                   for clause in amendment_rule.any_of for requirement in clause.requirements):
            raise refuse("ownerRoleNotRequiredByAmendmentRule")
        if self.member_role_id is None:
            if self.covers_membership:
                raise refuse("memberRoleMissing")
            return
        if not is_valid_group_id(self.member_role_id):
            raise refuse("invalidRoleID", self.member_role_id)
        if self.member_role_id == self.owner_role_id:
            raise refuse("memberRoleIsOwnerRole")
        if self.member_role_id in counted:
            raise refuse("memberRoleApproves")

    def validation_verdict(self) -> str:
        """`valid`, or the Swift case name the policy is refused with."""
        try:
            self.validate()
        except GovernancePolicyValidationError as error:
            return error.code
        return "valid"

    # -- access (GovernancePolicy+Access.swift) ------------------------------

    def deciding_rules(self, action_class: str) -> list[SigningRule]:
        """The amendment rule alone for `policy.amend`, every covering rule otherwise."""
        if action_class == POLICY_AMEND:
            return [rule for rule in self.rules if rule.rule_id == self.amendment_rule_id]
        return self.rules_covering(action_class)

    def deciding_roles(self, action_class: str) -> set[str]:
        return set(_counted_roles(self.deciding_rules(action_class)))

    def member_acting_on(self, presented: IdentityPublicKeyDescriptor, action_class: str) -> Optional[OrganizationMember]:
        """The member whose key `presented` has, holding a role a rule deciding
        `action_class` requires. A display name matches nothing."""
        roles = self.deciding_roles(action_class)
        if not roles:
            return None
        return next((member for member in self.members
                     if same_key(member.identity, presented) and any(role in roles for role in member.roles)), None)

    @property
    def membership_cell_roles(self) -> set[str]:
        """The roles a rule naming `membership.admit` or `membership.revoke` requires."""
        named = set(MEMBERSHIP_CELL_ACTION_CLASSES)
        return set(_counted_roles(rule for rule in self.rules if any(a in named for a in rule.action_classes)))

    def membership_cell_member(self, presented: IdentityPublicKeyDescriptor) -> Optional[OrganizationMember]:
        """The membership cell's condition: a member holding a role a rule for
        `membership.*` names, in a policy that names its member role."""
        if self.member_role_id is None:
            return None
        roles = self.membership_cell_roles
        if not roles:
            return None
        return next((member for member in self.members
                     if same_key(member.identity, presented) and any(role in roles for role in member.roles)), None)

    def owner_member(self, presented: IdentityPublicKeyDescriptor) -> Optional[OrganizationMember]:
        """The group cell's condition in a ready group: a member holding the owner role."""
        return next((member for member in self.members
                     if same_key(member.identity, presented) and self.owner_role_id in member.roles), None)


MEMBERSHIP_CELL_ACTION_CLASSES = list(MEMBERSHIP_ACTIONS)


def same_key(a: IdentityPublicKeyDescriptor, b: IdentityPublicKeyDescriptor) -> bool:
    """`GroupKeyMaterial.same`: uuid, key, algorithm and curve; never the label."""
    return (a.uuid == b.uuid and bool(a.uuid) and a.public_key == b.public_key and bool(a.public_key)
            and a.algorithm == b.algorithm and a.curve_type == b.curve_type)


SOLE_PROPRIETORSHIP_RULE_ID = "n4tdhqbhkxc3"


def sole_proprietorship(*, policy_id: str, owner: IdentityPublicKeyDescriptor, owner_role_id: str,
                        valid_from: str) -> GovernancePolicy:
    """`GovernancePolicy.soleProprietorship`: the owner alone binds the organization."""
    policy = GovernancePolicy(
        policy_id=policy_id, version=1,
        members=[OrganizationMember(owner, [owner_role_id], valid_from)],
        rules=[SigningRule(SOLE_PROPRIETORSHIP_RULE_ID, [ApprovalClause([RoleCount(owner_role_id, 1)])],
                           [WILDCARD_ACTION])],
        amendment_rule_id=SOLE_PROPRIETORSHIP_RULE_ID, owner_role_id=owner_role_id, valid_from=valid_from,
    )
    policy.validate()
    return policy


# ---------------------------------------------------------------------------
# Ownership agreement
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OwnerQuorum:
    kind: str  # one | all | atLeast
    minimum: Optional[int] = None

    def required(self, owner_count: int) -> Optional[int]:
        """Owners needed among `owner_count`, or None when it cannot be met."""
        if owner_count < 1:
            return None
        if self.kind == "one":
            return 1
        if self.kind == "all":
            return owner_count
        if self.kind == "atLeast":
            if self.minimum is None or self.minimum < 1 or self.minimum > owner_count:
                return None
            return self.minimum
        return None


ONE = OwnerQuorum("one")
ALL = OwnerQuorum("all")


def at_least(minimum: int) -> OwnerQuorum:
    return OwnerQuorum("atLeast", minimum)


@dataclass(frozen=True)
class OwnershipAgreement:
    """Rule and template ids mean nothing (purpose quorum-per-access). What a
    rule requires is read from its action classes and role counts; a surface
    names it from the action class, never from the id."""

    template_id: str
    roles: OwnerQuorum
    governance: OwnerQuorum

    # The rule for role issue and revocation (`role.*`).
    ROLES_RULE_ID = "zjvs21ajbrx8"
    # The rule for owners and policy amendments; the policy's `amendmentRuleID`.
    GOVERNANCE_RULE_ID = "irp22kteeet5"
    # Only in a policy that admits members: one moderator, or the owners by the roles quorum.
    MEMBERSHIP_RULE_ID = "4ctzes9n47n8"
    EVIDENCE_KIND = "ownershipAgreement"

    def signing_rules(self, owner_count: int, owner_role_id: str,
                      moderator_role_id: Optional[str] = None) -> list[SigningRule]:
        """The rules this agreement stands for, for `owner_count` owners holding
        `owner_role_id`. With a `moderator_role_id` a third rule lets one
        moderator, or the owners by the roles quorum, admit and revoke members."""
        roles_required = self.roles.required(owner_count)
        if roles_required is None:
            raise OrganizationFailure("quorumCannotBeMet", self.ROLES_RULE_ID)
        governance_required = self.governance.required(owner_count)
        if governance_required is None:
            raise OrganizationFailure("quorumCannotBeMet", self.GOVERNANCE_RULE_ID)
        rules = [
            SigningRule(self.ROLES_RULE_ID, [ApprovalClause([RoleCount(owner_role_id, roles_required)])],
                        list(ROLE_ACTIONS)),
            SigningRule(self.GOVERNANCE_RULE_ID, [ApprovalClause([RoleCount(owner_role_id, governance_required)])],
                        [POLICY_AMEND]),
        ]
        if moderator_role_id is not None:
            rules.append(SigningRule(self.MEMBERSHIP_RULE_ID,
                                     [ApprovalClause([RoleCount(moderator_role_id, 1)]),
                                      ApprovalClause([RoleCount(owner_role_id, roles_required)])],
                                     list(MEMBERSHIP_ACTIONS)))
        return rules


AGREEMENT_EVIDENCE_KIND = OwnershipAgreement.EVIDENCE_KIND
# Roles: one owner. Governance: all owners. The starting agreement.
ROLES_ONE_GOVERNANCE_ALL = OwnershipAgreement("t5mldasy6an7", ONE, ALL)
# Everything needs two owners.
ALL_TWO = OwnershipAgreement("u0g9tw6zabro", at_least(2), at_least(2))
# Any one owner may do anything.
ONE_ALONE = OwnershipAgreement("1h147n3qo0gx", ONE, ONE)
# Two owners for everything; meant for three owners.
TWO_OF_THREE = OwnershipAgreement("zvwnkzsnj4e7", at_least(2), at_least(2))
TEMPLATES = [ROLES_ONE_GOVERNANCE_ALL, ALL_TWO, ONE_ALONE, TWO_OF_THREE]


def owner_group_policy(
    *,
    policy_id: str,
    owners: list[IdentityPublicKeyDescriptor],
    agreement: OwnershipAgreement,
    owner_role_id: str,
    valid_from: str,
    moderator_role_id: Optional[str] = None,
    member_role_id: Optional[str] = None,
    version: int = 1,
    previous_policy_hash: Optional[bytes] = None,
    evidence: Iterable[PolicyEvidenceReference] = (),
    owner_valid_from: Optional[dict[str, str]] = None,
    moderators: Iterable[IdentityPublicKeyDescriptor] = (),
    admits_members: bool = False,
) -> GovernancePolicy:
    """`GovernancePolicy.ownerGroup`. The role ids are the caller's (the
    definition or the catalogue); no template knows a role by its word. A
    group that admits members (`admits_members`, or any moderator) needs
    `moderator_role_id` and `member_role_id`."""
    if not owners:
        raise OrganizationFailure("noOwners")
    seen: set[str] = set()
    for owner in owners:
        if owner.uuid in seen:
            raise OrganizationFailure("duplicateOwner", owner.uuid)
        seen.add(owner.uuid)
    moderators = list(moderators)
    moderator_ids: set[str] = set()
    for moderator in moderators:
        if moderator.uuid in moderator_ids:
            raise OrganizationFailure("duplicateModerator", moderator.uuid)
        moderator_ids.add(moderator.uuid)
    membership: Optional[tuple[str, str]] = None
    if admits_members or moderators:
        if moderator_role_id is None or member_role_id is None:
            raise OrganizationFailure("membershipRolesMissing")
        if moderator_role_id == owner_role_id:
            raise OrganizationFailure("moderatorRoleIsOwnerRole")
        membership = (moderator_role_id, member_role_id)
    starts = owner_valid_from or {}
    # An owner who is also a moderator is one member with both roles.
    members = [OrganizationMember(owner, [owner_role_id, membership[0]]
                                  if membership and owner.uuid in moderator_ids else [owner_role_id],
                                  starts.get(owner.uuid, valid_from)) for owner in owners]
    if membership:
        members += [OrganizationMember(moderator, [membership[0]], starts.get(moderator.uuid, valid_from))
                    for moderator in moderators if moderator.uuid not in seen]
    policy = GovernancePolicy(
        policy_id=policy_id,
        version=version,
        previous_policy_hash=previous_policy_hash,
        members=members,
        rules=agreement.signing_rules(len(owners), owner_role_id, membership[0] if membership else None),
        amendment_rule_id=OwnershipAgreement.GOVERNANCE_RULE_ID,
        owner_role_id=owner_role_id,
        member_role_id=membership[1] if membership else None,
        evidence=[PolicyEvidenceReference(AGREEMENT_EVIDENCE_KIND, agreement.template_id), *evidence],
        valid_from=valid_from,
    )
    try:
        policy.validate()
    except GovernancePolicyValidationError as error:
        raise OrganizationFailure("invalidPolicy", error.code) from error
    return policy


# ---------------------------------------------------------------------------
# Proposals and approvals
# ---------------------------------------------------------------------------


@dataclass
class OrganizationActionProposal(WireModel):
    proposal_id: str
    organization_anchor_id: str
    policy_hash: bytes
    action_class: str
    payload_hash: bytes
    payload_summary: str
    audience: str
    created_at: str
    expires_at: str
    nonce: bytes
    proposer: IdentityPublicKeyDescriptor
    amount: Optional[MonetaryAmount] = None
    version: int = 1

    SPECS = {
        "version": _s("version", "int"),
        "proposal_id": _s("proposalID"),
        "organization_anchor_id": _s("organizationAnchorID"),
        "policy_hash": _s("policyHash", "bytes"),
        "action_class": _s("actionClass"),
        "payload_hash": _s("payloadHash", "bytes"),
        "payload_summary": _s("payloadSummary"),
        "amount": _s("amount", "model", model=MonetaryAmount, optional=True),
        "audience": _s("audience"),
        "created_at": _s("createdAt"),
        "expires_at": _s("expiresAt"),
        "nonce": _s("nonce", "bytes"),
        "proposer": _s("proposer", "model", model=IdentityPublicKeyDescriptor),
    }

    def proposal_hash(self) -> bytes:
        return sha256(self.canonical_payload())


@dataclass
class OrganizationApproval(WireModel):
    proposal_hash: bytes
    approver: IdentityPublicKeyDescriptor
    role: str
    decision: str  # approve | reject
    approved_at: str
    fresh_auth_evidence: Optional[IdentityLinkFreshAuthEvidence] = None
    signature: Optional[bytes] = None
    version: int = 1

    SPECS = {
        "version": _s("version", "int"),
        "proposal_hash": _s("proposalHash", "bytes"),
        "approver": _s("approver", "model", model=IdentityPublicKeyDescriptor),
        "role": _s("role"),
        "decision": _s("decision"),
        "approved_at": _s("approvedAt"),
        "fresh_auth_evidence": _s("freshAuthEvidence", "model", model=IdentityLinkFreshAuthEvidence, optional=True),
        "signature": _s("signature", "bytes", optional=True),
    }
    EXCLUDED_FROM_SIGNATURE = ("signature",)

    def signature_is_valid(self) -> bool:
        return verify_signature(self.signature, self.canonical_payload(), self.approver)

    @classmethod
    def signed(
        cls,
        proposal: OrganizationActionProposal,
        approver: IdentityPublicKeyDescriptor,
        signer: Signer,
        approved_at: str,
        role: str,
        decision: str = "approve",
    ) -> "OrganizationApproval":
        approval = cls(proposal.proposal_hash(), approver, role, decision, approved_at)
        approval.signature = signer(approval.canonical_payload())
        return approval


@dataclass
class ApprovalBundle(WireModel):
    proposal: OrganizationActionProposal
    approvals: list[OrganizationApproval]

    SPECS = {
        "proposal": _s("proposal", "model", model=OrganizationActionProposal),
        "approvals": _s("approvals", "models", model=OrganizationApproval),
    }


# ---------------------------------------------------------------------------
# Evaluator (GovernancePolicyEvaluator): pure, fails closed
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GovernanceEvaluation:
    rule_id: str
    clause_index: int
    approver_uuids: list[str]

    @property
    def verdict(self) -> str:
        return f"met:{self.rule_id}:{self.clause_index}"


def _date(text: str) -> datetime:
    moment = parse_iso8601(text)
    if moment is None:
        raise OrganizationFailure("malformedTimestamp", text)
    return moment


def _moment(now: float | datetime) -> datetime:
    if isinstance(now, datetime):
        return now
    return datetime.fromtimestamp(now, tz=timezone.utc)


def evaluate(policy: GovernancePolicy, bundle: ApprovalBundle, now: float | datetime) -> GovernanceEvaluation:
    """`GovernancePolicyEvaluator.evaluate`: the rule and clause that bind the
    organization, or the first reason they do not. Nonce replay and fresh-auth
    evidence verification belong to the vault, not here."""
    return _evaluate(policy, bundle, now, policy.rules)


def evaluate_under_rule(policy: GovernancePolicy, bundle: ApprovalBundle, rule_id: str,
                        now: float | datetime) -> GovernanceEvaluation:
    """`evaluate(policy:bundle:underRule:now:)`: the same checks with `rule_id`
    as the only candidate rule. Used for a policy amendment, which binds only
    under the rule `amendmentRuleID` names (purpose quorum-per-access)."""
    return _evaluate(policy, bundle, now, [rule for rule in policy.rules if rule.rule_id == rule_id])


def decide(policy: GovernancePolicy, bundle: ApprovalBundle, now: float | datetime) -> GovernanceEvaluation:
    """`GovernancePolicyEvaluator.decide`: a `policy.amend` under the policy's
    `amendmentRuleID`, any other action under every rule covering it."""
    if bundle.proposal.action_class == POLICY_AMEND:
        return evaluate_under_rule(policy, bundle, policy.amendment_rule_id, now)
    return evaluate(policy, bundle, now)


def _evaluate(policy: GovernancePolicy, bundle: ApprovalBundle, now: float | datetime,
              rules: list[SigningRule]) -> GovernanceEvaluation:
    moment = _moment(now)
    proposal = bundle.proposal
    if policy.policy_hash() != proposal.policy_hash:
        raise OrganizationFailure("policyHashMismatch")
    if not _date(proposal.created_at) <= moment:
        raise OrganizationFailure("proposalNotYetValid")
    if not moment <= _date(proposal.expires_at):
        raise OrganizationFailure("proposalExpired")

    proposal_hash = proposal.proposal_hash()
    valid: list[tuple[OrganizationMember, OrganizationApproval]] = []
    for approval in bundle.approvals:
        who = approval.approver.uuid
        if approval.proposal_hash != proposal_hash:
            raise OrganizationFailure("approvalForOtherProposal", who)
        if not approval.signature_is_valid():
            raise OrganizationFailure("approvalSignatureInvalid", who)
        member = next((m for m in policy.members if m.identity == approval.approver), None)
        if member is None:
            raise OrganizationFailure("approverNotMember", who)
        if approval.role not in member.roles:
            raise OrganizationFailure("approverLacksRole", who)
        approved_at = _date(approval.approved_at)
        if not (_date(member.valid_from) <= approved_at and (member.valid_until is None or approved_at <= _date(member.valid_until))):
            raise OrganizationFailure("approverNotValidAt", who)
        if approval.decision == "reject":
            raise OrganizationFailure("rejected", who)
        valid.append((member, approval))

    candidates = [rule for rule in rules if covers(rule, proposal.action_class)]
    if not candidates:
        raise OrganizationFailure("noRuleCoversAction", proposal.action_class)

    first_gate: Optional[OrganizationFailure] = None
    first: Optional[OrganizationFailure] = None
    for rule in candidates:
        try:
            return _evaluate_rule(rule, proposal, valid)
        except OrganizationFailure as failure:
            if failure.code != "clauseNotSatisfied" and first_gate is None:
                first_gate = failure
            if first is None:
                first = failure
    raise first_gate or first or OrganizationFailure("noRuleCoversAction", proposal.action_class)


def _evaluate_rule(
    rule: SigningRule,
    proposal: OrganizationActionProposal,
    approvals: list[tuple[OrganizationMember, OrganizationApproval]],
) -> GovernanceEvaluation:
    # One vote per person per role. A person approving twice counts once.
    roles_by_person: dict[str, set[str]] = {}
    for member, approval in approvals:
        roles_by_person.setdefault(member.identity.uuid, set()).add(approval.role)

    match: Optional[tuple[int, set[str]]] = None
    for index, clause in enumerate(rule.any_of):
        people = _satisfiers(clause, roles_by_person)
        if people is not None:
            match = (index, people)
            break
    if match is None:
        raise OrganizationFailure("clauseNotSatisfied", rule.rule_id)
    if proposal.action_class in rule.excluded_actions:
        raise OrganizationFailure("actionExcluded", rule.rule_id)
    if rule.limits is not None and rule.limits.max_amount is not None:
        limit = rule.limits.max_amount
        amount = proposal.amount
        if amount is None or amount.currency != limit.currency or amount.minor_units > limit.minor_units:
            raise OrganizationFailure("amountExceedsLimit", rule.rule_id)
    if rule.requires_fresh_auth:
        for _, approval in approvals:
            if approval.fresh_auth_evidence is None:
                raise OrganizationFailure("freshAuthRequired", approval.approver.uuid)
    return GovernanceEvaluation(rule.rule_id, match[0], sorted(match[1]))


def _satisfiers(clause: ApprovalClause, roles_by_person: dict[str, set[str]]) -> Optional[set[str]]:
    if not all(requirement.minimum >= 1 for requirement in clause.requirements):
        return None
    slots = [requirement.role for requirement in clause.requirements for _ in range(requirement.minimum)]
    people = sorted(roles_by_person.items())
    used: set[str] = set()

    def fill(index: int) -> bool:
        if index == len(slots):
            return True
        for person, roles in people:
            if slots[index] not in roles:
                continue
            if clause.distinct_persons and person in used:
                continue
            inserted = person not in used
            used.add(person)
            if fill(index + 1):
                return True
            if inserted:
                used.discard(person)
        return False

    return set(used) if fill(0) else None


def bundle_verdict(policy: GovernancePolicy, bundle: ApprovalBundle, now: float | datetime) -> str:
    """The decision every runtime takes (`decide`), as `met:<rule>:<clause>` or the case name."""
    try:
        return decide(policy, bundle, now).verdict
    except OrganizationFailure as failure:
        return failure.code


# ---------------------------------------------------------------------------
# Genesis and the policy chain
# ---------------------------------------------------------------------------


@dataclass
class OrganizationFounderSignature(WireModel):
    founder: IdentityPublicKeyDescriptor
    signed_at: str
    signature: bytes

    SPECS = {
        "founder": _s("founder", "model", model=IdentityPublicKeyDescriptor),
        "signed_at": _s("signedAt"),
        "signature": _s("signature", "bytes"),
    }


@dataclass
class OrganizationGenesisSeal(WireModel):
    anchor_id: str
    display_name: str
    initial_policy_hash: bytes
    custodian_key: IdentityPublicKeyDescriptor
    founders: list[IdentityPublicKeyDescriptor]
    sealed_at: str
    signatures: list[OrganizationFounderSignature] = field(default_factory=list)
    legal_identifier: Optional[str] = None
    kind: str = "organization"
    version: int = 1

    SPECS = {
        "version": _s("version", "int"),
        "kind": _s("kind"),
        "anchor_id": _s("anchorID"),
        "display_name": _s("displayName"),
        "legal_identifier": _s("legalIdentifier", optional=True),
        "initial_policy_hash": _s("initialPolicyHash", "bytes"),
        "custodian_key": _s("custodianKey", "model", model=IdentityPublicKeyDescriptor),
        "founders": _s("founders", "models", model=IdentityPublicKeyDescriptor),
        "sealed_at": _s("sealedAt"),
        "signatures": _s("signatures", "models", model=OrganizationFounderSignature),
    }
    EXCLUDED_FROM_SIGNATURE = ("signatures",)

    def seal_hash(self) -> bytes:
        return sha256(self.canonical_payload())

    def sign(self, founder: IdentityPublicKeyDescriptor, signer: Signer, signed_at: str) -> None:
        if founder not in self.founders:
            raise OrganizationFailure("unexpectedSigner", founder.uuid)
        signature = signer(self.canonical_payload())
        self.signatures = [entry for entry in self.signatures if entry.founder != founder]
        self.signatures.append(OrganizationFounderSignature(founder, signed_at, signature))

    def verify(self, initial_policy: GovernancePolicy) -> None:
        """`OrganizationGenesisSeal.verify(initialPolicy:)`. Fails closed."""
        if self.kind != "organization" or not self.founders:
            raise OrganizationFailure("noFounders")
        if initial_policy.version != 1:
            raise OrganizationFailure("initialPolicyMustBeVersionOne")
        if initial_policy.previous_policy_hash is not None:
            raise OrganizationFailure("initialPolicyHasPredecessor")
        if initial_policy.policy_hash() != self.initial_policy_hash:
            raise OrganizationFailure("policyHashMismatch")
        try:
            initial_policy.validate()
        except GovernancePolicyValidationError as error:
            raise OrganizationFailure("invalidPolicy", error.code) from error
        owners = initial_policy.owners
        for founder in self.founders:
            if founder not in owners:
                raise OrganizationFailure("founderNotOwner", founder.uuid)
        for owner in owners:
            if owner not in self.founders:
                raise OrganizationFailure("ownerNotFounder", owner.uuid)
        payload = self.canonical_payload()
        for entry in self.signatures:
            if entry.founder not in self.founders:
                raise OrganizationFailure("unexpectedSigner", entry.founder.uuid)
        for founder in self.founders:
            entry = next((item for item in self.signatures if item.founder == founder), None)
            if entry is None:
                raise OrganizationFailure("founderSignatureMissing", founder.uuid)
            if not verify_signature(entry.signature, payload, founder):
                raise OrganizationFailure("founderSignatureInvalid", founder.uuid)


def seal_verdict(seal: OrganizationGenesisSeal, initial_policy: GovernancePolicy) -> str:
    try:
        seal.verify(initial_policy)
    except OrganizationFailure as failure:
        return failure.code
    return "valid"


def amendment_summary(current: GovernancePolicy, nxt: GovernancePolicy) -> str:
    """`GovernancePolicyAmendment.summary`: a language-neutral code
    (`summary.policy-amend`) naming every change, built from the two policies
    only. See the Swift doc comment for the arguments."""
    args: dict[str, Any] = {"from": str(current.version), "to": str(nxt.version)}

    def put(name: str, values: Iterable[str]) -> None:
        values = sorted(values)
        if values:
            args[name] = values

    def grants(policy: GovernancePolicy) -> set[str]:
        return {f"{role} {member.identity.uuid}" for member in policy.members for role in member.roles}

    before, after = grants(current), grants(nxt)
    put("granted", after - before)
    put("withdrawn", before - after)

    current_members: dict[str, OrganizationMember] = {}
    for member in current.members:
        current_members.setdefault(member.identity.uuid, member)
    changed = []
    for member in nxt.members:
        # Whether or not the roles change too: a new key or new terms are
        # named on their own, never hidden behind a grant or a withdrawal.
        old = current_members.get(member.identity.uuid)
        if old is None:
            continue
        if set(old.roles) != set(member.roles):
            old = dataclasses.replace(old, roles=list(member.roles))
        if old != member:
            changed.append(member.identity.uuid)
    put("membersChanged", changed)

    membership_before = [rule for rule in current.rules if _names_membership(rule)]
    membership_after = [rule for rule in nxt.rules if _names_membership(rule)]
    if not membership_before and membership_after:
        args["membershipRule"] = "added"
    elif membership_before and not membership_after:
        args["membershipRule"] = "removed"
    elif membership_before != membership_after:
        args["membershipRule"] = "changed"

    rules_before: dict[str, SigningRule] = {}
    for rule in current.rules:
        rules_before.setdefault(rule.rule_id, rule)
    rules_after: dict[str, SigningRule] = {}
    for rule in nxt.rules:
        rules_after.setdefault(rule.rule_id, rule)
    actions: set[str] = set()
    for rule_id in set(rules_before) | set(rules_after):
        if rules_before.get(rule_id) != rules_after.get(rule_id):
            actions.update(rules_before[rule_id].action_classes if rule_id in rules_before else [])
            actions.update(rules_after[rule_id].action_classes if rule_id in rules_after else [])
    put("actions", actions)

    if nxt.amendment_rule_id != current.amendment_rule_id:
        args["amendmentRuleID"] = nxt.amendment_rule_id
    if nxt.owner_role_id != current.owner_role_id:
        args["ownerRoleID"] = nxt.owner_role_id
    if nxt.member_role_id != current.member_role_id:
        args["memberRoleID"] = nxt.member_role_id or ""
    agreement_before = next((e.reference for e in current.evidence if e.kind == AGREEMENT_EVIDENCE_KIND), None)
    agreement_after = next((e.reference for e in nxt.evidence if e.kind == AGREEMENT_EVIDENCE_KIND), None)
    if agreement_before != agreement_after and agreement_after is not None:
        args["template"] = agreement_after
    put("rolesAdded", nxt.role_ids - current.role_ids)
    put("rolesRemoved", current.role_ids - nxt.role_ids)
    return OrganizationSummary(SUMMARY_POLICY_AMEND, args).encoded()


def amendment_proposal(
    current: GovernancePolicy,
    nxt: GovernancePolicy,
    *,
    organization_anchor_id: str,
    proposer: IdentityPublicKeyDescriptor,
    proposal_id: str,
    created_at: str,
    expires_at: str,
    nonce: bytes,
) -> OrganizationActionProposal:
    return OrganizationActionProposal(
        proposal_id=proposal_id,
        organization_anchor_id=organization_anchor_id,
        policy_hash=current.policy_hash(),
        action_class=POLICY_AMEND,
        payload_hash=nxt.policy_hash(),
        payload_summary=amendment_summary(current, nxt),
        audience=organization_anchor_id,
        created_at=created_at,
        expires_at=expires_at,
        nonce=nonce,
        proposer=proposer,
    )


def _decision_time(bundle: ApprovalBundle) -> datetime:
    times = [moment for moment in (parse_iso8601(a.approved_at) for a in bundle.approvals) if moment is not None]
    if times:
        return max(times)
    return parse_iso8601(bundle.proposal.created_at) or datetime.min.replace(tzinfo=timezone.utc)


def verify_amendment(current: GovernancePolicy, nxt: GovernancePolicy, bundle: ApprovalBundle, organization_anchor_id: str) -> None:
    """`GovernancePolicyChain.verify(step:replacing:organizationAnchorID:)`."""
    proposal = bundle.proposal
    if nxt.policy_id != current.policy_id:
        raise OrganizationFailure("policyIDChanged")
    if nxt.version != current.version + 1:
        raise OrganizationFailure("versionNotNext")
    if nxt.previous_policy_hash != current.policy_hash():
        raise OrganizationFailure("previousHashMismatch")
    if proposal.organization_anchor_id != organization_anchor_id:
        raise OrganizationFailure("proposalNotForThisOrganization")
    if proposal.action_class != POLICY_AMEND:
        raise OrganizationFailure("proposalIsNotAnAmendment", proposal.action_class)
    if proposal.policy_hash != current.policy_hash():
        raise OrganizationFailure("proposalNotUnderPreviousPolicy")
    if proposal.payload_hash != nxt.policy_hash():
        raise OrganizationFailure("payloadIsNotTheNewPolicy")
    try:
        nxt.validate()
    except GovernancePolicyValidationError as error:
        raise OrganizationFailure("invalidPolicy", error.code) from error
    # Only under the rule `amendmentRuleID` names: another rule that also
    # covers `policy.amend` neither adopts a version nor hides the one that does.
    try:
        evaluation = evaluate_under_rule(current, bundle, current.amendment_rule_id, _decision_time(bundle))
    except OrganizationFailure as failure:
        raise OrganizationFailure("approvalsRefused", failure.code) from failure
    # Holds by construction; kept so a change to the evaluator fails closed.
    if evaluation.rule_id != current.amendment_rule_id:
        raise OrganizationFailure("amendmentRuleNotUsed", evaluation.rule_id)


def verify_chain(
    seal: OrganizationGenesisSeal,
    initial_policy: GovernancePolicy,
    amendments: Iterable[tuple[GovernancePolicy, ApprovalBundle]],
) -> GovernancePolicy:
    """`GovernancePolicyChain.verify`: the policy in force, or the first failure."""
    seal.verify(initial_policy)
    current = initial_policy
    for nxt, bundle in amendments:
        verify_amendment(current, nxt, bundle, seal.anchor_id)
        current = nxt
    return current


# ---------------------------------------------------------------------------
# Role credentials and status lists
# ---------------------------------------------------------------------------

GENERIC_ROLE_TYPE = "OrganizationRoleCredential"
FIELD_ORGANIZATION = "organization"
FIELD_ROLE = "role"
FIELD_COHORT = "cohort"
FIELD_VALID_UNTIL = "validUntil"
FIELD_POLICY_HASH = "policyHash"
# Only on membership credentials (role: the policy's `member_role_id`): how
# the group admitted the member. An Agreement condition on it can only be met
# by a member. The credential never carries the national-ID pseudonym. The
# member role is an id that means nothing; no code knows it by a word.
FIELD_ADMITTED_VIA = "admittedVia"
# Protocol codes (spm. 11): what a credential carries. A person is shown the
# label CellBase ships for them (`admitted-via.<value>`).
ADMITTED_BY_MODERATOR = "moderator"
ADMITTED_BY_NATIONAL_ID_NO = "national-id:NO"
ADMISSION_ROUTES = (ADMITTED_BY_MODERATOR, ADMITTED_BY_NATIONAL_ID_NO)
VC_CONTEXT = ["https://www.w3.org/2018/credentials/v1", "https://www.w3.org/2018/credentials/examples/v1"]


def unsigned_role_credential(
    *,
    organization_anchor_id: str,
    credential_type: str,
    custodian: IdentityPublicKeyDescriptor,
    subject: IdentityPublicKeyDescriptor,
    role: str,
    cohort: Optional[str],
    valid_until: str,
    policy_hash: bytes,
    issued_at: float,
    claim_uuid: str,
    member_role_id: Optional[str],
    admitted_via: Optional[str] = None,
) -> VCClaim:
    """`OrganizationRoleCredential.unsigned`: what the owners approve.
    `member_role_id` is the policy's: a credential carries `admittedVia`
    exactly when its role is that id."""
    import base64

    if (member_role_id is not None and role == member_role_id) != (admitted_via is not None):
        raise OrganizationFailure("admittedViaOnlyOnMembership")
    if admitted_via is not None and admitted_via not in ADMISSION_ROUTES:
        raise OrganizationFailure("unknownAdmissionRoute", admitted_via)

    body: dict[str, Any] = {
        FIELD_ORGANIZATION: organization_anchor_id,
        FIELD_ROLE: role,
        FIELD_VALID_UNTIL: valid_until,
        FIELD_POLICY_HASH: base64.b64encode(policy_hash).decode("ascii"),
        "id": did_key(subject),
    }
    if cohort is not None:
        body[FIELD_COHORT] = cohort
    if admitted_via is not None:
        body[FIELD_ADMITTED_VIA] = admitted_via
    return VCClaim(
        context=list(VC_CONTEXT),
        id=f"cell:///identity/{subject.uuid}/claims/{claim_uuid}",
        type=["VerifiableCredential", GENERIC_ROLE_TYPE, credential_type],
        issuer=did_key(custodian),
        issuance_date=iso8601(issued_at),
        credential_subject=body,
        proof=VCProof(type="Ed25519Signature2020", created=iso8601(issued_at),
                      proof_purpose="assertionMethod", verification_method=custodian.uuid),
    )


def role_payload_hash(claim: VCClaim) -> bytes:
    return sha256(claim.unsigned_bytes())


def role_summary(claim: VCClaim, display_name: str) -> str:
    """`OrganizationRoleCredential.summary`: a language-neutral code with the
    credential's ids (`summary.role-issue`). A missing field is "?"."""
    subject = claim.credential_subject

    def text(key: str) -> Optional[str]:
        value = subject.get(key)
        return value if isinstance(value, str) else None

    args: dict[str, Any] = {
        "group": display_name,
        "holder": text("id") or "?",
        "role": text(FIELD_ROLE) or "?",
        "validUntil": text(FIELD_VALID_UNTIL) or "?",
    }
    if text(FIELD_COHORT) is not None:
        args["cohort"] = text(FIELD_COHORT)
    if text(FIELD_ADMITTED_VIA) is not None:
        args["admittedVia"] = text(FIELD_ADMITTED_VIA)
    return OrganizationSummary(SUMMARY_ROLE_ISSUE, args).encoded()


def credential_role(claim: VCClaim) -> Optional[str]:
    value = claim.credential_subject.get(FIELD_ROLE)
    return value if isinstance(value, str) else None


def is_membership(claim: VCClaim, member_role_id: Optional[str]) -> bool:
    """True for a credential whose role is `member_role_id`; False without one."""
    role = credential_role(claim)
    return member_role_id is not None and role is not None and role == member_role_id


def _descriptor_from_did(did: str) -> Optional[IdentityPublicKeyDescriptor]:
    try:
        curve, key = public_key_from_did_key(did)
    except ValueError:
        return None
    algorithm = {"Curve25519": "EdDSA", "P256": "ECDSA"}.get(curve)
    if algorithm is None:
        return None
    return IdentityPublicKeyDescriptor(uuid=did, public_key=key, algorithm=algorithm, curve_type=curve)


def verify_role_credential(claim: VCClaim) -> bool:
    """`VCClaim.verify()`: the key comes from the issuer's did:key."""
    if not isinstance(claim.issuer, str):
        return False
    descriptor = _descriptor_from_did(claim.issuer)
    if descriptor is None:
        return False
    expected = {"Curve25519": "Ed25519Signature2020", "P256": "EcdsaSecp256r1Signature2019"}[descriptor.curve_type]
    return (
        claim.proof.proof_purpose == "assertionMethod"
        and 0 < len(claim.proof.signature_data) <= 512
        and claim.proof.type == expected
        and verify_signature(claim.proof.signature_data, claim.unsigned_bytes(), descriptor)
    )


@dataclass
class OrganizationRoleStatusList(WireModel):
    organization_anchor_id: str
    issuer_did: str
    sequence: int
    issued_at: str
    revoked_credential_ids: list[str]
    signature: Optional[bytes] = None
    version: int = 1

    SPECS = {
        "version": _s("version", "int"),
        "organization_anchor_id": _s("organizationAnchorID"),
        "issuer_did": _s("issuerDID"),
        "sequence": _s("sequence", "int"),
        "issued_at": _s("issuedAt"),
        "revoked_credential_ids": _s("revokedCredentialIDs", "strs"),
        "signature": _s("signature", "bytes", optional=True),
    }
    EXCLUDED_FROM_SIGNATURE = ("signature",)

    @classmethod
    def make(cls, *, organization_anchor_id: str, issuer_did: str, sequence: int, issued_at: str,
             revoked_credential_ids: Iterable[str]) -> "OrganizationRoleStatusList":
        """Like the Swift initializer: revoked ids deduplicated and sorted."""
        return cls(organization_anchor_id, issuer_did, sequence, issued_at, sorted(set(revoked_credential_ids)))

    def payload_hash(self) -> bytes:
        return sha256(self.canonical_payload())

    def signature_is_valid(self) -> bool:
        descriptor = _descriptor_from_did(self.issuer_did)
        return descriptor is not None and verify_signature(self.signature, self.canonical_payload(), descriptor)

    def summary(self, display_name: str, newly_revoked: list[str]) -> str:
        """A language-neutral code with the ids it revokes (`summary.role-revoke`)."""
        return OrganizationSummary(SUMMARY_ROLE_REVOKE, {
            "group": display_name, "count": str(len(newly_revoked)),
            "credentials": sorted(newly_revoked), "sequence": str(self.sequence),
        }).encoded()


DEFAULT_MAXIMUM_AGE = 600.0


class CredentialStatusRegistry:
    """The node's mirror of each issuer's latest status list. Checks are local."""

    def __init__(self) -> None:
        self._mirrors: dict[str, tuple[OrganizationRoleStatusList, float]] = {}

    def accept(self, status_list: OrganizationRoleStatusList, now: float) -> None:
        if not status_list.signature_is_valid():
            raise OrganizationFailure("signatureInvalid")
        current = self._mirrors.get(status_list.issuer_did)
        if current is not None:
            if current[0] == status_list:
                self._mirrors[status_list.issuer_did] = (current[0], now)
                return
            if status_list.sequence <= current[0].sequence:
                raise OrganizationFailure("sequenceNotNewer", f"{current[0].sequence}>={status_list.sequence}")
        self._mirrors[status_list.issuer_did] = (status_list, now)

    def has_mirror(self, issuer_did: str) -> bool:
        return issuer_did in self._mirrors

    def status(self, issuer_did: str, credential_id: str, now: float, maximum_age: float = DEFAULT_MAXIMUM_AGE) -> str:
        mirror = self._mirrors.get(issuer_did)
        if mirror is None or now - mirror[1] > maximum_age:
            return "unknown"
        return "revoked" if credential_id in mirror[0].revoked_credential_ids else "valid"


# ---------------------------------------------------------------------------
# Role access (the TrustedIssuer checks a role condition depends on)
# ---------------------------------------------------------------------------

HARD_FAILURES = {
    "issuer_not_registered_or_inactive",
    "issuer_context_not_allowed",
    "vc_type_missing",
    "vc_issuer_mismatch",
    "vc_credential_subject_missing",
    "revocation_check_failed",
    "revocation_check_unsupported",
    "revocation_status_unknown",
    "vc_subject_validity_expired",
    "claim_subject_path_missing",
    "claim_predicate_not_met",
    "subject_binding_missing",
    "subject_binding_mismatch",
    "vc_signature_invalid",
}


def subject_valid_until(subject: dict[str, Any]) -> tuple[bool, Optional[float]]:
    """(present, epoch). Present but unreadable gives (True, None): fails closed.
    A plain date means the end of that day in UTC."""
    if FIELD_VALID_UNTIL not in subject:
        return False, None
    raw = subject[FIELD_VALID_UNTIL]
    if not isinstance(raw, str):
        return True, None
    moment = parse_iso8601(raw)
    if moment is not None:
        return True, moment.timestamp()
    try:
        day = datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return True, None
    if len(raw) != 10:
        return True, None
    return True, (day + timedelta(seconds=86_399)).timestamp()


@dataclass(frozen=True)
class RoleAccessDecision:
    decision: str  # trusted | untrusted
    reasons: list[str]


def role_access(
    claim: VCClaim,
    *,
    trusted_issuers: dict[str, list[str]],
    context_id: str,
    requester_did: str,
    required_type: str,
    expected_role: str,
    registry: CredentialStatusRegistry,
    now: float,
    require_revocation_check: bool = True,
    subject_path: str = FIELD_ROLE,
) -> RoleAccessDecision:
    """Does `claim` open a cell whose Agreement condition asks for `expected_role`?

    Mirrors the TrustedIssuerCell checks a `ProvedClaimCondition` relies on:
    issuer registered for the context, credential type, signature, subject
    binding, the signed `validUntil`, the mirrored status list, and
    `credentialSubject[subject_path] == expected_role` (by default the role;
    `subject_path=FIELD_ADMITTED_VIA` asks for a way of admission, which only
    membership credentials carry).
    The same reason codes as Swift; any hard failure makes it untrusted.
    """
    reasons: list[str] = []
    issuer = claim.issuer if isinstance(claim.issuer, str) else None
    contexts = trusted_issuers.get(issuer or "")
    if contexts is None:
        return RoleAccessDecision("untrusted", ["issuer_not_registered_or_inactive"])
    if context_id not in contexts:
        return RoleAccessDecision("untrusted", ["issuer_context_not_allowed"])
    if required_type not in claim.type:
        reasons.append("vc_type_missing")
    subject = claim.credential_subject
    present, until = subject_valid_until(subject)
    if present:
        reasons.append("vc_subject_validity_ok" if until is not None and until >= now else "vc_subject_validity_expired")
    if require_revocation_check:
        if issuer is not None and registry.has_mirror(issuer) and isinstance(claim.id, str):
            status = registry.status(issuer, claim.id, now)
            reasons.append({"valid": "revocation_status_valid", "revoked": "revocation_check_failed",
                            "unknown": "revocation_status_unknown"}[status])
        else:
            reasons.append("revocation_check_unsupported")
    if subject_path not in subject:
        reasons.append("claim_subject_path_missing")
    elif subject[subject_path] != expected_role:
        reasons.append("claim_predicate_not_met")
    subject_id = subject.get("id")
    if not isinstance(subject_id, str) or not subject_id:
        reasons.append("subject_binding_missing")
    elif subject_id != requester_did:
        reasons.append("subject_binding_mismatch")
    reasons.append("vc_signature_valid" if verify_role_credential(claim) else "vc_signature_invalid")
    reasons.sort()
    trusted = not any(reason in HARD_FAILURES for reason in reasons)
    return RoleAccessDecision("trusted" if trusted else "untrusted", reasons)


# ---------------------------------------------------------------------------
# Language-neutral summaries (OrganizationSummaryCode.swift)
# ---------------------------------------------------------------------------
#
# purpose://candidate.informasjonssystemer-gruppeentitet.localized-labels
# What an approver signs over (`payloadSummary`) is a code with ids and
# arguments, never a sentence: the canonical JSON of
# {"args":{name: string | [string]},"code":code}. Names are put in only when
# it is shown (`group_labels.GroupLabels.render`).

SUMMARY_ROLE_ISSUE = "summary.role-issue"
SUMMARY_ROLE_REVOKE = "summary.role-revoke"
SUMMARY_STATUS_LIST_GENESIS = "summary.status-list-genesis"
SUMMARY_POLICY_AMEND = "summary.policy-amend"
SUMMARY_CATALOGUE = "summary.catalogue"
SUMMARY_CATALOGUE_OPEN = "summary.catalogue-open"
SUMMARY_CODES = (SUMMARY_ROLE_ISSUE, SUMMARY_ROLE_REVOKE, SUMMARY_STATUS_LIST_GENESIS, SUMMARY_POLICY_AMEND,
                 SUMMARY_CATALOGUE, SUMMARY_CATALOGUE_OPEN)


@dataclass(frozen=True)
class OrganizationSummary:
    code: str
    args: dict[str, Any] = field(default_factory=dict)  # name -> str | list[str]

    def encoded(self) -> str:
        """The string a proposal carries as its `payloadSummary`."""
        from .canonical import canonical_json

        return canonical_json({"args": dict(self.args), "code": self.code}).decode("utf-8")

    @classmethod
    def decode(cls, payload_summary: str) -> Optional["OrganizationSummary"]:
        """The summary, or None for one not of this format or not one of its codes."""
        import json

        try:
            obj = json.loads(payload_summary)
        except ValueError:
            return None
        if not isinstance(obj, dict) or not isinstance(obj.get("code"), str) or obj["code"] not in SUMMARY_CODES:
            return None
        args = obj.get("args")
        if not isinstance(args, dict):
            return None
        for value in args.values():
            if not (isinstance(value, str) or (isinstance(value, list) and all(isinstance(v, str) for v in value))):
                return None
        summary = cls(obj["code"], args)
        return summary if summary.encoded() == payload_summary else None

    def text(self, name: str) -> Optional[str]:
        value = self.args.get(name)
        return value if isinstance(value, str) else None

    def list(self, name: str) -> list[str]:
        value = self.args.get(name)
        return list(value) if isinstance(value, list) else []


ORGANIZATION_WIRE_TYPES: dict[str, type[WireModel]] = {
    cls.__name__: cls
    for cls in (
        GovernancePolicy,
        OrganizationGenesisSeal,
        OrganizationActionProposal,
        OrganizationApproval,
        ApprovalBundle,
        OrganizationRoleStatusList,
    )
}


# ---------------------------------------------------------------------------
# Membership by national ID: the group's pseudonym for a number
# ---------------------------------------------------------------------------
#
# purpose://candidate.medlemsbevis-gruppe.national-id-admits.one-per-number
# The group keeps an HMAC of the number under its own key, never the number.
# Whoever holds the key can try every number, so the key must stay secret.
# A second nationality, a D-nummer that became a fødselsnummer, or a new number
# after a change of legal gender are different numbers and different pseudonyms.

NATIONAL_ID_PSEUDONYM_DOMAIN = "haven.group-national-id-pseudonym.v1"
NATIONAL_ID_COUNTRIES = {"NO"}


def group_national_id_pseudonym(*, key: bytes, group_anchor_id: str, number: str, country: str = "NO") -> str:
    """`GroupNationalIDPseudonym.derive`: hex HMAC-SHA256 under `key` of the
    domain, group anchor id, country and number (spaces removed), each as a
    4-byte big-endian length followed by its UTF-8 bytes."""
    import hmac
    import hashlib

    if len(key) < 32:
        raise OrganizationFailure("keyTooShort")
    if country not in NATIONAL_ID_COUNTRIES:
        raise OrganizationFailure("unknownCountry", country)
    digits = number.replace(" ", "")
    if len(digits) != 11 or not all("0" <= ch <= "9" for ch in digits):
        raise OrganizationFailure("malformedNumber")
    message = b"".join(
        len(field.encode("utf-8")).to_bytes(4, "big") + field.encode("utf-8")
        for field in (NATIONAL_ID_PSEUDONYM_DOMAIN, group_anchor_id, country, digits)
    )
    return hmac.new(key, message, hashlib.sha256).hexdigest()
