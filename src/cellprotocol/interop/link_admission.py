# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors
"""Admission of a link made on another host, and the status list that keeps it usable.

purpose://candidate.entitetsutvidelse.credential-admits
purpose://candidate.entitetsutvidelse.issued-with-fresh-passkey
purpose://candidate.entitetsutvidelse.status-list

The same two decisions as Swift `EntityLinkAdmission.verify` and
`EntityLinkStatus.verify` / `IdentityLinkRegistry.standing`, in the same order
and with the same codes. `fixtures/entity-link/v1/link-fixtures.v1.json`
(written by the Swift tests) is the contract: every row must get the verdict
it names.

A host admits a key on a `SameEntityIdentityLinkCredential` only when the
issuer already is the entity on this host and the key answers this host's own
challenge. It then uses the admitted link only while it holds a status list
that the status authority pointed out by the entity's *owner key* signed, that
is at most ten minutes old, and that names the credential as valid.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, Optional

from .identity_link import (
    CREDENTIAL_TYPE,
    PRESENTATION_TYPE,
    IdentityLinkRecord,
    SameEntityIdentityLinkCredentialSubject,
    VCClaim,
    VCPresentation,
    did_key,
    iso8601,
    parse_iso8601,
)
from .models import IdentityLinkFreshAuthEvidence, IdentityPublicKeyDescriptor, WireDecodeError, WireModel, _s
from .verify import VerificationFailure, verify_signature

WHOLE_LINK_SCOPES = ("same_entity", "entity-auth")
ADMITTED_LINK_ID_PREFIX = "admitted-"
STATUS_MAX_AGE = 600.0
STATUS_CLOCK_SKEW = 60.0

#: (evidence, subject, issuer) -> accepted. What it can check depends on what
#: the host knows about the entity's passkeys.
AdmissionFreshAuthVerifier = Callable[
    [IdentityLinkFreshAuthEvidence, SameEntityIdentityLinkCredentialSubject, IdentityPublicKeyDescriptor], bool
]
#: Is this key already the entity on this host (the owner key, or a usable whole link)?
EntityKeyCheck = Callable[[IdentityPublicKeyDescriptor], bool]


class AdmissionFailure(VerificationFailure):
    """`EntityLinkAdmissionError.code`."""


class StatusFailure(VerificationFailure):
    """`EntityLinkStatusError.code`."""


def admitted_link_id(credential_id: str) -> str:
    return ADMITTED_LINK_ID_PREFIX + credential_id


def credential_id_for_admitted_link(link_id: str) -> Optional[str]:
    """None for a link made by the ceremony on this host."""
    return link_id[len(ADMITTED_LINK_ID_PREFIX):] if link_id.startswith(ADMITTED_LINK_ID_PREFIX) else None


def grants_same_entity(scopes: Iterable[str]) -> bool:
    return any(scope in WHOLE_LINK_SCOPES for scope in scopes)


@dataclass
class AdmissionResult:
    record: IdentityLinkRecord
    credential_id: str
    presentation_id: str
    valid_until: str


def _fresh_auth_evidence(subject_wire: object) -> Optional[IdentityLinkFreshAuthEvidence]:
    if not isinstance(subject_wire, dict) or subject_wire.get("freshAuthEvidence") is None:
        return None
    return IdentityLinkFreshAuthEvidence.from_wire(subject_wire["freshAuthEvidence"])


def verify_link_admission(
    credential: VCClaim,
    presentation: VCPresentation,
    issuer: IdentityPublicKeyDescriptor,
    *,
    owner: IdentityPublicKeyDescriptor,
    identity_domain: str,
    presentation_challenge: bytes,
    presentation_domain: str,
    now: float,
    is_entity_key: Optional[EntityKeyCheck] = None,
    require_fresh_auth_evidence: bool = False,
    fresh_auth_verifier: Optional[AdmissionFreshAuthVerifier] = None,
) -> AdmissionResult:
    """`EntityLinkAdmission.verify`. The challenge and domain are the host's own."""
    if CREDENTIAL_TYPE not in credential.type:
        raise AdmissionFailure("link_credential_wrong_type")
    if not isinstance(credential.issuer, str) or credential.issuer != did_key(issuer):
        raise AdmissionFailure("link_credential_issuer_mismatch")
    # Who signed it decides everything else, so it is decided first, from this
    # host's own knowledge of the entity.
    belongs = issuer.same_key(owner) or (is_entity_key is not None and is_entity_key(issuer))
    if not issuer.uuid or not issuer.public_key or not belongs:
        raise AdmissionFailure("link_credential_issuer_is_not_the_entity", issuer.uuid)
    if not credential.verify(issuer):
        raise AdmissionFailure("link_credential_signature_invalid")
    try:
        subject = SameEntityIdentityLinkCredentialSubject.from_wire(credential.credential_subject)
        evidence = _fresh_auth_evidence(credential.credential_subject)
    except WireDecodeError as error:
        raise AdmissionFailure("link_credential_subject_invalid", "credentialSubject") from error
    if subject.link_type != "same_entity":
        raise AdmissionFailure("link_credential_subject_invalid", "linkType")
    linked = subject.linked_identity
    if not linked.uuid or not linked.public_key or subject.id != did_key(linked):
        raise AdmissionFailure("link_credential_subject_invalid", "linkedIdentity")
    if linked.uuid == issuer.uuid and linked.public_key == issuer.public_key:
        raise AdmissionFailure("link_credential_same_key_on_both_sides")
    if not grants_same_entity(subject.approved_scopes):
        raise AdmissionFailure("link_credential_not_whole")
    if subject.entity_binding.mode != "localEntityAnchor":
        raise AdmissionFailure("link_credential_not_bound_to_anchor")
    if identity_domain not in subject.approved_domains:
        raise AdmissionFailure("link_credential_domain_not_approved", identity_domain)
    valid_until = parse_iso8601(subject.valid_until)
    if valid_until is None:
        raise AdmissionFailure("link_credential_subject_invalid", "validUntil")
    if valid_until.timestamp() < now:
        raise AdmissionFailure("link_credential_expired", subject.valid_until)
    if require_fresh_auth_evidence:
        if evidence is None:
            raise AdmissionFailure("link_credential_fresh_auth_missing")
        if evidence.challenge != subject.enrollment_request_hash:
            raise AdmissionFailure("link_credential_fresh_auth_invalid", "challenge does not match request hash")
        if fresh_auth_verifier is None:
            raise AdmissionFailure("link_credential_fresh_auth_invalid", "no verifier available")
        try:
            accepted = fresh_auth_verifier(evidence, subject, issuer) is True
        except Exception:  # a verifier that fails has not accepted
            accepted = False
        if not accepted:
            raise AdmissionFailure("link_credential_fresh_auth_invalid", "verifier rejected evidence")

    binding = presentation.holder_binding
    if (
        PRESENTATION_TYPE not in presentation.type
        or not any(item.id == credential.id for item in (presentation.verifiable_credential or []))
        or binding is None
        or not binding.same_key(linked)
        or not isinstance(presentation.holder, str)
        or presentation.holder != did_key(linked)
    ):
        raise AdmissionFailure("link_presentation_holder_mismatch")
    if not presentation.verify_holder_proof(presentation_challenge, presentation_domain):
        raise AdmissionFailure("link_presentation_invalid")

    record = IdentityLinkRecord(
        link_id=admitted_link_id(credential.id),
        entity_binding=subject.entity_binding,
        linked_identity=linked,
        approved_domains=list(subject.approved_domains),
        approved_identity_contexts=list(subject.approved_identity_contexts),
        approved_scopes=list(subject.approved_scopes),
        issuer_identity_uuid=issuer.uuid,
        issuer_type="existingDevice",
        status="active",
        linked_at=iso8601(now),
        revocation_reference=subject.revocation_reference,
        valid_until=subject.valid_until,
    )
    return AdmissionResult(
        record=record, credential_id=credential.id, presentation_id=presentation.id, valid_until=subject.valid_until
    )


# ---------------------------------------------------------------------------
# Status list
# ---------------------------------------------------------------------------


@dataclass
class EntityLinkStatusAuthority(WireModel):
    """The owner key's word on which key signs the entity's status lists."""

    owner_uuid: str
    authority: IdentityPublicKeyDescriptor
    designated_at: str
    version: int = 1
    purpose: str = "designate_link_status_authority"
    signature: Optional[bytes] = None

    SPECS = {
        "version": _s("version", "int"),
        "purpose": _s("purpose"),
        "owner_uuid": _s("ownerUUID"),
        "authority": _s("authority", "model", model=IdentityPublicKeyDescriptor),
        "designated_at": _s("designatedAt"),
        "signature": _s("signature", "bytes", optional=True),
    }
    EXCLUDED_FROM_SIGNATURE = ("signature",)


@dataclass
class EntityLinkStatusList(WireModel):
    """The credentials the entity stands by right now. What is not named is not valid."""

    owner_uuid: str
    issued_at: str
    valid_credential_ids: list[str]
    authority_uuid: str
    version: int = 1
    purpose: str = "link_status_list"
    signature: Optional[bytes] = None

    SPECS = {
        "version": _s("version", "int"),
        "purpose": _s("purpose"),
        "owner_uuid": _s("ownerUUID"),
        "issued_at": _s("issuedAt"),
        "valid_credential_ids": _s("validCredentialIDs", "strs"),
        "authority_uuid": _s("authorityUUID"),
        "signature": _s("signature", "bytes", optional=True),
    }
    EXCLUDED_FROM_SIGNATURE = ("signature",)


@dataclass
class EntityLinkStatusEnvelope(WireModel):
    designation: EntityLinkStatusAuthority
    list: EntityLinkStatusList

    SPECS = {
        "designation": _s("designation", "model", model=EntityLinkStatusAuthority),
        "list": _s("list", "model", model=EntityLinkStatusList),
    }


def verify_link_status(envelope: EntityLinkStatusEnvelope, *, owner_key: IdentityPublicKeyDescriptor, now: float) -> float:
    """`EntityLinkStatus.verify`. `owner_key` is the one this host already knows.
    Returns when the list was issued (epoch seconds)."""
    designation, status = envelope.designation, envelope.list
    if designation.version != 1 or designation.purpose != "designate_link_status_authority":
        raise StatusFailure("link_status_malformed", "designation")
    if status.version != 1 or status.purpose != "link_status_list" or status.valid_credential_ids != sorted(status.valid_credential_ids):
        raise StatusFailure("link_status_malformed", "list")
    if designation.owner_uuid != owner_key.uuid or status.owner_uuid != owner_key.uuid:
        raise StatusFailure("link_status_wrong_entity")
    if parse_iso8601(designation.designated_at) is None:
        raise StatusFailure("link_status_malformed", "designatedAt")
    if (
        not designation.signature
        or not designation.authority.public_key
        or not verify_signature(designation.signature, designation.canonical_payload(), owner_key)
    ):
        raise StatusFailure("link_status_authority_not_designated_by_owner")
    if (
        status.authority_uuid != designation.authority.uuid
        or not status.signature
        or not verify_signature(status.signature, status.canonical_payload(), designation.authority)
    ):
        raise StatusFailure("link_status_list_not_signed_by_authority")
    issued = parse_iso8601(status.issued_at)
    if issued is None:
        raise StatusFailure("link_status_malformed", "issuedAt")
    issued_at = issued.timestamp()
    if issued_at > now + STATUS_CLOCK_SKEW:
        raise StatusFailure("link_status_list_from_the_future")
    if now - issued_at > STATUS_MAX_AGE:
        raise StatusFailure("link_status_list_too_old")
    return issued_at


class LinkStatusBook:
    """The newest verified status list per entity on this host
    (`IdentityLinkRegistry.acceptStatus` and `standing`)."""

    def __init__(self) -> None:
        self._held: dict[str, tuple[EntityLinkStatusEnvelope, float]] = {}

    def accept(self, envelope: EntityLinkStatusEnvelope, *, owner_key: Optional[IdentityPublicKeyDescriptor], now: float) -> None:
        if owner_key is None:
            raise StatusFailure("link_status_owner_key_unknown")
        issued_at = verify_link_status(envelope, owner_key=owner_key, now=now)
        held = self._held.get(owner_key.uuid)
        if held is not None:
            held_envelope, held_issued_at = held
            if (
                held_envelope.designation != envelope.designation
                and envelope.designation.designated_at <= held_envelope.designation.designated_at
            ):
                raise StatusFailure("link_status_authority_older_than_held")
            if issued_at < held_issued_at:
                raise StatusFailure("link_status_list_older_than_held")
        self._held[owner_key.uuid] = (envelope, issued_at)

    def held(self, owner_uuid: str) -> Optional[EntityLinkStatusEnvelope]:
        held = self._held.get(owner_uuid)
        return held[0] if held is not None else None

    def forget(self, owner_uuid: str) -> None:
        self._held.pop(owner_uuid, None)

    def standing(self, link_id: str, *, owner_uuid: str, now: float) -> str:
        """made_here | on_fresh_list | no_fresh_list | not_on_list. Usable: the first two."""
        credential_id = credential_id_for_admitted_link(link_id)
        if credential_id is None:
            return "made_here"
        held = self._held.get(owner_uuid)
        if held is None or now - held[1] > STATUS_MAX_AGE or held[1] > now + STATUS_CLOCK_SKEW:
            return "no_fresh_list"
        return "on_fresh_list" if credential_id in held[0].list.valid_credential_ids else "not_on_list"

    @staticmethod
    def usable(standing: str) -> bool:
        return standing in ("made_here", "on_fresh_list")

    @staticmethod
    def reason_code(standing: str) -> Optional[str]:
        return {
            "no_fresh_list": "linked_identity_status_list_stale",
            "not_on_list": "linked_identity_not_on_status_list",
        }.get(standing)


def designate_status_authority(
    authority: IdentityPublicKeyDescriptor, *, owner_uuid: str, owner_signer: Callable[[bytes], bytes], now: float
) -> EntityLinkStatusAuthority:
    """`EntityLinkStatus.designate`: the owner key points out who signs the lists."""
    designation = EntityLinkStatusAuthority(owner_uuid=owner_uuid, authority=authority, designated_at=iso8601(now))
    signature = owner_signer(designation.canonical_payload())
    if not signature:
        raise StatusFailure("link_status_signing_failed")
    return designation.replace(signature=signature)


def issue_status_list(
    valid_credential_ids: Iterable[str],
    *,
    owner_uuid: str,
    authority_uuid: str,
    authority_signer: Callable[[bytes], bytes],
    now: float,
) -> EntityLinkStatusList:
    """`EntityLinkStatus.issue`: the credentials the entity stands by now, sorted."""
    status = EntityLinkStatusList(
        owner_uuid=owner_uuid,
        issued_at=iso8601(now),
        valid_credential_ids=sorted(valid_credential_ids),
        authority_uuid=authority_uuid,
    )
    signature = authority_signer(status.canonical_payload())
    if not signature:
        raise StatusFailure("link_status_signing_failed")
    return status.replace(signature=signature)


# ---------------------------------------------------------------------------
# What a key sends to a host that has not seen it before
# ---------------------------------------------------------------------------

CHALLENGE_LIFETIME = 300.0
CHALLENGE_CAPACITY = 256
CHALLENGE_CAPACITY_PER_REQUESTER = 4


@dataclass
class EntityLinkAdmissionChallenge(WireModel):
    challenge_id: str
    challenge: bytes
    #: The domain the presentation must be bound to: this host, as it names itself.
    domain: str
    expires_at: str

    SPECS = {
        "challenge_id": _s("challengeID"),
        "challenge": _s("challenge", "bytes"),
        "domain": _s("domain"),
        "expires_at": _s("expiresAt"),
    }


@dataclass
class EntityLinkAdmissionEnvelope(WireModel):
    challenge_id: str
    credential: VCClaim
    presentation: VCPresentation
    issuer_identity: IdentityPublicKeyDescriptor
    #: The entity's current status list, carried by the key itself.
    status: Optional[EntityLinkStatusEnvelope] = None

    SPECS = {
        "challenge_id": _s("challengeID"),
        "credential": _s("credential", "model", model=VCClaim),
        "presentation": _s("presentation", "model", model=VCPresentation),
        "issuer_identity": _s("issuerIdentity", "model", model=IdentityPublicKeyDescriptor),
        "status": _s("status", "model", model=EntityLinkStatusEnvelope, optional=True),
    }


class LinkAdmissionChallenges:
    """`EntityLinkAdmissionChallenges`: each challenge is used once, lives five
    minutes, and the number waiting is bounded, in all and for each key that
    asks. Any key may ask, so one key must not be able to take all of them."""

    def __init__(self, random_bytes: Callable[[int], bytes], new_id: Callable[[], str]) -> None:
        self._pending: dict[str, tuple[bytes, str, float, Optional[str]]] = {}
        self._random_bytes = random_bytes
        self._new_id = new_id

    def issue(self, *, domain: str, requester: Optional[str], now: float) -> EntityLinkAdmissionChallenge:
        self._pending = {key: entry for key, entry in self._pending.items() if entry[2] > now}
        if len(self._pending) >= CHALLENGE_CAPACITY:
            raise AdmissionFailure("link_admission_too_many_pending_challenges")
        if requester is not None:
            waiting = sum(1 for entry in self._pending.values() if entry[3] == requester)
            if waiting >= CHALLENGE_CAPACITY_PER_REQUESTER:
                raise AdmissionFailure("link_admission_too_many_pending_challenges")
        challenge = self._random_bytes(32)
        if len(challenge) != 32:
            raise RuntimeError("the host's random source did not give 32 bytes")
        challenge_id = self._new_id()
        expires_at = now + CHALLENGE_LIFETIME
        self._pending[challenge_id] = (challenge, domain, expires_at, requester)
        return EntityLinkAdmissionChallenge(
            challenge_id=challenge_id, challenge=challenge, domain=domain, expires_at=iso8601(expires_at)
        )

    def consume(self, challenge_id: str, *, now: float) -> Optional[tuple[bytes, str]]:
        """Removes the challenge whether or not the proof that follows holds."""
        entry = self._pending.pop(challenge_id, None)
        if entry is None or entry[2] <= now:
            return None
        return entry[0], entry[1]
