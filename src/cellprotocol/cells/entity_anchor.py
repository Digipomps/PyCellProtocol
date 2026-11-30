from __future__ import annotations

import base64
import os
import time
from typing import Any, Awaitable, Callable, Optional, TypeVar
from uuid import uuid4

from ..general_cell import FlowElement, GeneralCell
from ..identity import proves_identity_control
from .. import link_registry
from ..interop import identity_link as il
from ..interop import link_admission as la
from ..interop.models import IdentityPublicKeyDescriptor, WireDecodeError
from ..interop.verify import VerificationFailure
from ..keypath import get_keypath, set_keypath
from ..value import from_json_value

ENTITY_ROOTS = [
    "person",
    "purposes",
    "relations",
    "proofs",
    "signedAgreementEntity",
    "entityRepresentation",
    "agreements",
    "chronicle",
    "bindings",
    "identityLinks",
]

IDENTITY_LINK_ACTIONS = [
    "identityLinks.genesis",
    "identityLinks.approveEnrollment",
    "identityLinks.completeEnrollment",
    "identityLinks.revoke",
    "identityLinks.admissionChallenge",
    "identityLinks.admit",
    "identityLinks.designateStatusAuthority",
    "identityLinks.statusList",
    "identityLinks.acceptStatus",
]

#: purpose://candidate.entitetsutvidelse.credential-admits. The one exception
#: from «all access by owner proof or agreement», the same in Swift and Go: a
#: key this host has never seen may ask for a challenge and hand in its link
#: proof. What it hands in proves itself, and nothing is read or changed for
#: a caller whose proof does not hold.
OPEN_LINK_ADMISSION_ENTRIES = frozenset({"identityLinks.admissionChallenge", "identityLinks.admit"})

STATUS_AUTHORITY_CONTEXT = "entity-link-status"
STATUS_AUTHORITY_KEYPATH = "identityLinks.statusAuthority"


def is_identity_link_keypath(keypath: str) -> bool:
    """`EntityAnchorLinkGuard.isIdentityLinkKeypath`: the first segment, however the rest is written."""
    trimmed = keypath.strip().lstrip(".")
    first = trimmed.split(".", 1)[0].split("[", 1)[0]
    return first.strip() == "identityLinks"

T = TypeVar("T")


def descriptor_for(identity: Any) -> Optional[IdentityPublicKeyDescriptor]:
    """`IdentityLinkProtocolService.descriptor(for:)` for a Python identity."""
    return link_registry.descriptor_of(identity)


async def with_identity_signer(identity: Any, build: Callable[[Callable[[bytes], bytes]], T]) -> T:
    """Runs a synchronous builder with an identity whose signing is async.

    The builder runs once to collect what it wants signed and once more with
    the signatures. Ed25519 is deterministic and the payloads do not depend on
    earlier signatures, so both runs build the same thing.
    """
    wanted: list[bytes] = []
    build(lambda payload: wanted.append(payload) or bytes(64))
    signatures = {payload: await identity.sign(payload) for payload in wanted}
    return build(lambda payload: signatures[payload])


class EntityAnchorCell(GeneralCell):
    """The owner's entity, with `identityLinks.*` as in Swift's EntityAnchorCell.

    `identityLinks.genesis` seals the anchor to the owner; `approveEnrollment`
    issues an approval and same-entity credential; `completeEnrollment`
    verifies the full chain (request, approval, credential, presentation) and
    records the link; `revoke` revokes an exact link. Genesis also happens on
    the owner's first `entity.batchPersist`.
    """

    def __init__(
        self,
        owner: Any | None = None,
        name: str = "EntityAnchor",
        uuid: str | None = None,
        clock: Callable[[], float] = time.time,
        new_uuid: Callable[[], str] = lambda: str(uuid4()).upper(),
        registry: Optional[link_registry.IdentityLinkRegistry] = None,
        status_vault: Any | None = None,
    ) -> None:
        super().__init__(owner=owner, name=name, uuid=uuid)
        self._clock = clock
        self._new_uuid = new_uuid
        if registry is not None:
            self.link_registry = registry
        # Where the key that signs this entity's status lists is kept.
        self._status_vault = status_vault
        self._status_designation: Optional[la.EntityLinkStatusAuthority] = None
        self.link_challenges = la.LinkAdmissionChallenges(os.urandom, new_uuid)
        # What the host demands of a link made elsewhere, and who the host is.
        # A scaffold sets these at startup; they are never read from a request.
        self.require_fresh_auth_evidence = False
        self.admission_fresh_auth_verifier: Optional[la.AdmissionFreshAuthVerifier] = None
        self.host_audience: Optional[str] = None
        self.host_origin: Optional[str] = None
        # The owner key is one of the entity's whole keys.
        owner_key = descriptor_for(owner) if owner is not None else None
        if owner_key is not None:
            self.link_registry.bind_owner(owner_key)
        self._storage = {root: {} for root in ENTITY_ROOTS}
        self._storage["chronicle"] = []
        for root in ENTITY_ROOTS:
            self.agreement_template.add_grant("rw--", root)
            self._get_handlers[root] = self._get_entity
            self._set_handlers[root] = self._set_entity
        for action in [*IDENTITY_LINK_ACTIONS, "entity.batchPersist"]:
            self._set_handlers[action] = self._set_entity_action

    # -- access ---------------------------------------------------------------

    def _link_now(self) -> float:
        return self._clock()

    async def validate_cell_specific_access(self, permission: str, keypath: str, requester: Any | None) -> bool:
        _ = requester
        return permission == "-w--" and keypath in OPEN_LINK_ADMISSION_ENTRIES

    def _owner_key(self) -> IdentityPublicKeyDescriptor:
        owner_key = descriptor_for(self.owner) if self.owner is not None else None
        if owner_key is None:
            raise il.LinkFailure("missingRequiredContext", "ownerIdentity")
        return owner_key

    def _belongs_to_entity(self, candidate: Optional[IdentityPublicKeyDescriptor]) -> bool:
        return candidate is not None and self.link_registry.belongs_to_entity(
            candidate, self._owner_key(), self._link_domain(), now=self._clock()
        )

    # -- reads and plain writes ---------------------------------------------

    def _links(self) -> dict[str, Any]:
        return self._storage.setdefault("identityLinks", {})

    def genesis_seal(self) -> Optional[il.EntityGenesisSeal]:
        value = self._links().get("genesis")
        if not isinstance(value, dict):
            return None
        try:
            return il.EntityGenesisSeal.from_wire(value)
        except (WireDecodeError, TypeError, ValueError):
            return None

    async def _get_entity(self, keypath: str, requester: Any | None) -> Any:
        _ = requester
        if keypath in {"identityLinks", "identityLinks.state"}:
            links = self._links()
            return {
                "status": "ready",
                "sealed": self.genesis_seal() is not None,
                "genesis": links.get("genesis"),
                "records": links.get("records", {}),
                "usedApprovalJTIs": links.get("usedApprovalJTIs", {}),
                "summary": "EntityAnchor identityLinks er klar for approveEnrollment, completeEnrollment og revoke.",
            }
        return get_keypath(self._storage, keypath)

    async def _set_entity(self, keypath: str, value: Any, requester: Any | None) -> dict[str, Any]:
        if il.is_immutable_genesis_keypath(keypath):
            return _link_error(keypath, "genesisKeypathIsImmutable")
        seal = self.genesis_seal()
        if seal is not None and keypath.startswith(il.RECORDS_KEYPATH + ".") and keypath == il.record_keypath(seal.link_id):
            return _link_error(keypath, "genesisKeypathIsImmutable")
        if is_identity_link_keypath(keypath):
            # Links are written by the named actions only. What decides access
            # is the registry, which is never filled from this storage.
            return _link_error(keypath, "raw_link_write_not_allowed")
        set_keypath(self._storage, keypath, value)
        self._push_entity_event(keypath, value, "entity.identityLinks" if keypath.startswith("identityLinks") else "entity", requester)
        return {"status": "stored", "keypath": keypath}

    async def _set_entity_action(self, keypath: str, value: Any, requester: Any | None) -> dict[str, Any]:
        if keypath not in IDENTITY_LINK_ACTIONS and keypath != "entity.batchPersist":
            # A keypath below an action, such as identityLinks.genesis.trigger.
            return await self._set_entity(keypath, value, requester)
        payload = from_json_value(value)
        if keypath == "entity.batchPersist":
            return await self._batch_persist(payload, requester)
        try:
            if keypath == "identityLinks.genesis":
                return await self._genesis(payload, requester)
            if keypath == "identityLinks.approveEnrollment":
                return await self._approve(payload, requester)
            if keypath == "identityLinks.completeEnrollment":
                return self._complete(payload, requester)
            if keypath == "identityLinks.revoke":
                return self._revoke(payload, requester)
            if keypath == "identityLinks.admissionChallenge":
                return self._admission_challenge(requester)
            if keypath == "identityLinks.admit":
                return self._admit(payload, requester)
            if keypath == "identityLinks.designateStatusAuthority":
                return await self._designate_status_authority(requester)
            if keypath == "identityLinks.statusList":
                return await self._status_list()
            if keypath == "identityLinks.acceptStatus":
                return self._accept_status(payload)
        except VerificationFailure as failure:
            return _link_error(keypath, failure.code)
        except (WireDecodeError, TypeError, ValueError, KeyError) as error:
            return _link_error(keypath, "bad_payload", str(error))
        return {"status": "error", "message": f"unknown action {keypath}"}

    async def _batch_persist(self, payload: Any, requester: Any | None) -> dict[str, Any]:
        if not isinstance(payload, dict) or not isinstance(payload.get("schema"), str) or not isinstance(payload.get("mutations"), list):
            return {"status": "failed", "error": "invalid entity.batchPersist envelope"}
        owner_proven = await proves_identity_control(requester, self.owner) if self.owner is not None else True
        if self.owner is not None and not owner_proven:
            return {"status": "failed", "error": "requesterMismatch"}
        # Genesis on first need, as in Swift: only a proven owner seals.
        if self.owner is not None and self.genesis_seal() is None:
            await self._perform_genesis(requester, "firstPersist")
        persisted: list[str] = []
        for mutation in payload["mutations"]:
            if not isinstance(mutation, dict) or not isinstance(mutation.get("keypath"), str) or "value" not in mutation:
                return {"status": "failed", "error": "invalid mutation"}
            if il.is_immutable_genesis_keypath(mutation["keypath"]):
                return {"status": "failed", "error": "genesisKeypathIsImmutable"}
            if is_identity_link_keypath(mutation["keypath"]):
                return {"status": "failed", "error": "identity_links_not_entity_data"}
            set_keypath(self._storage, mutation["keypath"], mutation["value"])
            persisted.append(mutation["keypath"])
        response = {"status": "persisted", "schema": payload["schema"], "persistedPaths": persisted}
        self._push_entity_event("entity.batchPersist", response, "entity", requester)
        return response

    # -- genesis ------------------------------------------------------------

    async def _genesis(self, payload: Any, requester: Any | None) -> dict[str, Any]:
        trigger = "firstPersist"
        raw = payload.get("trigger") if isinstance(payload, dict) else payload
        if isinstance(raw, str) and raw in il.GENESIS_TRIGGERS:
            trigger = raw
        existing = self.genesis_seal()
        if existing is not None:
            raise il.LinkFailure("alreadySealed", existing.link_id)
        if not await proves_identity_control(requester, self.owner):
            raise il.LinkFailure("initiatorIsNotOwner")
        seal, record = await self._perform_genesis(requester, trigger)
        return {"status": "sealed", "seal": seal.to_wire(), "record": record.to_wire()}

    async def _perform_genesis(self, requester: Any, trigger: str) -> tuple[il.EntityGenesisSeal, il.IdentityLinkRecord]:
        if self.genesis_seal() is not None:
            raise il.LinkFailure("alreadySealed")
        initiator = descriptor_for(requester)
        if initiator is None:
            raise il.LinkFailure("initiatorHasNoSigningKey")
        now = self._clock()
        seal, record = await with_identity_signer(
            requester,
            lambda sign: il.seal_genesis(
                self.uuid, initiator, sign, identity_domain=self.identity_domain or "private", trigger=trigger, now=now
            ),
        )
        seal_wire, record_wire = seal.to_wire(), record.to_wire()
        set_keypath(self._storage, il.SEAL_KEYPATH, seal_wire)
        set_keypath(self._storage, il.record_keypath(record.link_id), record_wire)
        set_keypath(self._storage, f"proofs.identityLinks.{il.safe_record_key(record.link_id)}", {"record": record_wire, "seal": seal_wire})
        il.verify_genesis(seal, record)
        self.link_registry.register(self._owner_key(), record)
        self._push_entity_event(il.SEAL_KEYPATH, seal_wire, "entity.identityLinks", requester)
        return seal, record

    # -- enrollment ---------------------------------------------------------

    async def _approve(self, payload: Any, requester: Any | None) -> dict[str, Any]:
        envelope = il.IdentityLinkApprovalEnvelope.from_wire(payload)
        issuer = descriptor_for(requester)
        if issuer is None:
            raise il.LinkFailure("missingRequiredContext", "issuerIdentity")
        # The key that signs an approval must already be the entity here.
        if not self._belongs_to_entity(issuer):
            raise il.LinkFailure("approver_is_not_the_entity", issuer.uuid)
        now, approval_id, credential_uuid = self._clock(), self._new_uuid(), self._new_uuid()
        package = await with_identity_signer(
            requester,
            lambda sign: il.approve_enrollment(
                envelope, issuer=issuer, signer=sign, now=now, approval_id=approval_id, credential_uuid=credential_uuid
            ),
        )
        package_wire = package.to_wire()
        keypath = f"identityLinks.approvals.{il.safe_record_key(package.approval.approval_id)}"
        set_keypath(self._storage, keypath, package_wire)
        self._push_entity_event(keypath, package_wire, "entity.identityLinks", requester)
        return {"status": "approved", "approvalID": package.approval.approval_id, "approvalPackage": package_wire}

    def _used_approval_jtis(self) -> set[str]:
        used = self._links().get("usedApprovalJTIs", {})
        if not isinstance(used, dict):
            return set()
        return {value if isinstance(value, str) else key for key, value in used.items()}

    def _complete(self, payload: Any, requester: Any | None) -> dict[str, Any]:
        envelope = il.IdentityLinkCompletionEnvelope.from_wire(payload)
        # The approval and the credential are signed by `issuerIdentity`. Unless
        # that key already is this entity, anyone could approve their own link.
        if not self._belongs_to_entity(envelope.issuer_identity):
            raise il.LinkFailure("issuer_is_not_the_entity", envelope.issuer_identity.uuid)
        # The host says who it is. What the envelope claims the host expects is not read.
        if self.host_audience is not None:
            envelope = envelope.replace(expected_audience=self.host_audience)
        if self.host_origin is not None:
            envelope = envelope.replace(expected_origin=self.host_origin)
        result = il.verify_completion(envelope, now=self._clock(), used_approval_jtis=self._used_approval_jtis())
        record_wire = result.record.to_wire()
        record_key = il.safe_record_key(result.record.link_id)
        record_keypath = f"identityLinks.records.{record_key}"
        proof_keypath = f"proofs.identityLinks.{record_key}"
        set_keypath(self._storage, record_keypath, record_wire)
        set_keypath(
            self._storage,
            proof_keypath,
            {
                "record": record_wire,
                "requestHash": base64.b64encode(result.request_hash).decode("ascii"),
                "approvalJTI": result.approval_jti,
                "credentialID": result.credential_id,
                "presentationID": result.presentation_id,
                "completedAt": result.record.linked_at,
            },
        )
        set_keypath(self._storage, f"identityLinks.usedApprovalJTIs.{il.safe_record_key(result.approval_jti)}", result.approval_jti)
        self.link_registry.register(self._owner_key(), result.record, credential_id=result.credential_id)
        self._push_entity_event(record_keypath, record_wire, "entity.identityLinks", requester)
        return {
            "status": "completed",
            "record": record_wire,
            "recordKeypath": record_keypath,
            "proofKeypath": proof_keypath,
            "approvalJTI": result.approval_jti,
        }

    def _revoke(self, payload: Any, requester: Any | None) -> dict[str, Any]:
        if isinstance(payload, str):
            link_id = payload
        elif isinstance(payload, dict) and isinstance(payload.get("linkID"), str):
            link_id = payload["linkID"]
        else:
            raise il.LinkFailure("missingRequiredContext", "linkID")
        if il.is_genesis_link(link_id):
            raise il.LinkFailure("cannotRevokeGenesisLink", link_id)
        record_key = il.safe_record_key(link_id)
        record_keypath = f"identityLinks.records.{record_key}"
        stored = get_keypath(self._storage, record_keypath)
        if not isinstance(stored, dict):
            raise il.LinkFailure("recordNotFound", link_id)
        record = il.IdentityLinkRecord.from_wire(stored)
        record = record.replace(status="revoked", revoked_at=il.iso8601(self._clock()))
        # From here on no cell on this host counts the key as the entity.
        self.link_registry.revoke(self._owner_key(), link_id, record.revoked_at or "")
        record_wire = record.to_wire()
        set_keypath(self._storage, record_keypath, record_wire)
        set_keypath(self._storage, f"proofs.identityLinks.{record_key}.record", record_wire)
        self._push_entity_event(record_keypath, record_wire, "entity.identityLinks", requester)
        return {"status": "revoked", "record": record_wire, "recordKeypath": record_keypath}

    # -- a link made on another host ------------------------------------------

    def _admission_challenge(self, requester: Any | None) -> dict[str, Any]:
        asking = f"{getattr(requester, 'uuid', '')}:{getattr(requester, 'publicSecureKey', None) or ''}"
        challenge = self.link_challenges.issue(
            domain=self.host_audience or self._link_domain(), requester=asking, now=self._clock()
        )
        return {"status": "challenge", "admissionChallenge": challenge.to_wire()}

    def _admit(self, payload: Any, requester: Any | None) -> dict[str, Any]:
        envelope = la.EntityLinkAdmissionEnvelope.from_wire(payload)
        owner_key = self._owner_key()
        now = self._clock()
        # The list the key carries from the entity's home is taken first: the
        # issuer of the credential may itself be a key admitted here. The list
        # proves itself against the owner key this host knows, whoever hands it in.
        if envelope.status is not None:
            self.link_registry.accept_status(owner_key, envelope.status, now=now)
        # The challenge is this host's own and is spent whether or not the proof holds.
        challenge = self.link_challenges.consume(envelope.challenge_id, now=now)
        if challenge is None:
            raise la.AdmissionFailure("link_admission_challenge_unknown_or_expired")
        result = la.verify_link_admission(
            envelope.credential,
            envelope.presentation,
            envelope.issuer_identity,
            owner=owner_key,
            identity_domain=self._link_domain(),
            presentation_challenge=challenge[0],
            presentation_domain=challenge[1],
            now=now,
            is_entity_key=self._belongs_to_entity,
            # A host that demands a fresh passkey for linking demands it of links made elsewhere too.
            require_fresh_auth_evidence=self.require_fresh_auth_evidence,
            fresh_auth_verifier=self.admission_fresh_auth_verifier,
        )
        # Showing the credential again never brings back a link revoked here.
        if not self.link_registry.admit(owner_key, result.record):
            raise il.LinkFailure("replayDetected", result.record.link_id)
        record_wire = result.record.to_wire()
        record_key = il.safe_record_key(result.record.link_id)
        record_keypath = f"identityLinks.records.{record_key}"
        set_keypath(self._storage, record_keypath, record_wire)
        set_keypath(
            self._storage,
            f"proofs.identityLinks.{record_key}",
            {
                "record": record_wire,
                "credentialID": result.credential_id,
                "presentationID": result.presentation_id,
                "admittedAt": result.record.linked_at,
            },
        )
        self._push_entity_event(record_keypath, record_wire, "entity.identityLinks", requester)
        return {"status": "admitted", "record": record_wire, "recordKeypath": record_keypath}

    # -- status list ----------------------------------------------------------

    async def _status_authority(self) -> Any:
        vault = self._status_vault or getattr(self.owner, "identityVault", None)
        authority = await vault.identity(STATUS_AUTHORITY_CONTEXT, True) if vault is not None else None
        if authority is None or descriptor_for(authority) is None:
            raise la.StatusFailure("link_status_signing_failed")
        return authority

    async def _designate_status_authority(self, requester: Any | None) -> dict[str, Any]:
        # Only the owner key itself points out who vouches for the entity's links.
        if requester is None or requester.uuid != self.owner.uuid or not await proves_identity_control(requester, self.owner):
            raise la.StatusFailure("link_status_authority_not_designated_by_owner")
        authority = await self._status_authority()
        designation = await with_identity_signer(
            requester,
            lambda sign: la.designate_status_authority(
                descriptor_for(authority), owner_uuid=self.owner.uuid, owner_signer=sign, now=self._clock()
            ),
        )
        self._status_designation = designation
        wire = designation.to_wire()
        set_keypath(self._storage, STATUS_AUTHORITY_KEYPATH, wire)
        return {"status": "designated", "statusAuthority": wire}

    async def _status_list(self) -> dict[str, Any]:
        designation = self._status_designation
        if designation is None:
            raise la.StatusFailure("link_status_authority_not_designated_by_owner")
        authority = await self._status_authority()
        if not descriptor_for(authority).same_key(designation.authority):
            raise la.StatusFailure("link_status_list_not_signed_by_authority")
        now = self._clock()
        valid = self.link_registry.valid_credential_ids(self._owner_key(), now=now)
        status = await with_identity_signer(
            authority,
            lambda sign: la.issue_status_list(
                valid, owner_uuid=self.owner.uuid, authority_uuid=authority.uuid, authority_signer=sign, now=now
            ),
        )
        envelope = la.EntityLinkStatusEnvelope(designation=designation, list=status)
        return {"status": "statusList", "linkStatus": envelope.to_wire()}

    def _accept_status(self, payload: Any) -> dict[str, Any]:
        envelope = la.EntityLinkStatusEnvelope.from_wire(payload)
        self.link_registry.accept_status(self._owner_key(), envelope, now=self._clock())
        return {"status": "accepted", "issuedAt": envelope.list.issued_at}

    def _push_entity_event(self, keypath: str, value: Any, topic: str, requester: Any | None) -> None:
        self.push_flow_element(
            FlowElement(
                title="Identity link update" if topic == "entity.identityLinks" else "PDS update",
                content={"keypath": keypath, "data": value, "status": "persisted"},
                topic=topic,
                origin=self.uuid,
            )
        )
        _ = requester


def _link_error(keypath: str, code: str, detail: str | None = None) -> dict[str, Any]:
    error = {"status": "error", "keypath": keypath, "code": code, "message": code}
    if detail:
        error["detail"] = detail
    return error
