# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors
"""Which keys are the same entity as an owner on this host.

purpose://candidate.entitetsutvidelse.any-scaffold
purpose://candidate.entitetsutvidelse.linked-key-under-agreement
purpose://candidate.entitetsutvidelse.status-list

The Python counterpart of Swift `IdentityLinkRegistry`, with the same
questions and the same answers. Every cell asks it, so a scaffold built on
this library gets linked keys without any access rule of its own.

Only an EntityAnchorCell writes here, and only with a record that came out of
a verification: the genesis seal, `verify_completion` or
`verify_link_admission`. Nothing is read from a cell's storage. A record in
the registry never proves that the one asking holds the key: the cell must
make the requester sign with exactly the key the record names.

An entity is known here by its owner key: UUID and signing key together. A
UUID is a name anyone can write down, so nothing in the registry is found by
UUID alone. An anchor made for another key under the same UUID is another
entity, and can neither read nor replace what this one holds.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Optional

from .identity import Identity
from .interop.identity_link import IdentityLinkRecord, is_genesis_link
from .interop.link_admission import (
    EntityLinkStatusEnvelope,
    LinkStatusBook,
    credential_id_for_admitted_link,
    grants_same_entity,
)
from .interop.models import IdentityPublicKeyDescriptor

DEFAULT_IDENTITY_DOMAIN = "private"
_ED25519 = ("EdDSA", "Curve25519")

#: How the registry files an entity: by all of its owner key.
OwnerRef = tuple[str, bytes, str, str]


def owner_ref(owner: IdentityPublicKeyDescriptor) -> OwnerRef:
    return (owner.uuid, owner.public_key, owner.algorithm, owner.curve_type)


def descriptor_of(identity: object) -> Optional[IdentityPublicKeyDescriptor]:
    """`IdentityLinkProtocolService.descriptor(for:)`: None for an identity that shows no signing key."""
    raw = signing_key_of(identity)
    uuid = getattr(identity, "uuid", None)
    if raw is None or not isinstance(uuid, str) or not uuid:
        return None
    return IdentityPublicKeyDescriptor(uuid=uuid, public_key=raw, display_name=getattr(identity, "displayName", None))


@dataclass(frozen=True)
class SameEntityMatch:
    """Two whole keys of one entity, as `same_entity_match` found them."""

    owner_uuid: str
    #: The trusted key the requester must prove control of.
    requester_key: IdentityPublicKeyDescriptor
    #: None when the key is the owner key itself.
    requester_link_id: Optional[str]
    subject_link_id: Optional[str]


def signing_key_of(identity: object) -> Optional[bytes]:
    """The raw signing key an identity shows, or None."""
    key = getattr(identity, "publicSecureKey", None)
    if not isinstance(key, str):
        return None
    try:
        raw = base64.b64decode(key, validate=True)
    except ValueError:
        return None
    return raw or None


def identity_from(descriptor: IdentityPublicKeyDescriptor) -> Optional[Identity]:
    """The trusted identity a requester must prove against. None for a key
    this library cannot verify, so that it can never be proven."""
    if (descriptor.algorithm, descriptor.curve_type) != _ED25519 or len(descriptor.public_key) != 32:
        return None
    return Identity(
        displayName=descriptor.display_name or "Linked identity",
        uuid=descriptor.uuid,
        publicSecureKey=base64.b64encode(descriptor.public_key).decode("ascii"),
    )


class _Entity:
    """What the registry holds for one owner key."""

    def __init__(self, owner: IdentityPublicKeyDescriptor) -> None:
        self.owner = owner
        self.links: dict[str, IdentityLinkRecord] = {}
        # The credential behind a link made by the ceremony here, for the status list.
        self.credential_ids: dict[str, str] = {}
        # Set when the owner is an organization: the machine identities that may act as it.
        self.machines: Optional[set[str]] = None
        self.status = LinkStatusBook()


class IdentityLinkRegistry:
    def __init__(self) -> None:
        self._entities: dict[OwnerRef, _Entity] = {}

    def _entity(self, owner: Optional[IdentityPublicKeyDescriptor]) -> Optional[_Entity]:
        return self._entities.get(owner_ref(owner)) if owner is not None else None

    # -- written by the anchor that holds the entity --------------------------

    def bind_owner(self, owner: IdentityPublicKeyDescriptor) -> bool:
        """Called by the anchor with its own owner identity, never a value
        from a request. The owner key is one of the entity's whole keys."""
        if not owner.uuid or not owner.public_key:
            return False
        self._entities.setdefault(owner_ref(owner), _Entity(owner))
        return True

    def register(self, owner: IdentityPublicKeyDescriptor, record: IdentityLinkRecord, credential_id: Optional[str] = None) -> None:
        """A link the ceremony on this host completed, or the genesis link."""
        entity = self._entity(owner)
        if entity is None:
            return
        entity.links[record.link_id] = record
        if credential_id:
            entity.credential_ids[record.link_id] = credential_id

    def admit(self, owner: IdentityPublicKeyDescriptor, record: IdentityLinkRecord) -> bool:
        """A link `verify_link_admission` accepted. A record held for the same
        link that is no longer active stays: admission never undoes a revocation."""
        entity = self._entity(owner)
        if entity is None:
            return False
        existing = entity.links.get(record.link_id)
        if existing is not None and existing.status != "active":
            return False
        entity.links[record.link_id] = record
        return True

    def revoke(self, owner: IdentityPublicKeyDescriptor, link_id: str, revoked_at: str) -> Optional[IdentityLinkRecord]:
        entity = self._entity(owner)
        record = entity.links.get(link_id) if entity is not None else None
        if entity is None or record is None:
            return None
        revoked = record.replace(status="revoked", revoked_at=revoked_at)
        entity.links[link_id] = revoked
        return revoked

    def record(self, owner: IdentityPublicKeyDescriptor, link_id: str) -> Optional[IdentityLinkRecord]:
        entity = self._entity(owner)
        return entity.links.get(link_id) if entity is not None else None

    def mark_organization(self, owner: IdentityPublicKeyDescriptor, machine_identity_uuids: set[str]) -> None:
        entity = self._entity(owner)
        if entity is not None:
            entity.machines = set(machine_identity_uuids)

    def clear(self, owner: IdentityPublicKeyDescriptor) -> None:
        self._entities.pop(owner_ref(owner), None)

    # -- status list ----------------------------------------------------------

    def accept_status(self, owner: IdentityPublicKeyDescriptor, envelope: EntityLinkStatusEnvelope, *, now: float) -> None:
        """Verified against the owner key this host already holds. Raises StatusFailure."""
        entity = self._entity(owner)
        if entity is None:
            LinkStatusBook().accept(envelope, owner_key=None, now=now)
            return
        entity.status.accept(envelope, owner_key=entity.owner, now=now)

    def held_status(self, owner: IdentityPublicKeyDescriptor) -> Optional[EntityLinkStatusEnvelope]:
        entity = self._entity(owner)
        return entity.status.held(entity.owner.uuid) if entity is not None else None

    def _standing(self, entity: _Entity, record: IdentityLinkRecord, now: float) -> str:
        return entity.status.standing(record.link_id, owner_uuid=entity.owner.uuid, now=now)

    def standing(self, owner: IdentityPublicKeyDescriptor, record: IdentityLinkRecord, *, now: float) -> str:
        entity = self._entity(owner)
        if entity is None:
            return LinkStatusBook().standing(record.link_id, owner_uuid=owner.uuid, now=now)
        return self._standing(entity, record, now)

    def valid_credential_ids(self, owner: IdentityPublicKeyDescriptor, *, now: float) -> list[str]:
        """What this host's status list names: the credential of every link it
        made that still stands, and of every admitted link it may use now."""
        entity = self._entity(owner)
        valid: list[str] = []
        for link_id, record in (entity.links.items() if entity is not None else ()):
            if record.status != "active" or not record.is_current(now) or is_genesis_link(link_id):
                continue
            admitted = credential_id_for_admitted_link(link_id)
            if admitted is not None:
                if LinkStatusBook.usable(self._standing(entity, record, now)):
                    valid.append(admitted)
            elif link_id in entity.credential_ids:
                valid.append(entity.credential_ids[link_id])
        return sorted(valid)

    # -- asked by every cell --------------------------------------------------

    @staticmethod
    def _whole_link_matches(record: IdentityLinkRecord, uuid: str, signing_key: bytes, domain: str, now: float) -> bool:
        return (
            record.status == "active"
            and record.is_current(now)
            and record.linked_identity.uuid == uuid
            and record.linked_identity.public_key == signing_key
            and grants_same_entity(record.approved_scopes)
            and domain in record.approved_domains
            # Pairwise and blinded bindings prove membership to others; only a
            # link bound to the local anchor opens the entity itself.
            and record.entity_binding.mode == "localEntityAnchor"
        )

    def _usable_link(
        self, entity: _Entity, requester_uuid: str, requester_signing_key: Optional[bytes], domain: str, now: float
    ) -> Optional[IdentityLinkRecord]:
        if not requester_signing_key:
            return None
        if entity.machines is not None and requester_uuid not in entity.machines:
            return None
        for link_id in sorted(entity.links):
            record = entity.links[link_id]
            if not self._whole_link_matches(record, requester_uuid, requester_signing_key, domain, now):
                continue
            if LinkStatusBook.usable(self._standing(entity, record, now)):
                return record
        return None

    def same_entity_link(
        self,
        owner: Optional[IdentityPublicKeyDescriptor],
        requester_uuid: str,
        requester_signing_key: Optional[bytes],
        domain: str,
        *,
        now: float,
    ) -> Optional[IdentityLinkRecord]:
        """Fails closed: the entity with exactly this owner key, an active
        link, the same UUID and signing key, a scope that gives «same
        entity», the domain named in the link, bound to the local anchor, and
        usable by the status list. The caller must still make the requester
        prove the key."""
        entity = self._entity(owner)
        if entity is None:
            return None
        return self._usable_link(entity, requester_uuid, requester_signing_key, domain, now)

    def belongs_to_entity(
        self, candidate: IdentityPublicKeyDescriptor, owner: IdentityPublicKeyDescriptor, domain: str, *, now: float
    ) -> bool:
        """`EntityAnchorLinkGuard.belongsToEntity`: the owner key, or a usable whole link."""
        if not candidate.uuid or not candidate.public_key:
            return False
        if candidate.same_key(owner):
            return True
        link = self.same_entity_link(owner, candidate.uuid, candidate.public_key, domain, now=now)
        return (
            link is not None
            and link.linked_identity.algorithm == candidate.algorithm
            and link.linked_identity.curve_type == candidate.curve_type
        )

    def _whole_key(
        self, entity: _Entity, uuid: str, signing_key: bytes, domain: str, now: float
    ) -> Optional[tuple[Optional[str], IdentityPublicKeyDescriptor]]:
        if entity.owner.uuid == uuid and entity.owner.public_key == signing_key:
            return None, entity.owner
        record = self._usable_link(entity, uuid, signing_key, domain, now)
        if record is not None:
            return record.link_id, record.linked_identity
        return None

    def same_entity_match(
        self,
        requester_uuid: str,
        requester_signing_key: Optional[bytes],
        subject_uuid: str,
        subject_signing_key: Optional[bytes],
        domain: str,
        *,
        now: float,
    ) -> Optional[SameEntityMatch]:
        """Are requester and subject two whole keys of one entity on this
        host, in this domain? Organizations are left out: nobody inherits an
        organization's agreements this way. Grants nothing by itself."""
        if not requester_signing_key or not subject_signing_key:
            return None
        if requester_uuid == subject_uuid and requester_signing_key == subject_signing_key:
            return None
        for ref in sorted(self._entities):
            entity = self._entities[ref]
            if entity.machines is not None:
                continue
            requester = self._whole_key(entity, requester_uuid, requester_signing_key, domain, now)
            subject = self._whole_key(entity, subject_uuid, subject_signing_key, domain, now)
            if requester is None or subject is None:
                continue
            return SameEntityMatch(
                owner_uuid=entity.owner.uuid,
                requester_key=requester[1],
                requester_link_id=requester[0],
                subject_link_id=subject[0],
            )
        return None

    def blocked_admitted_link(
        self, requester_uuid: str, requester_signing_key: Optional[bytes], domain: str, *, now: float
    ) -> Optional[tuple[str, IdentityLinkRecord, str]]:
        """For the refusal text only: the admitted whole link that would have
        matched, and why it cannot be used now. Grants nothing."""
        if not requester_signing_key:
            return None
        for ref in sorted(self._entities):
            entity = self._entities[ref]
            for link_id in sorted(entity.links):
                record = entity.links[link_id]
                if not self._whole_link_matches(record, requester_uuid, requester_signing_key, domain, now):
                    continue
                standing = self._standing(entity, record, now)
                if not LinkStatusBook.usable(standing):
                    return entity.owner.uuid, record, standing
        return None


#: The registry of this process. A cell uses it unless it is given another.
shared = IdentityLinkRegistry()
