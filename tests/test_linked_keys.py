# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors
"""Linked keys in every Python cell: the decisions Swift `GeneralCell` makes.

purpose://candidate.entitetsutvidelse.any-scaffold
purpose://candidate.entitetsutvidelse.linked-key-under-agreement
purpose://candidate.entitetsutvidelse.credential-admits
purpose://candidate.entitetsutvidelse.status-list

Two hosts are two registries. The entity's home is where the link is made and
revoked; the next host has only seen the owner key.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from cellprotocol.cells import ChatCell, EntityAnchorCell
from cellprotocol.cells.entity_anchor import OPEN_LINK_ADMISSION_ENTRIES, descriptor_for, with_identity_signer
from cellprotocol.general_cell import GeneralCell
from cellprotocol.identity import Identity, InMemoryIdentityVault
from cellprotocol.interop import identity_link as il
from cellprotocol.interop import link_admission as la
from cellprotocol.interop import models as m
from cellprotocol.link_registry import IdentityLinkRegistry

T0 = 1_793_102_400.0  # 2026-10-27T12:00:00Z
DAY = 24 * 3600.0


def run(coro):
    return asyncio.run(coro)


class Clock:
    def __init__(self, at: float = T0) -> None:
        self.at = at

    def __call__(self) -> float:
        return self.at


def public(identity: Identity) -> Identity:
    """What arrives over the authenticated bridge: the key, no vault."""
    return Identity.from_json(identity.to_json())


class Host:
    """One host: its registry, the entity's anchor on it, and a cell the owner owns there."""

    def __init__(self, owner: Identity, clock: Clock, status_vault=None) -> None:
        self.registry = IdentityLinkRegistry()
        self.clock = clock
        self.anchor = EntityAnchorCell(owner=owner, clock=clock, registry=self.registry, status_vault=status_vault)
        self.notes = self.cell(owner)

    def cell(self, owner: Identity) -> GeneralCell:
        cell = GeneralCell(owner=owner, name="Notes")
        cell.link_registry = self.registry
        cell._clock_for_contracts = self.clock
        cell._storage["note"] = "owned by the entity"
        cell.agreement_template.add_grant("r---", "note")
        return cell


async def _request(new: Identity, now: float, scopes=("same_entity",)) -> m.IdentityEnrollmentRequest:
    request = m.IdentityEnrollmentRequest(
        request_id=f"req-{new.uuid}-{'-'.join(scopes)}",
        new_identity=descriptor_for(new),
        requested_domains=["private"],
        requested_identity_contexts=["default"],
        requested_scopes=list(scopes),
        audience="home.example",
        origin="https://home.example",
        created_at=il.iso8601(now),
        expires_at=il.iso8601(now + 300),
        nonce=os.urandom(32),
        entity_binding=m.EntityBindingDescriptor(mode="localEntityAnchor", entity_anchor_reference="cell:///EntityAnchor"),
    )
    signature = await new.sign(request.canonical_payload())
    return request.replace(proof=m.SignatureProof(by_identity_uuid=new.uuid, signature=signature))


async def _present(new: Identity, credential: il.VCClaim, challenge: bytes, domain: str, now: float) -> il.VCPresentation:
    return await with_identity_signer(
        new,
        lambda sign: il.VCPresentation.bind_and_sign(
            credentials=[credential],
            holder=descriptor_for(new),
            signer=sign,
            challenge=challenge,
            domain=domain,
            presentation_uuid=f"pres-{new.uuid}",
            created_at=now,
        ),
    )


async def link_at_home(home: Host, owner: Identity, new: Identity, scopes=("same_entity",)) -> tuple[il.IdentityLinkRecord, il.VCClaim]:
    """The ceremony on the entity's home. The credential may be shown elsewhere for a week."""
    now = home.clock()
    request = await _request(new, now, scopes)
    approved = await home.anchor.set(
        "identityLinks.approveEnrollment",
        il.IdentityLinkApprovalEnvelope(request=request, credential_valid_until=il.iso8601(now + 7 * DAY)).to_wire(),
        owner,
    )
    assert approved["status"] == "approved", approved
    package = il.IdentityLinkApprovalPackage.from_wire(approved["approvalPackage"])
    challenge = os.urandom(32)
    completion = il.IdentityLinkCompletionEnvelope(
        request=request,
        approval=package.approval,
        same_entity_credential=package.same_entity_credential,
        presentation=await _present(new, package.same_entity_credential, challenge, "home.example", now),
        issuer_identity=package.issuer_identity,
        expected_audience=request.audience,
        expected_origin=request.origin,
        expected_presentation_challenge=challenge,
        expected_presentation_domain="home.example",
    )
    completed = await home.anchor.set("identityLinks.completeEnrollment", completion.to_wire(), owner)
    assert completed["status"] == "completed", completed
    return il.IdentityLinkRecord.from_wire(completed["record"]), package.same_entity_credential


async def home_status(home: Host, owner: Identity) -> dict:
    """What the home says now. The owner key pointed out who signs it."""
    if home.anchor._status_designation is None:
        designated = await home.anchor.set("identityLinks.designateStatusAuthority", None, owner)
        assert designated["status"] == "designated", designated
    issued = await home.anchor.set("identityLinks.statusList", None, owner)
    assert issued["status"] == "statusList", issued
    return issued["linkStatus"]


async def show_link(host: Host, key: Identity, credential: il.VCClaim, issuer, status: dict | None) -> dict:
    """What a key does on a host that has not seen it: ask for a challenge, hand in its proof."""
    asked = await host.anchor.set("identityLinks.admissionChallenge", None, public(key))
    assert asked["status"] == "challenge", asked
    challenge = la.EntityLinkAdmissionChallenge.from_wire(asked["admissionChallenge"])
    envelope = la.EntityLinkAdmissionEnvelope(
        challenge_id=challenge.challenge_id,
        credential=credential,
        presentation=await _present(key, credential, challenge.challenge, challenge.domain, host.clock()),
        issuer_identity=issuer,
        status=la.EntityLinkStatusEnvelope.from_wire(status) if status is not None else None,
    )
    return await host.anchor.set("identityLinks.admit", envelope.to_wire(), public(key))


async def _people():
    vault = InMemoryIdentityVault()
    people = [await vault.identity(name) for name in ("owner", "phone", "tablet")]
    # Mallory keeps her keys somewhere else: her vault cannot sign for the others.
    return [*people, await InMemoryIdentityVault().identity("mallory")], vault


# ---------------------------------------------------------------------------
# On the host where the link is made
# ---------------------------------------------------------------------------


def test_a_whole_linked_key_reads_what_the_owner_owns_and_a_revoked_one_does_not():
    async def scenario():
        (owner, phone, tablet, mallory), _ = await _people()
        home = Host(owner, Clock())
        with pytest.raises(PermissionError):
            await home.notes.get("note", phone)
        record, _ = await link_at_home(home, owner, phone)
        assert await home.notes.get("note", phone) == "owned by the entity"
        assert await home.anchor.get("person", phone) == {}

        # A link that is not whole inherits nothing.
        await link_at_home(home, owner, tablet, scopes=("chat.read",))
        with pytest.raises(PermissionError):
            await home.notes.get("note", tablet)
        with pytest.raises(PermissionError):
            await home.notes.get("note", mallory)

        # The record names a key. Naming that key is not holding it.
        with pytest.raises(PermissionError):
            await home.notes.get("note", public(phone))
        impostor = Identity(displayName="impostor", uuid=phone.uuid, publicSecureKey=mallory.publicSecureKey)
        impostor.identityVault = mallory.identityVault
        with pytest.raises(PermissionError):
            await home.notes.get("note", impostor)

        # Another domain than the link names.
        elsewhere = home.cell(owner)
        elsewhere.identity_domain = "work"
        with pytest.raises(PermissionError):
            await elsewhere.get("note", phone)

        revoked = await home.anchor.set("identityLinks.revoke", {"linkID": record.link_id}, owner)
        assert revoked["status"] == "revoked"
        with pytest.raises(PermissionError):
            await home.notes.get("note", phone)
        with pytest.raises(PermissionError):
            await home.anchor.get("person", phone)

    run(scenario())


def test_an_agreement_given_to_one_key_holds_for_every_whole_key_of_the_entity():
    async def scenario():
        (owner, phone, tablet, mallory), vault = await _people()
        other = await vault.identity("other party")
        home = Host(owner, Clock())
        theirs = home.cell(other)

        async def agreement_for(identity: Identity) -> str:
            template = dict((await theirs.advertise(identity))["contractTemplate"])
            return await theirs.add_agreement(template, identity, authorized_by=other)

        assert await agreement_for(public(owner)) == "signed"
        assert await theirs.get("note", public(owner)) == "owned by the entity"
        with pytest.raises(PermissionError):
            await theirs.get("note", public(phone))

        record, _ = await link_at_home(home, owner, phone)
        await link_at_home(home, owner, tablet, scopes=("chat.read",))
        # Given to the owner key, used by the phone: over the bridge and with its own vault.
        assert await theirs.get("note", public(phone)) == "owned by the entity"
        assert await theirs.get("note", phone) == "owned by the entity"
        # Only what the agreement grants.
        with pytest.raises(PermissionError):
            await theirs.set("note", "changed", public(phone))
        with pytest.raises(PermissionError):
            await theirs.get("note", public(tablet))
        with pytest.raises(PermissionError):
            await theirs.get("note", public(mallory))
        # A key that can sign must sign with the key the link names.
        impostor = Identity(displayName="impostor", uuid=phone.uuid, publicSecureKey=phone.publicSecureKey)
        impostor.identityVault = mallory.identityVault
        with pytest.raises(PermissionError):
            await theirs.get("note", impostor)

        # The other way: given to the phone, used by the owner key.
        second = home.cell(other)
        template = dict((await second.advertise(public(phone)))["contractTemplate"])
        assert await second.add_agreement(template, public(phone), authorized_by=other) == "signed"
        assert await second.get("note", public(owner)) == "owned by the entity"

        await home.anchor.set("identityLinks.revoke", {"linkID": record.link_id}, owner)
        with pytest.raises(PermissionError):
            await theirs.get("note", public(phone))
        with pytest.raises(PermissionError):
            await second.get("note", public(owner))
        assert await theirs.get("note", public(owner)) == "owned by the entity"

        # The other party takes the agreement back from the entity: no key keeps it.
        record, _ = await link_at_home(home, owner, await vault.identity("new phone"))
        new_phone = await vault.identity("new phone")
        assert await theirs.get("note", public(new_phone)) == "owned by the entity"
        theirs.remove_contracts(owner.uuid)
        with pytest.raises(PermissionError):
            await theirs.get("note", public(new_phone))

    run(scenario())


def test_links_are_written_by_the_named_actions_only():
    async def scenario():
        (owner, phone, tablet, mallory), _ = await _people()
        home = Host(owner, Clock())
        record, _ = await link_at_home(home, owner, phone)
        forged = record.replace(link_id="forged", linked_identity=descriptor_for(mallory)).to_wire()

        assert (await home.anchor.set("identityLinks.records.forged", forged, owner))["code"] == "raw_link_write_not_allowed"
        assert (await home.anchor.set("identityLinks", {"records": {"forged": forged}}, owner))["code"] == "raw_link_write_not_allowed"
        assert (await home.anchor.set("identityLinks.admit.extra", {}, owner))["code"] == "raw_link_write_not_allowed"
        batch = {"schema": "test", "mutations": [{"keypath": "identityLinks.records.forged", "value": forged}]}
        assert (await home.anchor.set("entity.batchPersist", batch, owner))["error"] == "identity_links_not_entity_data"
        with pytest.raises(PermissionError):
            await home.notes.get("note", mallory)

        # Nobody approves their own link: the issuer must already be the entity here.
        request = await _request(mallory, home.clock())
        package = await with_identity_signer(
            mallory,
            lambda sign: il.approve_enrollment(
                il.IdentityLinkApprovalEnvelope(request=request),
                issuer=descriptor_for(mallory), signer=sign, now=home.clock(), approval_id="self", credential_uuid="self",
            ),
        )
        challenge = os.urandom(32)
        completion = il.IdentityLinkCompletionEnvelope(
            request=request,
            approval=package.approval,
            same_entity_credential=package.same_entity_credential,
            presentation=await _present(mallory, package.same_entity_credential, challenge, "home.example", home.clock()),
            issuer_identity=package.issuer_identity,
            expected_audience=request.audience,
            expected_origin=request.origin,
            expected_presentation_challenge=challenge,
            expected_presentation_domain="home.example",
        )
        refused = await home.anchor.set("identityLinks.completeEnrollment", completion.to_wire(), owner)
        assert refused["code"] == "issuer_is_not_the_entity"
        with pytest.raises(PermissionError):
            await home.notes.get("note", mallory)

    run(scenario())


def test_the_host_says_who_it_is_and_the_envelope_is_not_asked():
    async def scenario():
        (owner, phone, tablet, mallory), _ = await _people()
        home = Host(owner, Clock())
        home.anchor.host_audience = "another-host.example"
        request = await _request(phone, home.clock())
        approved = await home.anchor.set(
            "identityLinks.approveEnrollment", il.IdentityLinkApprovalEnvelope(request=request).to_wire(), owner
        )
        package = il.IdentityLinkApprovalPackage.from_wire(approved["approvalPackage"])
        challenge = os.urandom(32)
        completion = il.IdentityLinkCompletionEnvelope(
            request=request,
            approval=package.approval,
            same_entity_credential=package.same_entity_credential,
            presentation=await _present(phone, package.same_entity_credential, challenge, "home.example", home.clock()),
            issuer_identity=package.issuer_identity,
            expected_audience=request.audience,
            expected_origin=request.origin,
            expected_presentation_challenge=challenge,
            expected_presentation_domain="home.example",
        )
        refused = await home.anchor.set("identityLinks.completeEnrollment", completion.to_wire(), owner)
        assert refused["status"] == "error", refused
        with pytest.raises(PermissionError):
            await home.notes.get("note", phone)

    run(scenario())


def test_another_key_under_the_owners_uuid_is_another_entity():
    async def scenario():
        (owner, phone, tablet, mallory), _ = await _people()
        home = Host(owner, Clock())
        await link_at_home(home, owner, phone)

        # A UUID is a name anyone can write down. Mallory writes down the owner's.
        squatter = Identity(displayName="squatter", uuid=owner.uuid)
        squat_vault = InMemoryIdentityVault()
        await squat_vault.add_identity(squatter, "squatter")
        accomplice = await squat_vault.identity("accomplice")
        assert squatter.uuid == owner.uuid and squatter.publicSecureKey != owner.publicSecureKey

        # The same host makes an anchor for that key, and Mallory links a key of her own on it.
        squat = Host.__new__(Host)
        squat.registry, squat.clock = home.registry, home.clock
        squat.anchor = EntityAnchorCell(owner=squatter, clock=home.clock, registry=home.registry)
        await link_at_home(squat, squatter, accomplice)

        # What the real owner owns stays closed to both, and the owner's own link stands.
        for intruder in (squatter, accomplice, public(squatter), public(accomplice)):
            with pytest.raises(PermissionError):
                await home.notes.get("note", intruder)
            with pytest.raises(PermissionError):
                await home.anchor.get("person", intruder)
        assert await home.notes.get("note", phone) == "owned by the entity"
        assert await home.notes.get("note", owner) == "owned by the entity"
        # And the other way: the owner's keys are not Mallory's entity.
        theirs = home.cell(squatter)
        assert await theirs.get("note", accomplice) == "owned by the entity"
        with pytest.raises(PermissionError):
            await theirs.get("note", phone)

        # Nor does an agreement given to one of them reach the other's keys.
        other = await InMemoryIdentityVault().identity("other party")
        shared = home.cell(other)
        template = dict((await shared.advertise(public(owner)))["contractTemplate"])
        assert await shared.add_agreement(template, public(owner), authorized_by=other) == "signed"
        assert await shared.get("note", public(phone)) == "owned by the entity"
        for intruder in (public(squatter), public(accomplice)):
            with pytest.raises(PermissionError):
                await shared.get("note", intruder)

    run(scenario())


# ---------------------------------------------------------------------------
# On a host that has only seen the owner key
# ---------------------------------------------------------------------------


def test_the_next_host_admits_on_the_credential_and_uses_the_link_while_its_list_is_fresh():
    async def scenario():
        (owner, phone, tablet, mallory), vault = await _people()
        clock = Clock()
        home, nxt = Host(owner, clock, status_vault=vault), Host(owner, clock)
        record, credential = await link_at_home(home, owner, phone)
        issuer = descriptor_for(owner)

        # Admitted without a list: known, and not usable.
        admitted = await show_link(nxt, phone, credential, issuer, None)
        assert admitted["status"] == "admitted", admitted
        with pytest.raises(PermissionError, match="linked_identity_status_list_stale"):
            await nxt.notes.get("note", phone)

        # With the home's list in the envelope the link works at once.
        assert (await show_link(nxt, phone, credential, issuer, await home_status(home, owner)))["status"] == "admitted"
        assert await nxt.notes.get("note", phone) == "owned by the entity"
        assert await nxt.anchor.get("person", phone) == {}

        # Ten minutes to the second, and not one more.
        clock.at = T0 + 600
        assert await nxt.notes.get("note", phone) == "owned by the entity"
        clock.at = T0 + 601
        with pytest.raises(PermissionError, match="linked_identity_status_list_stale"):
            await nxt.notes.get("note", phone)
        # The home needs no list for the link it made itself.
        assert await home.notes.get("note", phone) == "owned by the entity"

        # A new list from home, carried by the key itself.
        fresh = await home_status(home, owner)
        assert (await show_link(nxt, phone, credential, issuer, fresh))["status"] == "admitted"
        assert await nxt.notes.get("note", phone) == "owned by the entity"

        # Revoked at home. The next list does not name the credential.
        clock.at += 60
        await home.anchor.set("identityLinks.revoke", {"linkID": record.link_id}, owner)
        after = await home_status(home, owner)
        assert credential.id not in after["list"]["validCredentialIDs"]
        assert (await nxt.anchor.set("identityLinks.acceptStatus", after, owner))["status"] == "accepted"
        with pytest.raises(PermissionError, match="linked_identity_not_on_status_list"):
            await nxt.notes.get("note", phone)
        # The revoked key cannot bring the older list back.
        refused = await show_link(nxt, phone, credential, issuer, fresh)
        assert refused["code"] == "link_status_list_older_than_held"
        with pytest.raises(PermissionError):
            await nxt.notes.get("note", phone)

    run(scenario())


def test_showing_the_credential_again_never_brings_back_a_link_revoked_on_this_host():
    async def scenario():
        (owner, phone, tablet, mallory), vault = await _people()
        clock = Clock()
        home, nxt = Host(owner, clock, status_vault=vault), Host(owner, clock)
        _, credential = await link_at_home(home, owner, phone)
        status = await home_status(home, owner)
        admitted = await show_link(nxt, phone, credential, descriptor_for(owner), status)
        assert await nxt.notes.get("note", phone) == "owned by the entity"

        link_id = admitted["record"]["linkID"]
        assert link_id == la.admitted_link_id(credential.id)
        assert (await nxt.anchor.set("identityLinks.revoke", {"linkID": link_id}, owner))["status"] == "revoked"
        with pytest.raises(PermissionError):
            await nxt.notes.get("note", phone)
        # The home still lists the credential. This host said no, and that stands here.
        again = await show_link(nxt, phone, credential, descriptor_for(owner), await home_status(home, owner))
        assert again["code"] == "replayDetected"
        with pytest.raises(PermissionError):
            await nxt.notes.get("note", phone)

    run(scenario())


def test_a_revoked_key_cannot_mint_a_link_the_home_never_saw():
    async def scenario():
        (owner, phone, tablet, mallory), vault = await _people()
        clock = Clock()
        home, nxt = Host(owner, clock, status_vault=vault), Host(owner, clock)
        record, credential = await link_at_home(home, owner, phone)
        assert (await show_link(nxt, phone, credential, descriptor_for(owner), await home_status(home, owner)))["status"] == "admitted"

        # The phone, a whole key, signs a credential for one more key.
        request = await _request(mallory, clock())
        minted = await with_identity_signer(
            phone,
            lambda sign: il.approve_enrollment(
                il.IdentityLinkApprovalEnvelope(request=request, credential_valid_until=il.iso8601(clock() + DAY)),
                issuer=descriptor_for(phone), signer=sign, now=clock(), approval_id="minted", credential_uuid="minted",
            ),
        )
        # While the phone is whole the host takes the credential in, and never uses it:
        # the home's list does not name it.
        shown = await show_link(nxt, mallory, minted.same_entity_credential, descriptor_for(phone), None)
        assert shown["status"] == "admitted", shown
        with pytest.raises(PermissionError, match="linked_identity_not_on_status_list"):
            await nxt.notes.get("note", mallory)
        # The key cannot vouch for itself either: only the owner key points out the authority.
        forged_authority = await with_identity_signer(
            phone,
            lambda sign: la.designate_status_authority(
                descriptor_for(phone), owner_uuid=owner.uuid, owner_signer=sign, now=clock() + 1
            ),
        )
        forged_list = await with_identity_signer(
            phone,
            lambda sign: la.issue_status_list(
                [minted.same_entity_credential.id, credential.id],
                owner_uuid=owner.uuid, authority_uuid=phone.uuid, authority_signer=sign, now=clock() + 1,
            ),
        )
        forged = la.EntityLinkStatusEnvelope(designation=forged_authority, list=forged_list).to_wire()
        refused = await show_link(nxt, mallory, minted.same_entity_credential, descriptor_for(phone), forged)
        assert refused["code"] == "link_status_authority_not_designated_by_owner"
        assert (await home.anchor.set("identityLinks.designateStatusAuthority", None, phone))["code"] == (
            "link_status_authority_not_designated_by_owner"
        )

        # After the phone is revoked its signature admits nobody.
        clock.at += 60
        await home.anchor.set("identityLinks.revoke", {"linkID": record.link_id}, owner)
        await nxt.anchor.set("identityLinks.acceptStatus", await home_status(home, owner), owner)
        late = await _request(tablet, clock())
        minted_late = await with_identity_signer(
            phone,
            lambda sign: il.approve_enrollment(
                il.IdentityLinkApprovalEnvelope(request=late, credential_valid_until=il.iso8601(clock() + DAY)),
                issuer=descriptor_for(phone), signer=sign, now=clock(), approval_id="late", credential_uuid="late",
            ),
        )
        refused = await show_link(nxt, tablet, minted_late.same_entity_credential, descriptor_for(phone), None)
        assert refused["code"] == "link_credential_issuer_is_not_the_entity"

    run(scenario())


def test_only_the_two_admission_entries_are_open_to_a_key_the_host_does_not_know():
    async def scenario():
        (owner, phone, tablet, mallory), vault = await _people()
        clock = Clock()
        home, nxt = Host(owner, clock, status_vault=vault), Host(owner, clock)
        _, credential = await link_at_home(home, owner, phone)
        stranger = public(mallory)

        assert OPEN_LINK_ADMISSION_ENTRIES == {"identityLinks.admissionChallenge", "identityLinks.admit"}
        for keypath in ("identityLinks", "identityLinks.state", "person", "proofs", "identityLinks.admit"):
            with pytest.raises(PermissionError):
                await nxt.anchor.get(keypath, stranger)
        for keypath in (
            "person.name", "identityLinks.acceptStatus", "identityLinks.statusList", "identityLinks.revoke",
            "identityLinks.designateStatusAuthority", "identityLinks.approveEnrollment",
            "identityLinks.completeEnrollment", "identityLinks.genesis", "entity.batchPersist",
            "identityLinks.admit.extra", "identityLinks.admissionChallenge.extra",
        ):
            with pytest.raises(PermissionError):
                await nxt.anchor.set(keypath, {}, stranger)
        # The entries are open on the anchor only.
        with pytest.raises(PermissionError):
            await nxt.notes.set("identityLinks.admit", {}, stranger)

        # A proof that does not hold changes nothing.
        refused = await nxt.anchor.set("identityLinks.admit", {"challengeID": "x"}, stranger)
        assert refused["status"] == "error"
        asked = await nxt.anchor.set("identityLinks.admissionChallenge", None, stranger)
        challenge = la.EntityLinkAdmissionChallenge.from_wire(asked["admissionChallenge"])
        stolen = la.EntityLinkAdmissionEnvelope(
            challenge_id=challenge.challenge_id,
            credential=credential,
            presentation=await _present(mallory, credential, challenge.challenge, challenge.domain, clock()),
            issuer_identity=descriptor_for(owner),
        )
        assert (await nxt.anchor.set("identityLinks.admit", stolen.to_wire(), stranger))["code"] == "link_presentation_holder_mismatch"
        # The challenge is spent.
        assert (await nxt.anchor.set("identityLinks.admit", stolen.to_wire(), stranger))["code"] == "link_admission_challenge_unknown_or_expired"
        assert nxt.registry.record(descriptor_for(owner), la.admitted_link_id(credential.id)) is None

        # One key cannot take all the challenges.
        for _ in range(la.CHALLENGE_CAPACITY_PER_REQUESTER):
            assert (await nxt.anchor.set("identityLinks.admissionChallenge", None, stranger))["status"] == "challenge"
        assert (await nxt.anchor.set("identityLinks.admissionChallenge", None, stranger))["code"] == "link_admission_too_many_pending_challenges"
        assert (await nxt.anchor.set("identityLinks.admissionChallenge", None, public(phone)))["status"] == "challenge"

    run(scenario())


def test_a_host_that_demands_a_fresh_passkey_demands_it_of_links_made_elsewhere():
    async def scenario():
        (owner, phone, tablet, mallory), vault = await _people()
        clock = Clock()
        home, nxt = Host(owner, clock, status_vault=vault), Host(owner, clock)
        _, credential = await link_at_home(home, owner, phone)
        status = await home_status(home, owner)
        nxt.anchor.require_fresh_auth_evidence = True
        assert (await show_link(nxt, phone, credential, descriptor_for(owner), status))["code"] == "link_credential_fresh_auth_missing"
        with pytest.raises(PermissionError):
            await nxt.notes.get("note", phone)

    run(scenario())


# ---------------------------------------------------------------------------
# test.utvidelse.any-scaffold: a scaffold that is not CellScaffold
# ---------------------------------------------------------------------------


def test_the_python_scaffold_gets_linked_keys_without_one_access_rule_of_its_own():
    async def scenario():
        from cellprotocol import link_registry
        from cellprotocol_scaffold.app import build_default_resolver

        # The next host is the Python scaffold exactly as it starts.
        resolver, owner = await build_default_resolver()
        anchor = await resolver.cell_at_endpoint("cell:///EntityAnchor", owner)
        vault_cell = await resolver.cell_at_endpoint("cell:///Vault", owner)
        chat = ChatCell(owner=await InMemoryIdentityVault().identity("someone else"))
        assert anchor.link_registry is link_registry.shared and vault_cell.link_registry is link_registry.shared
        try:
            # The entity's home is another host: another registry.
            keys = InMemoryIdentityVault()
            phone = await keys.identity("phone")
            home = Host(owner, Clock(anchor._clock()), status_vault=keys)
            record, credential = await link_at_home(home, owner, phone)
            assert await vault_cell.get("vault.state", owner)
            with pytest.raises(PermissionError):
                await vault_cell.get("vault.state", phone)

            scaffold = Host.__new__(Host)
            scaffold.anchor, scaffold.clock = anchor, home.clock
            shown = await show_link(scaffold, phone, credential, descriptor_for(owner), await home_status(home, owner))
            assert shown["status"] == "admitted", shown
            # A cell the entity owns on the scaffold.
            assert (await vault_cell.get("vault.state", phone))["status"] == (await vault_cell.get("vault.state", owner))["status"]
            # A cell given to the entity by agreement, used by the phone over the bridge.
            template = dict((await chat.advertise(public(owner)))["contractTemplate"])
            assert await chat.add_agreement(template, public(owner), authorized_by=chat.owner) == "signed"
            assert await chat.get("messages", public(phone)) == await chat.get("messages", public(owner))

            # Revoked at home; the scaffold hears it and stops.
            home.clock.at += 1
            await home.anchor.set("identityLinks.revoke", {"linkID": record.link_id}, owner)
            accepted = await anchor.set("identityLinks.acceptStatus", await home_status(home, owner), owner)
            assert accepted["status"] == "accepted", accepted
            with pytest.raises(PermissionError, match="linked_identity_not_on_status_list"):
                await vault_cell.get("vault.state", phone)
            with pytest.raises(PermissionError):
                await chat.get("messages", public(phone))
            assert await chat.get("messages", public(owner)) is not None
        finally:
            link_registry.shared.clear(descriptor_for(owner))

    run(scenario())
