"""LoginCondition parity with CellBase 99d8f6a4, including the T-E2 denial path."""

import asyncio
import json
from pathlib import Path

from cellprotocol.agreement import LoginCondition, condition_from_json
from cellprotocol.general_cell import GeneralCell
from cellprotocol.identity import BridgeIdentityVault, Identity, InMemoryIdentityVault


def test_login_swift_wire():
    wire = json.loads((Path(__file__).parent / "fixtures/interop/login.json").read_text())
    login = condition_from_json(wire)
    assert isinstance(login, LoginCondition)
    assert login == LoginCondition(uuid="5A6109E2-50B6-42EF-80A3-0F3CB5E22A61")
    assert login.to_json() == wire
    assert login.policy() == LoginCondition().policy()
    for key in ("uuid", "name", "loginEndpoint", "type"):
        incomplete = dict(wire["condition"])
        incomplete.pop(key)
        assert condition_from_json({"type": "login", "condition": incomplete}) is None
    wire["condition"].update(loginEndpoint="https://example.invalid", type=7, name="Custom")
    assert condition_from_json(wire).to_json() == wire
    wire["condition"]["type"] = False
    assert condition_from_json(wire) is None


def test_login_requires_live_local_signer():
    async def run():
        target = GeneralCell()
        sender = await InMemoryIdentityVault().identity("Sender")
        login = LoginCondition()
        assert await login.is_met(target, sender)
        assert not await login.is_met(target, None)
        assert not await login.is_met(object(), sender)
        assert not await LoginCondition(login_endpoint="https://example.invalid").is_met(target, sender)
        assert not await LoginCondition(type=1).is_met(target, sender)
        descriptor = Identity.from_json(sender.to_json())
        assert not await login.is_met(target, descriptor)
        descriptor.identityVault = InMemoryIdentityVault()
        assert not await login.is_met(target, descriptor)
        sender.uuid = ""
        assert not await login.is_met(target, sender)

    asyncio.run(run())


def test_login_rechecked_on_contract_access_and_revocation():
    async def run():
        vault = InMemoryIdentityVault()
        owner = await vault.identity("Owner")
        sender = await vault.identity("Sender")
        descriptor = Identity.from_json(sender.to_json())
        cell = GeneralCell(owner)
        cell.agreement_template.add_grant("r--", "description")
        cell.agreement_template.conditions = [LoginCondition()]
        request = (await cell.advertise(sender))["contractTemplate"]
        assert await cell.add_agreement(request, descriptor, authorized_by=owner) == "rejected"
        assert await cell.add_agreement(request, sender, authorized_by=owner) == "signed"
        assert await cell.contract_allows("r--", "description", sender)
        assert not await cell.contract_allows("r--", "description", descriptor)
        cell.remove_contracts(sender.uuid)
        assert not await cell.contract_allows("r--", "description", sender)

    asyncio.run(run())


def test_login_delegated_signing_scope_is_rechecked():
    async def run():
        vault = InMemoryIdentityVault()
        owner = await vault.identity("Owner")
        sender = await vault.identity("Sender")
        cell = GeneralCell(owner)
        cell.agreement_template.add_grant("r--", "description")
        login = LoginCondition()
        cell.agreement_template.conditions = [login]

        class Signer:
            async def sign(self, identity, message):
                return await sender.sign(message)

        def allowed(challenge, identity):
            return (
                challenge["resource"] == cell.uuid
                and challenge["action"] == "checkIdentityOrigin"
                and challenge["audience"] == "GeneralCell"
            )

        delegated = Identity.from_json(sender.to_json(), vault=BridgeIdentityVault(Signer(), allowed))
        assert not await login.is_met(GeneralCell(owner), delegated)
        request = (await cell.advertise(delegated))["contractTemplate"]
        assert await cell.add_agreement(request, delegated, authorized_by=owner) == "signed"
        assert await cell.contract_allows("r--", "description", delegated)
        delegated.identityVault.signing_scope_validator = None
        assert not await cell.contract_allows("r--", "description", delegated)
        assert await cell.contract_allows("r--", "description", sender)

    asyncio.run(run())
