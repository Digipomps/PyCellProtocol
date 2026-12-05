"""Group entities as CellBase Swift defines them: the pure part.

A group entity is data. Its definition names an anchor (`entity:<slug>`), the
names of its two cells, its founders, the key its vault signs with
(custodian), the identity that owns both cells, its role catalogue and how it
words its sentences. Everything a node derives from it (the definition hash,
the genesis seal it expects, the identity contexts the host's vault must
hold) is derived from the definition alone.

This module reproduces, byte for byte and verdict for verdict, what the
`group.*` interop fixtures pin:

* text rules, display-name folding, anchors and cell names;
* the definition file: decode (strict), canonical bytes, definition hash,
  expected seal hash, identity contexts, conflicts between two definitions;
* the message table (codes, placeholders, validation, rendering);
* the approval challenge v2 and the nonce book behind it;
* the group's own proposal log;
* the node ledger: records, heads, verdicts, receipts, and preparing and
  committing an append;
* the `groupRole` Agreement condition and its fault codes;
* the contract of the group cell, the vault cell and the node directory.

The cells, the vault actor and hosting stay in Swift (parity plan step C).
The design places this beside the organization model
(`interop/organization.py`); it is its own module because it builds on that
one and is as large.

Known limits against Swift: `isAlphabetic` (the software-key note's letter
count) is approximated by L* and Nl, since Python cannot name
Other_Alphabetic. The `did:key:` and `identity.` prefixes of a role
condition are tested as Swift tests them, on Characters (grapheme clusters):
a mark, ZWJ or spacing mark right after the prefix joins its last character,
so Swift's `hasPrefix` is false and so is ours. A scalar unassigned in this
Python's Unicode tables at that place is refused as well (Swift's tables are
newer and may call it a mark), which can refuse a condition Swift accepts but
never accepts one Swift refuses. Once the prefix holds, a non-empty remainder
is at least one Character, so scalar lengths agree with `String.count`.

Swift sources (CellProtocol `Sources/CellBase/Organization/GroupEntity`):
`GroupAnchor.swift`, `GroupDefinition.swift`, `GroupMessages.swift`,
`GroupApprovalChallenge.swift`, `GroupProposalLog.swift`,
`GroupNodeLedger.swift`, `GroupRoleCondition.swift`,
`GroupEntityContract.swift`, `GroupDirectoryCell+Access.swift`.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import os
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping, Optional

from .canonical import canonical_json, canonical_payload
from .identity_link import LinkFailure, did_key, iso8601, parse_iso8601
from .models import IdentityPublicKeyDescriptor, WireDecodeError, WireModel, _s
from .localization import is_valid_label_locale, resolve_text
from .organization import (
    GROUP_ID_LENGTH,
    TEMPLATES,
    GovernancePolicy,
    OrganizationFailure,
    OrganizationGenesisSeal,
    is_valid_group_id,
    owner_group_policy,
)
from .verify import Signer, verify_signature


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ---------------------------------------------------------------------------
# Text rules (GroupNameRules)
# ---------------------------------------------------------------------------

MAXIMUM_UNICODE_AGE = (15, 0)

# Zero width non-joiner, zero width joiner, emoji variation selector.
JOINERS = frozenset({0x200C, 0x200D, 0xFE0F})

# Default_Ignorable_Code_Point as of Unicode 15.0, and U+2800.
INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x206F), (0x2800, 0x2800), (0x3164, 0x3164), (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)

REFUSED_GENERAL_CATEGORIES = ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn")

# Unicode's White_Space property. Swift `Unicode.Scalar.Properties.isWhitespace`
# and `CharacterSet.whitespacesAndNewlines` are both exactly this set; Python's
# `str.isspace` is not (it also takes U+001C..U+001F).
WHITE_SPACE = frozenset(
    [0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B),
     0x2028, 0x2029, 0x202F, 0x205F, 0x3000]
)

# What Unicode 15.1 assigned. Python 3.13 carries 15.1 tables; a scalar
# newer than 15.0 is refused, so these are refused as a 15.0 runtime does.
_ASSIGNED_IN_15_1: tuple[tuple[int, int], ...] = (
    (0x2FFC, 0x2FFF), (0x31EF, 0x31EF), (0x2EBF0, 0x2EE5D),
)


class GroupTextRulesUnavailable(RuntimeError):
    """This Python's Unicode tables cannot reproduce the 15.0 text rules."""


def _check_unicode_tables() -> tuple[tuple[int, int], ...]:
    version = unicodedata.unidata_version
    if version == "15.0.0":
        return ()
    if version == "15.1.0":
        return _ASSIGNED_IN_15_1
    raise GroupTextRulesUnavailable(
        f"Unicode {version}: the group text rules need 15.0 or 15.1 tables (Python 3.12 or 3.13)")


_NEWER_THAN_15_0 = _check_unicode_tables()


def is_white_space(char: str) -> bool:
    return ord(char) in WHITE_SPACE


def trim(text: str) -> str:
    """`trimmingCharacters(in: .whitespacesAndNewlines)`."""
    start, end = 0, len(text)
    while start < end and ord(text[start]) in WHITE_SPACE:
        start += 1
    while end > start and ord(text[end - 1]) in WHITE_SPACE:
        end -= 1
    return text[start:end]


def text_length(text: str) -> int:
    """Every limit is a number of Unicode scalars."""
    return len(text)


def _in_ranges(value: int, ranges: Iterable[tuple[int, int]]) -> bool:
    return any(low <= value <= high for low, high in ranges)


def is_unprintable(char: str) -> bool:
    value = ord(char)
    if unicodedata.category(char) in REFUSED_GENERAL_CATEGORIES:
        return True
    if _in_ranges(value, _NEWER_THAN_15_0):
        return True
    return _in_ranges(value, INVISIBLE_RANGES)


def has_unprintable(text: str) -> bool:
    """For an identifier: any scalar `is_unprintable` names."""
    return any(is_unprintable(char) for char in text)


def has_unprintable_in_display_text(text: str) -> bool:
    """For text a person reads: as `has_unprintable`, but a joiner is let
    through where it joins (not first, not after white space, not twice)."""
    previous: Optional[str] = None
    for char in text:
        if ord(char) in JOINERS:
            if previous is None or previous == char or is_white_space(previous):
                return True
        elif is_unprintable(char):
            return True
        previous = char
    return False


def _is_lower_letter_or_digit(char: str) -> bool:
    return "a" <= char <= "z" or "0" <= char <= "9"


def _is_letter(char: str) -> bool:
    return "a" <= char <= "z" or "A" <= char <= "Z"


def _is_digit(char: str) -> bool:
    return "0" <= char <= "9"


def _is_alphabetic(char: str) -> bool:
    """Approximates Unicode Alphabetic: letters (L*) and letter numbers (Nl).

    Swift's `isAlphabetic` also takes Other_Alphabetic (combining vowel signs,
    circled letters), which Python's `unicodedata` cannot name.
    """
    return unicodedata.category(char) in ("Lu", "Ll", "Lt", "Lm", "Lo", "Nl")


def fold_display_name(display_name: str) -> str:
    """`GroupNameFolding.fold`: the form two display names are compared in."""
    text = unicodedata.normalize("NFKC", display_name).lower().upper().lower()
    text = unicodedata.normalize("NFKC", text.replace("ς", "σ"))
    words: list[str] = []
    word: list[str] = []
    for char in text:
        if ord(char) in JOINERS:
            continue
        if is_white_space(char):
            if word:
                words.append("".join(word))
                word = []
        else:
            word.append(char)
    if word:
        words.append("".join(word))
    return " ".join(words)


def text_rules_table_sha256_hex() -> str:
    """`textRules.tableSHA256Hex`: one line per scalar display text may hold
    (after a letter), `<hex>;<fold hex ...>`, SHA-256 of all lines."""
    hasher = hashlib.sha256()
    lines: list[str] = []
    for value in range(0x110000):
        if 0xD800 <= value <= 0xDFFF:
            continue
        char = chr(value)
        if has_unprintable_in_display_text("a" + char):
            continue
        folded = " ".join(format(ord(c), "x") for c in fold_display_name(char))
        lines.append(f"{value:x};{folded}\n")
        if len(lines) == 4096:
            hasher.update("".join(lines).encode("utf-8"))
            lines = []
    hasher.update("".join(lines).encode("utf-8"))
    return hasher.hexdigest()


# ---------------------------------------------------------------------------
# Anchor and cell names
# ---------------------------------------------------------------------------


class GroupNameError(ValueError):
    def __init__(self, reason_code: str):
        super().__init__(reason_code)
        self.reason_code = reason_code


ANCHOR_PREFIX = "entity:"
RUNTIME_SLUG_PREFIX = "g-"
CUSTODIAN_CONTEXT_SUFFIX = ":custodian"
SLUG_LENGTHS = (3, 48)


def is_valid_slug(slug: str) -> bool:
    if not SLUG_LENGTHS[0] <= len(slug) <= SLUG_LENGTHS[1]:
        return False
    if not (_is_lower_letter_or_digit(slug[0]) and _is_lower_letter_or_digit(slug[-1])):
        return False
    return all(_is_lower_letter_or_digit(c) or c == "-" for c in slug)


@dataclass(frozen=True)
class GroupAnchor:
    id: str

    def __post_init__(self) -> None:
        if not (self.id.startswith(ANCHOR_PREFIX) and is_valid_slug(self.id[len(ANCHOR_PREFIX):])):
            raise GroupNameError("invalid_anchor")

    @classmethod
    def from_slug(cls, slug: str) -> "GroupAnchor":
        return cls(ANCHOR_PREFIX + slug)

    @staticmethod
    def is_valid(anchor_id: Any) -> bool:
        return isinstance(anchor_id, str) and anchor_id.startswith(ANCHOR_PREFIX) and is_valid_slug(anchor_id[len(ANCHOR_PREFIX):])

    @property
    def slug(self) -> str:
        return self.id[len(ANCHOR_PREFIX):]

    @property
    def is_runtime_created(self) -> bool:
        return self.slug.startswith(RUNTIME_SLUG_PREFIX)

    @property
    def owner_context(self) -> str:
        return self.id

    @property
    def custodian_context(self) -> str:
        return self.id + CUSTODIAN_CONTEXT_SUFFIX


CELL_NAME_LENGTHS = (3, 64)
DERIVED_GROUP_PREFIX = "Group-"
DERIVED_VAULT_PREFIX = "GroupVault-"
DIRECTORY_CELL_NAME = "Groups"
RESERVED_CELL_NAMES = frozenset({DIRECTORY_CELL_NAME.lower()})


def is_valid_cell_name(name: str) -> bool:
    if not CELL_NAME_LENGTHS[0] <= len(name) <= CELL_NAME_LENGTHS[1] or not _is_letter(name[0]):
        return False
    return all(_is_letter(c) or _is_digit(c) or c in "-_" for c in name)


def cell_endpoint(name: str) -> str:
    return "cell:///" + name


def _fold_cell_name(name: str) -> str:
    # Swift `lowercased()`; the names are ASCII, so this is ASCII lower case.
    return name.lower()


@dataclass(frozen=True)
class GroupNames:
    group: str
    vault: str

    def __post_init__(self) -> None:
        if not (is_valid_cell_name(self.group) and is_valid_cell_name(self.vault)):
            raise GroupNameError("invalid_cell_name")
        if _fold_cell_name(self.group) == _fold_cell_name(self.vault):
            raise GroupNameError("cell_names_collide")
        if _fold_cell_name(self.group) in RESERVED_CELL_NAMES or _fold_cell_name(self.vault) in RESERVED_CELL_NAMES:
            raise GroupNameError("reserved_cell_name")

    @classmethod
    def derived_from(cls, anchor: GroupAnchor) -> "GroupNames":
        return cls(DERIVED_GROUP_PREFIX + anchor.slug, DERIVED_VAULT_PREFIX + anchor.slug)

    @property
    def group_endpoint(self) -> str:
        return cell_endpoint(self.group)

    @property
    def vault_endpoint(self) -> str:
        return cell_endpoint(self.vault)

    @property
    def folded_names(self) -> frozenset[str]:
        return frozenset({_fold_cell_name(self.group), _fold_cell_name(self.vault)})

    def to_wire(self) -> dict[str, str]:
        return {"group": self.group, "vault": self.vault}


def names_verdict(data: bytes) -> str:
    """What `GroupNames(validatingGroup:vault:)` says about `{"group","vault"}`."""
    try:
        obj = json.loads(data)
    except ValueError:
        return "undecodable"
    if not isinstance(obj, dict) or not all(isinstance(v, str) for v in obj.values()):
        return "undecodable"
    if "group" not in obj or "vault" not in obj:
        return "undecodable"
    try:
        GroupNames(obj["group"], obj["vault"])
    except GroupNameError as error:
        return error.reason_code
    return "valid"


# ---------------------------------------------------------------------------
# Message table (GroupMessages.swift)
# ---------------------------------------------------------------------------

SURFACE_OWNER = "owner"
SURFACE_NEW_ROLE = "new-role"
# The holder's surface «Mine roller» (GroupSurface.myRoles).
SURFACE_MY_ROLES = "my-roles"


@dataclass(frozen=True)
class MessageCode:
    code: str
    neutral_english: str
    placeholders: frozenset[str] = frozenset()
    surface: Optional[str] = None

    @property
    def required_placeholders(self) -> frozenset[str]:
        if self.code in ("new-role.preview", "new-role.preview-cohort", "owner.title", "new-role.title",
                         "my-role.issuer", "my-role.issuer-revoked", "my-role.revoked-note"):
            return self.placeholders - {"group"}
        # The action class's name may be left off a proposal's rule line: the
        # proposal's title stands over it.
        if self.code in ("proposal.rule", "proposal.rule.none-approved"):
            return self.placeholders - {"rule"}
        return self.placeholders

    @property
    def unworded_falls_back_to(self) -> Optional[str]:
        """The code whose words a group's table uses for this one when it
        words that and not this (Swift `unwordedFallsBackTo`)."""
        return UNWORDED_FALLS_BACK_TO.get(self.code)

    @property
    def is_date_pattern(self) -> bool:
        return self.code in ("format.date", "format.day-month", "format.day-month-time")

    @property
    def is_separator(self) -> bool:
        return self.code in ("separator.details", "separator.names")

    @property
    def kind(self) -> str:
        return "date-pattern" if self.is_date_pattern else ("separator" if self.is_separator else "sentence")


def _m(code: str, english: str, *placeholders: str, surface: Optional[str] = None) -> MessageCode:
    return MessageCode(code, english, frozenset(placeholders), surface)


_O, _N = SURFACE_OWNER, SURFACE_NEW_ROLE

# In Swift's declaration order (`GroupMessageCode.allCases`).
MESSAGE_CODES: tuple[MessageCode, ...] = (
    _m("key.note.software", "Test key: the group key is held in software on this node."),
    _m("requires.one", "one owner"),
    _m("requires.two", "two owners"),
    _m("requires.three", "three owners"),
    _m("requires.count", "{count} owners", "count"),
    _m("requires.all", "all owners"),
    # requires.all on a proposal's rule line when the group has one owner and
    # that owner is the reader.
    _m("requires.all-only-you", "all owners, which is only you now"),
    _m("requires.unknown", "unknown"),
    _m("requires.moderator-one", "one moderator"),
    _m("requires.moderator-count", "{count} moderators", "count"),
    _m("requires.both", "{first} and {second}", "first", "second"),
    _m("requires.either", "{first}, or {second}", "first", "second"),
    _m("policy.label", "Policy v{version} · since {date}", "version", "date"),
    _m("owner.since", "owner since {date}", "date"),
    _m("role.valid-until", "valid until {date}", "date"),
    _m("role.given-by", "given by {names}", "names"),
    _m("identity.short", "identity …{suffix}", "suffix"),
    _m("holder.unknown", "unknown"),
    _m("role.status.active", "active"),
    _m("role.status.revoked", "revoked"),
    # A revoked role's status with the day it was revoked, and who approved
    # the revocation.
    _m("role.status.revoked-on", "revoked {date}", "date"),
    _m("role.revoked-by", "revoked by {names}", "names"),
    _m("roles.count.one", "1 active"),
    _m("roles.count.many", "{count} active", "count"),
    _m("roles.count.with-revoked", "{active}, {count} revoked", "active", "count"),
    _m("proposal.title.role-issue", "Give role"),
    _m("proposal.title.role-revoke", "Revoke role"),
    _m("proposal.title.policy-amend", "Change policy"),
    _m("proposal.title.policy-amend-version", "Change policy (v{version})", "version"),
    _m("proposal.title.role-catalogue", "Change role catalogue"),
    # A proposal to admit a member, and one to remove a member.
    _m("proposal.title.membership-admit", "Admit member"),
    _m("proposal.title.membership-revoke", "Remove member"),
    # A policy change that only adds owners, only removes owners, or only
    # switches the ownership agreement.
    _m("proposal.title.owner-add", "Add {names} as owner (policy v{version})", "names", "version"),
    _m("proposal.title.owner-remove", "Remove {names} as owner (policy v{version})", "names", "version"),
    _m("proposal.title.agreement", "Switch the ownership agreement to “{template}” (policy v{version})",
       "template", "version"),
    _m("proposal.expires", "Expires {date}.", "date"),
    # {rule} is the name of the proposal's action class, from the labels
    # CellBase ships; a rule id is never shown.
    _m("proposal.rule", "{rule}: needs {requires}. {approved} approved.", "rule", "requires", "approved"),
    _m("proposal.rule.none-approved", "{rule}: needs {requires}. Nobody has approved yet.", "rule", "requires"),
    _m("journal.created", "Proposal: {summary}", "summary"),
    _m("journal.approved", "Approved by {actor}: {summary}", "actor", "summary"),
    _m("journal.rejected", "Rejected by {actor}: {summary}", "actor", "summary"),
    _m("journal.expired", "Expired: {summary}", "summary"),
    _m("journal.failed", "Not signed: {summary}", "summary"),
    # One line per decision: the group's creation, and each decision the vault
    # signed with who approved it.
    _m("journal.genesis", "Group created with policy v{version} (owners {names})", "version", "names"),
    _m("journal.genesis-one-owner", "Group created with policy v{version} ({name} the only owner)", "version", "name"),
    _m("journal.role-issued", "Role “{role}” given to {holder}, approved by {names}", "role", "holder", "names"),
    _m("journal.role-revoked", "Role “{role}” revoked for {holder}, approved by {names}", "role", "holder", "names"),
    _m("journal.policy-amended", "Policy v{version}: {changes} Approved by {names}.", "version", "changes", "names"),
    _m("journal.signed", "{summary} Approved by {names}.", "summary", "names"),
    _m("recipient.not-found", "No recipient found for this reference."),
    _m("recipient.resolved", "{label} (identity …{suffix})", "label", "suffix"),
    _m("recipient.resolved-accepted", "{label} (identity …{suffix}), has accepted the invitation", "label", "suffix"),
    # A recipient whose descriptor has no display name: by their identity
    # suffix alone.
    _m("recipient.resolved-unnamed", "identity …{suffix}", "suffix"),
    _m("recipient.resolved-unnamed-accepted", "identity …{suffix}, has accepted the invitation", "suffix"),
    _m("new-role.preview", "{group} confirms that {who} is {role}, valid until {date}. The credential can be revoked.",
       "group", "who", "role", "date"),
    _m("new-role.preview-cohort",
       "{group} confirms that {who} is {role} in the cohort {cohort}, valid until {date}. The credential can be revoked.",
       "group", "who", "role", "cohort", "date"),
    _m("new-role.rule", "{rule}: needs {requires}. You approve with a passkey, and the vault signs.",
       "rule", "requires"),
    _m("format.date", "yyyy-MM-dd"),
    _m("format.day-month", "MM-dd"),
    _m("format.day-month-time", "MM-dd HH:mm"),
    _m("separator.details", " · "),
    _m("separator.names", ", "),
    _m("owner.title", "{group}", "group", surface=_O),
    _m("owner.about", "The owners of this group decide together what the group signs.", surface=_O),
    _m("owner.pending.heading", "Awaiting approval", surface=_O),
    _m("owner.pending.approve", "Approve with passkey", surface=_O),
    _m("owner.pending.reject", "Reject", surface=_O),
    _m("owner.owners.heading", "Owners", surface=_O),
    _m("owner.owners.propose", "Propose a new owner", surface=_O),
    _m("owner.agreement.heading", "Ownership agreement", surface=_O),
    _m("owner.agreement.switch", "Switch to another agreement", surface=_O),
    _m("owner.agreement.choose", "Choose a template", surface=_O),
    _m("owner.agreement.propose", "Propose change", surface=_O),
    _m("owner.agreement.note",
       "A change becomes a new policy version and must be approved under the governance rule.", surface=_O),
    _m("owner.roles.heading", "Issued roles", surface=_O),
    _m("owner.roles.revoke", "Revoke", surface=_O),
    _m("owner.roles.new", "Give role", surface=_O),
    _m("owner.journal.heading", "Journal", surface=_O),
    _m("new-role.title", "Give a role in {group}", "group", surface=_N),
    _m("new-role.recipient", "Recipient (identity)", surface=_N),
    _m("new-role.recipient.placeholder", "Identity id", surface=_N),
    _m("new-role.role", "Role", surface=_N),
    _m("new-role.role.placeholder", "Choose a role", surface=_N),
    _m("new-role.cohort", "Cohort", surface=_N),
    _m("new-role.cohort.placeholder", "Choose a cohort", surface=_N),
    _m("new-role.valid-until", "Valid until", surface=_N),
    _m("new-role.valid-until.placeholder", "yyyy-mm-dd", surface=_N),
    _m("new-role.preview.heading", "What the group signs", surface=_N),
    _m("new-role.submit", "Approve and give role", surface=_N),
    _m("new-role.cancel", "Cancel", surface=_N),
    # What a holder is told about the roles the group gave them
    # (credentials.mine, its state).
    _m("my-role.status.valid", "valid"),
    _m("my-role.issuer", "Issued by {group}, approved by {names}", "group", "names"),
    _m("my-role.issuer-revoked", "Issued by {group}, revoked by {names}", "group", "names"),
    _m("my-role.validity", "Valid until {date}", "date"),
    _m("my-role.validity-cohort", "Cohort {cohort} · valid until {date}", "cohort", "date"),
    _m("my-role.validity-revoked", "Was valid until {date}", "date"),
    _m("my-role.validity-revoked-cohort", "Cohort {cohort} · was valid until {date}", "cohort", "date"),
    _m("my-role.revoked-note",
       "{group} revoked the role “{role}” on {date}. Cells that required it no longer let you in. "
       "Ask one of the owners if this is wrong.", "group", "role", "date"),
    # The words of the holder's surface «Mine roller», each shown once.
    _m("my-roles.title", "My roles", surface=SURFACE_MY_ROLES),
    _m("my-roles.about", "Roles are proofs other cells can check. They give no access to your data.",
       surface=SURFACE_MY_ROLES),
    _m("my-roles.revoked.heading", "The role has been revoked", surface=SURFACE_MY_ROLES),
)
MESSAGE_CODE_BY_NAME = {code.code: code for code in MESSAGE_CODES}
NEW_ROLE_VALID_UNTIL_PLACEHOLDER = "new-role.valid-until.placeholder"
UNWORDED_FALLS_BACK_TO: dict[str, str] = {
    "requires.all-only-you": "requires.all",
    "proposal.rule.none-approved": "proposal.rule",
    "role.status.revoked-on": "role.status.revoked",
    "proposal.title.owner-add": "proposal.title.policy-amend-version",
    "proposal.title.owner-remove": "proposal.title.policy-amend-version",
    "proposal.title.agreement": "proposal.title.policy-amend-version",
    "journal.genesis-one-owner": "journal.genesis",
    "recipient.resolved-accepted": "recipient.resolved",
    "recipient.resolved-unnamed": "identity.short",
    "recipient.resolved-unnamed-accepted": "recipient.resolved-unnamed",
}
DATE_FORMAT = "format.date"

MAXIMUM_SENTENCE_LENGTH = 400
MAXIMUM_SEPARATOR_LENGTH = 8
MINIMUM_KEY_NOTE_LETTERS = 8


class GroupMessageTableError(ValueError):
    def __init__(self, reason_code: str, code: Optional[str] = None):
        super().__init__(reason_code if code is None else f"{reason_code}: {code}")
        self.reason_code = reason_code
        self.code = code


def _parts(pattern: str) -> list[tuple[str, str]]:
    """("text"|"placeholder"|"stray", value), as Swift `parts(of:)`."""
    parts: list[tuple[str, str]] = []
    text = ""
    index = 0
    while True:
        opens = [i for i in (pattern.find("{", index), pattern.find("}", index)) if i >= 0]
        if not opens:
            break
        brace = min(opens)
        text += pattern[index:brace]
        after = brace + 1
        if pattern[brace] == "{":
            closes = [i for i in (pattern.find("{", after), pattern.find("}", after)) if i >= 0]
            close = min(closes) if closes else -1
            if close >= 0 and pattern[close] == "}" and close > after:
                if text:
                    parts.append(("text", text))
                    text = ""
                parts.append(("placeholder", pattern[after:close]))
                index = close + 1
                continue
        if text:
            parts.append(("text", text))
            text = ""
        parts.append(("stray", pattern[brace]))
        index = after
    text += pattern[index:]
    if text:
        parts.append(("text", text))
    return parts


def _validate_sentence(sentence: str, code: MessageCode) -> None:
    def refuse(reason: str) -> GroupMessageTableError:
        return GroupMessageTableError(reason, code.code)

    if code.is_separator:
        if not sentence:
            raise refuse("empty_sentence")
        if text_length(sentence) > MAXIMUM_SEPARATOR_LENGTH:
            raise refuse("sentence_too_long")
        if has_unprintable(sentence):
            raise refuse("unprintable_character")
        if "{" in sentence or "}" in sentence:
            raise refuse("unknown_placeholder")
        return
    if not trim(sentence):
        raise refuse("empty_sentence")
    if text_length(sentence) > MAXIMUM_SENTENCE_LENGTH:
        raise refuse("sentence_too_long")
    if has_unprintable_in_display_text(sentence):
        raise refuse("unprintable_character")
    if code.is_date_pattern:
        with_time = code.code == "format.day-month-time"
        allowed = set("dMy.-/ Hm:" if with_time else "dMy.-/ ")
        needed = "dMHm" if with_time else "dM"
        if not all(c in allowed for c in sentence) or not all(c in sentence for c in needed):
            raise refuse("invalid_date_pattern")
        return
    used: set[str] = set()
    for kind, value in _parts(sentence):
        if kind == "placeholder":
            if value not in code.placeholders:
                raise refuse("unknown_placeholder")
            used.add(value)
        elif kind == "stray":
            raise refuse("unknown_placeholder")
    if not code.required_placeholders <= used:
        raise refuse("missing_placeholder")
    if code.code == "key.note.software":
        if sum(1 for c in sentence if _is_alphabetic(c)) < MINIMUM_KEY_NOTE_LETTERS:
            raise refuse("sentence_too_short")


@dataclass(frozen=True)
class GroupMessageTable:
    """Code to sentence for one group: only what it words differently."""

    sentences: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def validating(cls, sentences: Mapping[str, str]) -> "GroupMessageTable":
        checked: dict[str, str] = {}
        for key, sentence in sentences.items():
            code = MESSAGE_CODE_BY_NAME.get(key)
            if code is None:
                raise GroupMessageTableError("unknown_message_code")
            _validate_sentence(sentence, code)
            checked[key] = sentence
        return cls(checked)

    def pattern(self, code: str) -> str:
        if code in self.sentences:
            return self.sentences[code]
        if code == NEW_ROLE_VALID_UNTIL_PLACEHOLDER:
            return self.pattern(DATE_FORMAT).lower()
        wider = UNWORDED_FALLS_BACK_TO.get(code)
        if wider is not None and wider in self.sentences:
            return self.pattern(wider)
        return MESSAGE_CODE_BY_NAME[code].neutral_english

    def sentence(self, code: str, values: Optional[Mapping[str, str]] = None) -> str:
        values = values or {}
        out: list[str] = []
        for kind, value in _parts(self.pattern(code)):
            out.append(values.get(value, "") if kind == "placeholder" else value)
        return "".join(out)

    def to_wire(self) -> dict[str, str]:
        return dict(self.sentences)


NEUTRAL_ENGLISH = GroupMessageTable()


# ---------------------------------------------------------------------------
# Role catalogue
# ---------------------------------------------------------------------------

MAXIMUM_ROLES = 64
MAXIMUM_ROLE_ID_LENGTH = GROUP_ID_LENGTH
MAXIMUM_ROLE_LABEL_LENGTH = 120
# Languages one role may be labelled in.
MAXIMUM_LABELS_PER_ROLE = 16


class GroupDefinitionError(ValueError):
    """A `GroupDefinitionError`; `reason_code` is what the fixtures carry."""

    def __init__(self, reason_code: str, detail: Optional[str] = None):
        super().__init__(reason_code if detail is None else f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail


def is_valid_role_id(role_id: str) -> bool:
    """A role id is a group identifier, checked as given: nothing is trimmed."""
    return is_valid_group_id(role_id)


@dataclass(frozen=True)
class GroupRole:
    """One role a group gives. The id means nothing; the labels, one per
    language, are only for recognising it (iteration 6, localized-labels)."""

    id: str
    labels: Mapping[str, str]

    def __hash__(self) -> int:
        return hash((self.id, tuple(sorted(self.labels.items()))))

    def to_wire(self) -> dict[str, Any]:
        return {"id": self.id, "labels": dict(self.labels)}


@dataclass(frozen=True)
class GroupRoleCatalogue:
    """`{"mode":"closed","roles":[{"id":..,"labels":{..}}]}` or `{"mode":"open"}`."""

    roles: Optional[tuple[GroupRole, ...]] = None  # None is open

    @property
    def is_open(self) -> bool:
        return self.roles is None

    def allows(self, role_id: str) -> bool:
        if self.roles is None:
            return is_valid_role_id(role_id)
        return any(role.id == role_id for role in self.roles)

    def role(self, role_id: str) -> Optional[GroupRole]:
        """The role with this id, when the catalogue is closed and lists it."""
        if self.roles is None:
            return None
        return next((role for role in self.roles if role.id == role_id), None)

    def validate(self) -> None:
        """Every id well formed and used once; every role labelled at least
        once, each under a language tag and showable; no two roles shown with
        the same label in any language, compared as display names are.

        Uniqueness is checked on what `resolve_text` shows for every language
        that makes a difference (each key, its base language, and a language
        no role has), after every label has been checked. Keys are read
        sorted, as in Swift and Go."""
        if self.roles is None:
            return
        if len(self.roles) > MAXIMUM_ROLES:
            raise GroupDefinitionError("invalid_role_catalogue")
        seen: set[str] = set()
        locales: set[str] = set()
        for role in self.roles:
            if (not is_valid_role_id(role.id) or role.id in seen or not role.labels
                    or len(role.labels) > MAXIMUM_LABELS_PER_ROLE):
                raise GroupDefinitionError("invalid_role_catalogue")
            seen.add(role.id)
            for locale in sorted(role.labels):
                label = role.labels[locale]
                folded = fold_display_name(label)
                if (not is_valid_label_locale(locale) or label != trim(label) or not label
                        or text_length(label) > MAXIMUM_ROLE_LABEL_LENGTH
                        or has_unprintable_in_display_text(label) or not folded):
                    raise GroupDefinitionError("invalid_role_catalogue")
                locales.add(locale)
                base = next((piece for piece in locale.split("-") if piece), None)
                if base is not None:
                    locales.add(base)
        for requested in [None] + sorted(locales):
            shown: set[str] = set()
            for role in self.roles:
                resolved = resolve_text(role.labels, requested)
                if resolved is None:
                    raise GroupDefinitionError("invalid_role_catalogue")
                folded = fold_display_name(resolved.value)
                if folded in shown:
                    raise GroupDefinitionError("duplicate_role_label")
                shown.add(folded)

    def to_wire(self) -> dict[str, Any]:
        if self.roles is None:
            return {"mode": "open"}
        return {"mode": "closed", "roles": [role.to_wire() for role in self.roles]}

    @classmethod
    def from_wire(cls, wire: Any) -> "GroupRoleCatalogue":
        """Swift `GroupRoleCatalogue(from:)`: decodes and validates."""
        if not isinstance(wire, dict) or wire.get("mode") not in ("open", "closed"):
            raise WireDecodeError("GroupRoleCatalogue: mode")
        if wire["mode"] == "open":
            if "roles" in wire:
                raise WireDecodeError("an open catalogue lists no roles")
            catalogue = cls(None)
        else:
            catalogue = cls(_roles(wire.get("roles")))
        try:
            catalogue.validate()
        except GroupDefinitionError as error:
            raise WireDecodeError(error.reason_code) from error
        return catalogue


OPEN_CATALOGUE = GroupRoleCatalogue(None)


def _roles(value: Any) -> tuple[GroupRole, ...]:
    if not isinstance(value, list):
        raise WireDecodeError("roles: expected list")
    roles = []
    for item in value:
        labels = item.get("labels") if isinstance(item, dict) else None
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str) or not isinstance(labels, dict)
                or not all(isinstance(text, str) for text in labels.values())):
            raise WireDecodeError("role: expected id and labels")
        roles.append(GroupRole(item["id"], dict(labels)))
    return tuple(roles)


# ---------------------------------------------------------------------------
# Definition
# ---------------------------------------------------------------------------

MAXIMUM_DISPLAY_NAME_LENGTH = 120
MAXIMUM_CREDENTIAL_TYPE_LENGTH = 128
MAXIMUM_PURPOSE_PREFIX_LENGTH = 200
MAXIMUM_FOUNDERS = 64
MAXIMUM_KEY_UUID_LENGTH = 128
MAXIMUM_TIME_ZONE_ID_LENGTH = 64
PURPOSE_SCHEME = "purpose://"
DEFINITION_HASH_TAG = "haven.group.definition.v1\n"

KEY_CUSTODY = ("nonExportableRequired", "softwareTestKeyAllowed")
TRUST_PINNED = "pinned"
TRUST_NODE_LEDGER = "nodeLedger"

_FILE_KEYS = frozenset({
    "anchorID", "names", "displayName", "credentialType", "founders", "custodianKey", "cellOwnerKey",
    "ownershipTemplateID", "ownerRoleID", "sealedAt", "timeZoneID", "initialRoles", "purposePrefix",
    "keyCustody", "messages", "locale", "genesisOpenUntil",
})
_DESCRIPTOR_KEYS = frozenset({"uuid", "displayName", "publicKey", "algorithm", "curveType"})
_NAMES_KEYS = frozenset({"group", "vault"})
_CATALOGUE_KEYS = frozenset({"mode", "roles"})
_ROLE_KEYS = frozenset({"id", "labels"})
# The language CellBase's own table is written in, and what a group that names
# no language is shown in.
NEUTRAL_LOCALE = "en-US"


def parse_date(text: str) -> Optional[datetime]:
    """`ISO8601DateFormatter().date(from:)`: internet date time, no fractions."""
    return parse_iso8601(text)


_TZ_PART = re.compile(r"^[A-Za-z0-9_+\-]+$")


def _time_zone_exists(zone: str) -> bool:
    try:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    except ImportError:  # pragma: no cover - Python 3.9+
        return False
    try:
        ZoneInfo(zone)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return False
    return True


def is_time_zone_id(zone: str) -> bool:
    """`UTC`, or `Area/Location[/Location]` in ASCII letters, digits, `_+-`."""
    if zone == "UTC":
        return True
    if len(zone) > MAXIMUM_TIME_ZONE_ID_LENGTH:
        return False
    parts = zone.split("/")
    if not 2 <= len(parts) <= 3 or not parts[0] or not _is_letter(parts[0][0]):
        return False
    return all(part and _TZ_PART.match(part) and part.isascii() for part in parts)


def _is_token(text: str, maximum: int) -> bool:
    return (bool(text) and text_length(text) <= maximum and not has_unprintable(text)
            and not any(is_white_space(c) for c in text))


def _is_usable(descriptor: IdentityPublicKeyDescriptor) -> bool:
    return (bool(descriptor.uuid) and text_length(descriptor.uuid) <= MAXIMUM_KEY_UUID_LENGTH
            and not has_unprintable(descriptor.uuid) and bool(descriptor.public_key))


def _template(template_id: str):
    return next((template for template in TEMPLATES if template.template_id == template_id), None)


@dataclass(frozen=True)
class GroupIdentityContext:
    anchor: GroupAnchor
    context: str
    role: str  # cellOwner | custodian
    key: IdentityPublicKeyDescriptor


@dataclass(frozen=True)
class GroupDefinition:
    anchor: GroupAnchor
    names: GroupNames
    display_name: str
    credential_type: str
    ownership_template_id: str
    owner_role_id: str
    sealed_at: str
    time_zone_id: str
    initial_roles: GroupRoleCatalogue
    purpose_prefix: str
    founders: tuple[IdentityPublicKeyDescriptor, ...]
    custodian_key: IdentityPublicKeyDescriptor
    cell_owner_key: IdentityPublicKeyDescriptor
    key_custody: str
    messages: GroupMessageTable = NEUTRAL_ENGLISH
    locale: Optional[str] = None
    trust: str = TRUST_PINNED
    genesis_open_until: Optional[str] = None

    @property
    def display_locale(self) -> str:
        """The language labels are shown in: `locale`, or en-US."""
        return self.locale if self.locale is not None else NEUTRAL_LOCALE

    @classmethod
    def validating(
        cls,
        *,
        anchor: GroupAnchor,
        display_name: str,
        credential_type: str,
        ownership_template_id: str,
        owner_role_id: str,
        sealed_at: str,
        time_zone_id: str,
        initial_roles: GroupRoleCatalogue,
        purpose_prefix: str,
        founders: Iterable[IdentityPublicKeyDescriptor],
        custodian_key: IdentityPublicKeyDescriptor,
        cell_owner_key: IdentityPublicKeyDescriptor,
        key_custody: str,
        names: Optional[GroupNames] = None,
        messages: GroupMessageTable = NEUTRAL_ENGLISH,
        locale: Optional[str] = None,
        trust: str = TRUST_PINNED,
        genesis_open_until: Optional[str] = None,
    ) -> "GroupDefinition":
        """`GroupDefinition(validating:)`, check for check in Swift's order."""
        founders = tuple(founders)
        if (display_name != trim(display_name) or not display_name
                or text_length(display_name) > MAXIMUM_DISPLAY_NAME_LENGTH
                or has_unprintable_in_display_text(display_name) or not fold_display_name(display_name)):
            raise GroupDefinitionError("invalid_display_name")
        if not _is_token(credential_type, MAXIMUM_CREDENTIAL_TYPE_LENGTH):
            raise GroupDefinitionError("invalid_credential_type")
        if parse_date(sealed_at) is None:
            raise GroupDefinitionError("invalid_date", "sealedAt")
        if trust == TRUST_PINNED and genesis_open_until is not None and parse_date(genesis_open_until) is None:
            raise GroupDefinitionError("invalid_date", "genesisOpenUntil")
        if not is_time_zone_id(time_zone_id) or not _time_zone_exists(time_zone_id):
            raise GroupDefinitionError("invalid_time_zone")
        if (not purpose_prefix.startswith(PURPOSE_SCHEME) or text_length(purpose_prefix) <= len(PURPOSE_SCHEME)
                or not _is_token(purpose_prefix, MAXIMUM_PURPOSE_PREFIX_LENGTH)):
            raise GroupDefinitionError("invalid_purpose_prefix")
        initial_roles.validate()
        if locale is not None and not is_valid_label_locale(locale):
            raise GroupDefinitionError("invalid_locale")
        if not is_valid_group_id(owner_role_id):
            raise GroupDefinitionError("invalid_owner_role_id")
        agreement = _template(ownership_template_id)
        if agreement is None:
            raise GroupDefinitionError("unknown_ownership_template", ownership_template_id)
        if len(founders) > MAXIMUM_FOUNDERS:
            raise GroupDefinitionError("too_many_founders")
        for name, key in (("custodianKey", custodian_key), ("cellOwnerKey", cell_owner_key)):
            if not _is_usable(key):
                raise GroupDefinitionError("invalid_key_descriptor", name)
        uuids: set[str] = set()
        keys: set[bytes] = set()
        for founder in founders:
            if not _is_usable(founder):
                raise GroupDefinitionError("invalid_key_descriptor", "founders")
            if founder.uuid in uuids:
                raise GroupDefinitionError("duplicate_founder", founder.uuid)
            uuids.add(founder.uuid)
            if founder.public_key in keys:
                raise GroupDefinitionError("duplicate_founder_key", founder.uuid)
            keys.add(founder.public_key)
        if custodian_key.uuid == cell_owner_key.uuid or custodian_key.public_key == cell_owner_key.public_key:
            raise GroupDefinitionError("custodian_is_cell_owner")
        for group_key in (custodian_key, cell_owner_key):
            if group_key.uuid in uuids or group_key.public_key in keys:
                raise GroupDefinitionError("founder_is_group_identity", group_key.uuid)
        if founders:
            try:
                agreement.signing_rules(len(founders), owner_role_id)
            except OrganizationFailure as error:
                raise GroupDefinitionError("ownership_template_unmet") from error
        return cls(
            anchor=anchor, names=names or GroupNames.derived_from(anchor), display_name=display_name,
            credential_type=credential_type, ownership_template_id=ownership_template_id,
            owner_role_id=owner_role_id, sealed_at=sealed_at,
            time_zone_id=time_zone_id, initial_roles=initial_roles, purpose_prefix=purpose_prefix,
            founders=founders, custodian_key=custodian_key, cell_owner_key=cell_owner_key,
            key_custody=key_custody, messages=messages, locale=locale, trust=trust,
            genesis_open_until=genesis_open_until if trust == TRUST_PINNED else None,
        )

    def with_trust(self, trust: str, genesis_open_until: Optional[str] = None) -> "GroupDefinition":
        return GroupDefinition.validating(**{**self._draft(), "trust": trust, "genesis_open_until": genesis_open_until})

    def _draft(self) -> dict[str, Any]:
        return dict(
            anchor=self.anchor, names=self.names, display_name=self.display_name,
            credential_type=self.credential_type, ownership_template_id=self.ownership_template_id,
            owner_role_id=self.owner_role_id, sealed_at=self.sealed_at, time_zone_id=self.time_zone_id, initial_roles=self.initial_roles,
            purpose_prefix=self.purpose_prefix, founders=self.founders, custodian_key=self.custodian_key,
            cell_owner_key=self.cell_owner_key, key_custody=self.key_custody, messages=self.messages,
            locale=self.locale, trust=self.trust, genesis_open_until=self.genesis_open_until,
        )

    # -- file format --------------------------------------------------------

    @classmethod
    def decode(cls, data: bytes) -> "GroupDefinition":
        """A definition from a start-time file. Pinned."""
        return _decode_definition(data, recorded=False)

    @classmethod
    def decode_recorded(cls, data: bytes) -> "GroupDefinition":
        """A definition from a node ledger record: no genesis window."""
        return _decode_definition(data, recorded=True)

    def file_object(self) -> dict[str, Any]:
        obj: dict[str, Any] = {
            "anchorID": self.anchor.id,
            "names": self.names.to_wire(),
            "displayName": self.display_name,
            "credentialType": self.credential_type,
            "founders": [founder.to_wire() for founder in self.founders],
            "custodianKey": self.custodian_key.to_wire(),
            "cellOwnerKey": self.cell_owner_key.to_wire(),
            "ownershipTemplateID": self.ownership_template_id,
            "ownerRoleID": self.owner_role_id,
            "sealedAt": self.sealed_at,
            "timeZoneID": self.time_zone_id,
            "initialRoles": self.initial_roles.to_wire(),
            "purposePrefix": self.purpose_prefix,
            "keyCustody": self.key_custody,
            "messages": self.messages.to_wire(),
        }
        if self.locale is not None:
            obj["locale"] = self.locale
        if self.trust == TRUST_PINNED and self.genesis_open_until is not None:
            obj["genesisOpenUntil"] = self.genesis_open_until
        return obj

    def canonical_file_data(self) -> bytes:
        return canonical_json(self.file_object())

    # -- derivation ---------------------------------------------------------

    def initial_policy(self) -> GovernancePolicy:
        if not self.founders:
            raise GroupDefinitionError("no_founders")
        agreement = _template(self.ownership_template_id)
        if agreement is None:
            raise GroupDefinitionError("unknown_ownership_template", self.ownership_template_id)
        return owner_group_policy(policy_id=self.anchor.id, owners=list(self.founders), agreement=agreement,
                                  owner_role_id=self.owner_role_id, valid_from=self.sealed_at)

    def unsigned_seal(self) -> OrganizationGenesisSeal:
        return OrganizationGenesisSeal(
            anchor_id=self.anchor.id, display_name=self.display_name,
            initial_policy_hash=self.initial_policy().policy_hash(), custodian_key=self.custodian_key,
            founders=list(self.founders), sealed_at=self.sealed_at,
        )

    def expected_seal_hash(self) -> bytes:
        return self.unsigned_seal().seal_hash()

    def definition_hash_input(self) -> bytes:
        fields = {
            "anchorID": self.anchor.id,
            "names": self.names.to_wire(),
            "displayName": self.display_name,
            "credentialType": self.credential_type,
            "founders": [founder.to_wire() for founder in self.founders],
            "custodianKey": self.custodian_key.to_wire(),
            "cellOwnerKey": self.cell_owner_key.to_wire(),
            "ownershipTemplateID": self.ownership_template_id,
            "ownerRoleID": self.owner_role_id,
            "sealedAt": self.sealed_at,
            "timeZoneID": self.time_zone_id,
            "purposePrefix": self.purpose_prefix,
            "keyCustody": self.key_custody,
        }
        return DEFINITION_HASH_TAG.encode("utf-8") + canonical_json(fields)

    def definition_hash(self) -> bytes:
        return sha256(self.definition_hash_input())

    def issuer_did(self) -> str:
        """did:key of the custodian key: the group's issuer."""
        return did_key(self.custodian_key)

    def genesis_is_open(self, now: datetime) -> bool:
        if not self.founders or self.trust != TRUST_PINNED or self.genesis_open_until is None:
            return False
        until = parse_date(self.genesis_open_until)
        return until is not None and now < until

    @property
    def folded_display_name(self) -> str:
        return fold_display_name(self.display_name)

    def conflict(self, other: "GroupDefinition") -> Optional[str]:
        """What two definitions on one node may not share, or None."""
        if self.anchor == other.anchor:
            return "duplicate_anchor"
        if self.names.folded_names & other.names.folded_names:
            return "duplicate_cell_name"
        mine = [self.cell_owner_key, self.custodian_key]
        theirs = [other.cell_owner_key, other.custodian_key]
        if _share(mine, theirs):
            return "duplicate_group_key"
        if _share(mine, other.founders) or _share(theirs, self.founders):
            return "founder_is_group_identity"
        if self.folded_display_name == other.folded_display_name:
            return "display_name_taken"
        return None


def _share(a: Iterable[IdentityPublicKeyDescriptor], b: Iterable[IdentityPublicKeyDescriptor]) -> bool:
    b = list(b)
    return any(y.uuid == x.uuid or y.public_key == x.public_key for x in a for y in b)


def identity_contexts(definitions: Iterable[GroupDefinition]) -> list[GroupIdentityContext]:
    """For each definition its cell owner, then its custodian."""
    out: list[GroupIdentityContext] = []
    for definition in definitions:
        out.append(GroupIdentityContext(definition.anchor, definition.anchor.owner_context, "cellOwner",
                                        definition.cell_owner_key))
        out.append(GroupIdentityContext(definition.anchor, definition.anchor.custodian_context, "custodian",
                                        definition.custodian_key))
    return out


def first_conflict(definitions: list[GroupDefinition]) -> Optional[tuple[GroupAnchor, GroupAnchor, str]]:
    for index, definition in enumerate(definitions):
        for other in definitions[index + 1:]:
            found = definition.conflict(other)
            if found:
                return definition.anchor, other.anchor, found
    return None


def _holds_null(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, dict):
        return any(_holds_null(item) for item in value.values())
    if isinstance(value, list):
        return any(_holds_null(item) for item in value)
    return False


def _refuse_unknown_keys(value: Any, allowed: frozenset[str], path: Optional[str]) -> None:
    if not isinstance(value, dict):
        return
    for key in sorted(value):
        if key not in allowed:
            raise GroupDefinitionError("unknown_key", f"{path}.{key}" if path else key)


def _string(obj: Mapping[str, Any], key: str, optional: bool = False) -> Optional[str]:
    if key not in obj:
        if optional:
            return None
        raise GroupDefinitionError("undecodable", key)
    value = obj[key]
    if not isinstance(value, str):
        raise GroupDefinitionError("undecodable", key)
    return value


def _descriptor(value: Any, key: str) -> IdentityPublicKeyDescriptor:
    try:
        return IdentityPublicKeyDescriptor.from_wire(value)
    except WireDecodeError as error:
        raise GroupDefinitionError("undecodable", key) from error


def _decode_definition(data: bytes, recorded: bool) -> GroupDefinition:
    try:
        top = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        top = None
    if not isinstance(top, dict):
        raise GroupDefinitionError("not_an_object")
    if _holds_null(top):
        raise GroupDefinitionError("null_value")
    _refuse_unknown_keys(top, _FILE_KEYS, None)
    descriptors: list[tuple[str, Any]] = []
    if isinstance(top.get("founders"), list):
        descriptors += [("founders", item) for item in top["founders"]]
    for name in ("custodianKey", "cellOwnerKey"):
        if name in top:
            descriptors.append((name, top[name]))
    for name, value in descriptors:
        _refuse_unknown_keys(value, _DESCRIPTOR_KEYS, name)
    _refuse_unknown_keys(top.get("names"), _NAMES_KEYS, "names")
    if isinstance(top.get("initialRoles"), dict):
        catalogue = top["initialRoles"]
        _refuse_unknown_keys(catalogue, _CATALOGUE_KEYS, "initialRoles")
        roles = catalogue.get("roles")
        for role in roles if isinstance(roles, list) else []:
            _refuse_unknown_keys(role, _ROLE_KEYS, "initialRoles.roles")
    if recorded and "genesisOpenUntil" in top:
        raise GroupDefinitionError("genesis_window_not_allowed")

    # JSONDecoder of the file shape: types and required keys.
    anchor_id = _string(top, "anchorID")
    raw_names = top.get("names")
    if raw_names is not None and not (isinstance(raw_names, dict) and isinstance(raw_names.get("group"), str)
                                      and isinstance(raw_names.get("vault"), str)):
        raise GroupDefinitionError("undecodable", "names")
    display_name = _string(top, "displayName")
    credential_type = _string(top, "credentialType")
    if not isinstance(top.get("founders"), list):
        raise GroupDefinitionError("undecodable", "founders")
    founders = [_descriptor(item, "founders") for item in top["founders"]]
    custodian_key = _descriptor(top.get("custodianKey"), "custodianKey")
    cell_owner_key = _descriptor(top.get("cellOwnerKey"), "cellOwnerKey")
    ownership_template_id = _string(top, "ownershipTemplateID")
    owner_role_id = _string(top, "ownerRoleID")
    sealed_at = _string(top, "sealedAt")
    time_zone_id = _string(top, "timeZoneID")
    raw_catalogue = top.get("initialRoles")
    if not isinstance(raw_catalogue, dict) or not isinstance(raw_catalogue.get("mode"), str):
        raise GroupDefinitionError("undecodable", "initialRoles")
    raw_roles = None
    if "roles" in raw_catalogue:
        try:
            raw_roles = _roles(raw_catalogue["roles"])
        except WireDecodeError as error:
            raise GroupDefinitionError("undecodable", "initialRoles.roles") from error
    purpose_prefix = _string(top, "purposePrefix")
    key_custody = _string(top, "keyCustody")
    raw_messages = top.get("messages")
    if raw_messages is not None and not (isinstance(raw_messages, dict)
                                         and all(isinstance(v, str) for v in raw_messages.values())):
        raise GroupDefinitionError("undecodable", "messages")
    locale = _string(top, "locale", optional=True)
    genesis_open_until = _string(top, "genesisOpenUntil", optional=True)

    if not GroupAnchor.is_valid(anchor_id):
        raise GroupDefinitionError("invalid_anchor")
    anchor = GroupAnchor(anchor_id)  # type: ignore[arg-type]
    names = None
    if raw_names is not None:
        try:
            names = GroupNames(raw_names["group"], raw_names["vault"])
        except GroupNameError as error:
            raise GroupDefinitionError("invalid_names", error.reason_code) from error
    mode = raw_catalogue["mode"]
    if mode == "open" and raw_roles is None:
        catalogue = OPEN_CATALOGUE
    elif mode == "closed" and raw_roles is not None:
        catalogue = GroupRoleCatalogue(raw_roles)
    else:
        raise GroupDefinitionError("invalid_role_catalogue")
    if key_custody not in KEY_CUSTODY:
        raise GroupDefinitionError("undecodable", "keyCustody")
    try:
        messages = GroupMessageTable.validating(raw_messages or {})
    except GroupMessageTableError as error:
        raise GroupDefinitionError("invalid_messages", error.reason_code) from error
    return GroupDefinition.validating(
        anchor=anchor, names=names, display_name=display_name, credential_type=credential_type,  # type: ignore[arg-type]
        ownership_template_id=ownership_template_id, owner_role_id=owner_role_id,  # type: ignore[arg-type]
        sealed_at=sealed_at, time_zone_id=time_zone_id, locale=locale,  # type: ignore[arg-type]
        initial_roles=catalogue, purpose_prefix=purpose_prefix, founders=founders,  # type: ignore[arg-type]
        custodian_key=custodian_key, cell_owner_key=cell_owner_key, key_custody=key_custody,  # type: ignore[arg-type]
        messages=messages, trust=TRUST_NODE_LEDGER if recorded else TRUST_PINNED,
        genesis_open_until=None if recorded else genesis_open_until,
    )


def definition_verdict(data: bytes) -> str:
    """`valid`, or the reason code the definition is refused with."""
    try:
        GroupDefinition.decode(data)
    except GroupDefinitionError as error:
        return error.reason_code
    return "valid"


# ---------------------------------------------------------------------------
# Approval challenge v2 and the nonce book
# ---------------------------------------------------------------------------

APPROVAL_DOMAIN_SEPARATOR = "haven.group.approval.v2\n"
APPROVAL_MAXIMUM_AGE = 120.0
NONCE_LENGTH = 32
MAXIMUM_OUTSTANDING = 1024
MAXIMUM_OUTSTANDING_PER_APPROVER = 16
NONCE_REFUSAL_CODES = (
    "fresh_auth_nonce_missing",
    "fresh_auth_nonce_expired",
    "fresh_auth_challenge_mismatch",
    "fresh_auth_nonce_limit",
)


def approval_challenge_message(proposal_hash: bytes, decision: str, approver_uuid: str, nonce: bytes) -> bytes:
    """The domain separator, then four fields as a 4-byte big-endian length and bytes."""
    out = bytearray(APPROVAL_DOMAIN_SEPARATOR.encode("utf-8"))
    for part in (proposal_hash, decision.encode("utf-8"), approver_uuid.encode("utf-8"), nonce):
        out += (len(part) & 0xFFFFFFFF).to_bytes(4, "big")
        out += part
    return bytes(out)


def approval_challenge(proposal_hash: bytes, decision: str, approver_uuid: str, nonce: bytes) -> bytes:
    return sha256(approval_challenge_message(proposal_hash, decision, approver_uuid, nonce))


class GroupApprovalNonceRefusal(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class GroupApprovalNonce:
    nonce: bytes
    challenge: bytes
    expires_at: float


class GroupApprovalNonceBook:
    """Nonces issued and not yet used. Memory only, as Swift."""

    def __init__(self, random_bytes: Callable[[int], bytes] = os.urandom) -> None:
        self._outstanding: dict[tuple[bytes, str, str], tuple[bytes, float, float, int]] = {}
        self._issued = 0
        self._random = random_bytes

    @property
    def outstanding_count(self) -> int:
        return len(self._outstanding)

    def issue(self, proposal_hash: bytes, decision: str, approver_uuid: str, now: float) -> GroupApprovalNonce:
        self._outstanding = {k: e for k, e in self._outstanding.items() if e[1] <= now < e[2]}
        key = (proposal_hash, decision, approver_uuid)
        if key not in self._outstanding:
            own = [(k, e) for k, e in self._outstanding.items() if k[2] == approver_uuid]
            if len(own) >= MAXIMUM_OUTSTANDING_PER_APPROVER:
                oldest = min(own, key=lambda item: (item[1][1], item[1][3]))
                del self._outstanding[oldest[0]]
            if len(self._outstanding) >= MAXIMUM_OUTSTANDING:
                raise GroupApprovalNonceRefusal("fresh_auth_nonce_limit")
        self._issued += 1
        nonce = self._random(NONCE_LENGTH)
        expires_at = now + APPROVAL_MAXIMUM_AGE
        self._outstanding[key] = (nonce, now, expires_at, self._issued)
        return GroupApprovalNonce(nonce, approval_challenge(proposal_hash, decision, approver_uuid, nonce), expires_at)

    def redeem(self, challenge: bytes, proposal_hash: bytes, decision: str, approver_uuid: str, now: float) -> None:
        key = (proposal_hash, decision, approver_uuid)
        entry = self._outstanding.get(key)
        if entry is None:
            raise GroupApprovalNonceRefusal("fresh_auth_nonce_missing")
        nonce, issued_at, expires_at, _ = entry
        if not issued_at <= now < expires_at:
            del self._outstanding[key]
            raise GroupApprovalNonceRefusal("fresh_auth_nonce_expired")
        if not hmac.compare_digest(approval_challenge(proposal_hash, decision, approver_uuid, nonce), challenge):
            raise GroupApprovalNonceRefusal("fresh_auth_challenge_mismatch")
        del self._outstanding[key]


# ---------------------------------------------------------------------------
# The group's own proposal log
# ---------------------------------------------------------------------------

PROPOSAL_EVENT_HASH_TAG = "haven.group.proposal-event.v1\n"
PROPOSAL_EVENT_KINDS = frozenset({"created", "approved", "rejected", "signed", "expired", "failed", "genesis"})


@dataclass
class GroupProposalEvent(WireModel):
    sequence: int
    at: str
    kind: str
    actor_uuid: str
    detail: str
    previous_event_hash: Optional[bytes] = None
    proposal_id: Optional[str] = None

    SPECS = {
        "sequence": _s("sequence", "int"),
        "previous_event_hash": _s("previousEventHash", "bytes", optional=True),
        "at": _s("at"),
        "kind": _s("kind"),
        "proposal_id": _s("proposalID", optional=True),
        "actor_uuid": _s("actorUUID"),
        "detail": _s("detail"),
    }

    def hash_input(self) -> bytes:
        return PROPOSAL_EVENT_HASH_TAG.encode("utf-8") + self.canonical_payload()

    def event_hash(self) -> bytes:
        return sha256(self.hash_input())


class GroupProposalLogError(ValueError):
    pass


@dataclass
class GroupProposalLog:
    events: list[GroupProposalEvent] = field(default_factory=list)

    def append(self, kind: str, proposal_id: Optional[str], actor_uuid: str, detail: str, now: float) -> None:
        if kind not in PROPOSAL_EVENT_KINDS:
            raise GroupProposalLogError(f"unknownKind: {kind}")
        if not self.is_intact():
            raise GroupProposalLogError("chainBroken")
        self.events.append(GroupProposalEvent(
            sequence=len(self.events) + 1, at=iso8601(now), kind=kind, actor_uuid=actor_uuid, detail=detail,
            previous_event_hash=self.events[-1].event_hash() if self.events else None, proposal_id=proposal_id,
        ))

    def is_intact(self) -> bool:
        previous: Optional[bytes] = None
        for index, event in enumerate(self.events):
            if event.sequence != index + 1 or event.previous_event_hash != previous:
                return False
            previous = event.event_hash()
        return True


# ---------------------------------------------------------------------------
# Node ledger
# ---------------------------------------------------------------------------

LEDGER_RECORD_HASH_TAG = "haven.group.ledger-record.v1\n"
LEDGER_HEAD_SIGNING_TAG = "haven.group.ledger-head.v1\n"
LEDGER_ORIGIN_TAG = "haven.group.ledger-origin.v1\n"
LEDGER_ORIGIN_HASH = sha256(LEDGER_ORIGIN_TAG.encode("utf-8"))
LEDGER_HASH_LENGTH = 32
MAXIMUM_RESERVATION = 10 * 60
MAXIMUM_GENESIS_WINDOW = 24 * 60 * 60
REASON_LENGTHS = (8, 512)
MAXIMUM_CELL_UUID_LENGTH = 128

LEDGER_KINDS = ("declared", "reserved", "released", "cells", "active", "abandoned", "genesisOpened", "stopped",
                "resumed")
LEDGER_KINDS_WITH_HASHES = ("declared", "reserved", "cells", "active", "genesisOpened")
LEDGER_VERDICTS = ("valid", "broken_chain", "bad_signature", "sequence_regression", "unknown_node_key",
                   "malformed_record")
LEDGER_APPEND_REFUSALS = (
    "malformed_record", "anchor_abandoned", "already_declared", "definition_not_for_ledger", "duplicate_cell_name",
    "duplicate_group_key", "founder_is_group_identity", "display_name_taken", "not_reserved", "reservation_expired",
    "cells_already_recorded", "cell_uuid_taken", "definition_hash_differs", "genesis_closed", "cells_not_recorded",
    "already_active", "nothing_to_abandon", "already_stopped", "not_stopped", "time_went_back",
    "definition_unreadable",
)
RECEIPT_VERDICTS = ("valid", "mismatch", "truncated", "invalid")


class GroupLedgerRefusal(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class GroupLedgerError(ValueError):
    """notValid(verdict), refused(code), signatureRefused."""

    def __init__(self, kind: str, code: Optional[str] = None):
        super().__init__(kind if code is None else f"{kind}: {code}")
        self.kind = kind
        self.code = code


def _same_key(a: IdentityPublicKeyDescriptor, b: IdentityPublicKeyDescriptor) -> bool:
    return a.uuid == b.uuid and a.public_key == b.public_key and a.algorithm == b.algorithm and a.curve_type == b.curve_type


def _ledger_key_usable(descriptor: IdentityPublicKeyDescriptor) -> bool:
    return _is_usable(descriptor) and len(descriptor.public_key) <= 256


def _is_cell_uuid(text: str) -> bool:
    return 1 <= len(text) <= MAXIMUM_CELL_UUID_LENGTH and all(_is_letter(c) or _is_digit(c) or c == "-" for c in text)


def is_stop_reason(text: str) -> bool:
    return (text == trim(text) and REASON_LENGTHS[0] <= text_length(text) <= REASON_LENGTHS[1]
            and not has_unprintable_in_display_text(text))


@dataclass
class GroupLedgerRecord(WireModel):
    sequence: int
    previous_record_hash: bytes
    anchor: str
    kind: str
    actor: IdentityPublicKeyDescriptor
    created_at: str
    definition: Optional[bytes] = None
    definition_hash: Optional[bytes] = None
    seal_hash: Optional[bytes] = None
    group_cell_uuid: Optional[str] = None
    vault_cell_uuid: Optional[str] = None
    reason: Optional[str] = None
    expires_at: Optional[str] = None

    SPECS = {
        "sequence": _s("sequence", "int"),
        "previous_record_hash": _s("previousRecordHash", "bytes"),
        "anchor": _s("anchor"),
        "kind": _s("kind"),
        "definition": _s("definition", "bytes", optional=True),
        "definition_hash": _s("definitionHash", "bytes", optional=True),
        "seal_hash": _s("sealHash", "bytes", optional=True),
        "group_cell_uuid": _s("groupCellUUID", optional=True),
        "vault_cell_uuid": _s("vaultCellUUID", optional=True),
        "actor": _s("actor", "model", model=IdentityPublicKeyDescriptor),
        "reason": _s("reason", optional=True),
        "expires_at": _s("expiresAt", optional=True),
        "created_at": _s("createdAt"),
    }

    @classmethod
    def from_wire(cls, wire: Mapping[str, Any]) -> "GroupLedgerRecord":
        record = super().from_wire(wire)
        if record.sequence < 0 or record.kind not in LEDGER_KINDS or not GroupAnchor.is_valid(record.anchor):
            raise WireDecodeError("GroupLedgerRecord: sequence, kind or anchor")
        return record

    def hash_input(self) -> bytes:
        return LEDGER_RECORD_HASH_TAG.encode("utf-8") + self.canonical_payload()

    def record_hash(self) -> bytes:
        return sha256(self.hash_input())

    def check_shape(self) -> None:
        created = parse_date(self.created_at)
        if created is None or not _ledger_key_usable(self.actor) or len(self.previous_record_hash) != LEDGER_HASH_LENGTH:
            raise GroupLedgerRefusal("malformed_record")
        if self.kind in LEDGER_KINDS_WITH_HASHES:
            if (self.definition_hash is None or len(self.definition_hash) != LEDGER_HASH_LENGTH
                    or self.seal_hash is None or len(self.seal_hash) != LEDGER_HASH_LENGTH):
                raise GroupLedgerRefusal("malformed_record")
        elif self.definition_hash is not None or self.seal_hash is not None:
            raise GroupLedgerRefusal("malformed_record")
        has_definition = self.kind in ("declared", "reserved")
        has_cells = self.kind == "cells"
        has_reason = self.kind == "stopped"
        window = {"reserved": MAXIMUM_RESERVATION, "genesisOpened": MAXIMUM_GENESIS_WINDOW}.get(self.kind)
        if ((self.definition is not None) != has_definition
                or (self.group_cell_uuid is not None) != has_cells or (self.vault_cell_uuid is not None) != has_cells
                or (self.reason is not None) != has_reason or (self.expires_at is not None) != (window is not None)):
            raise GroupLedgerRefusal("malformed_record")
        if window is not None:
            expires = parse_date(self.expires_at or "")
            if expires is None or not expires > created or (expires - created).total_seconds() > window:
                raise GroupLedgerRefusal("malformed_record")
        if has_cells:
            group, vault = self.group_cell_uuid or "", self.vault_cell_uuid or ""
            if not (_is_cell_uuid(group) and _is_cell_uuid(vault)) or group.lower() == vault.lower():
                raise GroupLedgerRefusal("malformed_record")
        if has_reason and not is_stop_reason(self.reason or ""):
            raise GroupLedgerRefusal("malformed_record")
        if has_definition and not self.definition:
            raise GroupLedgerRefusal("malformed_record")

    @property
    def is_well_formed(self) -> bool:
        try:
            self.check_shape()
        except GroupLedgerRefusal:
            return False
        return True

    def recorded_definition(self) -> GroupDefinition:
        if self.kind not in ("declared", "reserved") or self.definition is None:
            raise GroupLedgerRefusal("malformed_record")
        return checked_definition(self.definition, self.anchor, self.definition_hash, self.seal_hash)


def checked_definition(data: bytes, anchor: str, definition_hash: Optional[bytes],
                       seal_hash: Optional[bytes]) -> GroupDefinition:
    try:
        decoded = GroupDefinition.decode_recorded(data)
        ok = (decoded.anchor.id == anchor and decoded.canonical_file_data() == data
              and decoded.definition_hash() == definition_hash and decoded.expected_seal_hash() == seal_hash)
    except (GroupDefinitionError, OrganizationFailure, ValueError):
        ok = False
    if not ok:
        raise GroupLedgerRefusal("malformed_record")
    return decoded


@dataclass
class GroupLedgerHead(WireModel):
    sequence: int
    head_hash: bytes
    node_key: IdentityPublicKeyDescriptor
    signature: bytes = b""

    SPECS = {
        "sequence": _s("sequence", "int"),
        "head_hash": _s("headHash", "bytes"),
        "node_key": _s("nodeKey", "model", model=IdentityPublicKeyDescriptor),
        "signature": _s("signature", "bytes"),
    }

    @staticmethod
    def signing_data_for(sequence: int, head_hash: bytes, node_key: IdentityPublicKeyDescriptor) -> bytes:
        unsigned = GroupLedgerHead(sequence, head_hash, node_key, b"")
        return LEDGER_HEAD_SIGNING_TAG.encode("utf-8") + canonical_payload(unsigned.to_wire(), ("signature",))

    def signing_data(self) -> bytes:
        return self.signing_data_for(self.sequence, self.head_hash, self.node_key)

    def signature_is_valid(self) -> bool:
        return verify_signature(self.signature, self.signing_data(), self.node_key)


@dataclass
class GroupLedgerGroup:
    """What the ledger says about one group, after all its records."""

    anchor: str
    declaration: Optional[dict[str, Any]] = None  # kind, definition, definitionHash, sealHash, actor, expiresAt, sequence
    cells: Optional[dict[str, Any]] = None  # groupCellUUID, vaultCellUUID, definitionHash, sealHash, sequence
    genesis_window: Optional[tuple[bytes, str]] = None  # (definitionHash, expiresAt)
    is_active: bool = False
    is_abandoned: bool = False
    stop: Optional[dict[str, Any]] = None

    @property
    def holds_names(self) -> bool:
        return self.declaration is not None

    @property
    def is_unreadable(self) -> bool:
        return self.declaration is not None and self.declaration["definition"] is None

    @property
    def creator(self) -> Optional[IdentityPublicKeyDescriptor]:
        if self.declaration is not None and self.declaration["kind"] == "reserved":
            return self.declaration["actor"]
        return None

    def window_is_open(self, now: datetime) -> bool:
        if self.genesis_window is None:
            return False
        until = parse_date(self.genesis_window[1])
        return until is not None and now < until

    def is_open_reservation(self, now: datetime) -> bool:
        if self.is_abandoned or self.cells is not None or self.declaration is None:
            return False
        if self.declaration["kind"] != "reserved" or self.declaration["expiresAt"] is None:
            return False
        until = parse_date(self.declaration["expiresAt"])
        return until is not None and now < until

    def counts_against_creator_limit(self, now: datetime) -> bool:
        if self.is_abandoned or self.declaration is None or self.declaration["kind"] != "reserved":
            return False
        return self.cells is not None or self.is_open_reservation(now)


class GroupLedgerReplay:
    """Replays records in order and says which next record is allowed."""

    def __init__(self) -> None:
        self.groups: dict[str, GroupLedgerGroup] = {}
        self.order: list[str] = []
        self.cell_uuids: set[str] = set()
        self.cell_names: dict[str, str] = {}
        self.display_names: dict[str, str] = {}
        self.group_key_uuids: dict[str, str] = {}
        self.group_keys: dict[bytes, str] = {}
        self.founder_uuids: dict[str, int] = {}
        self.founder_keys: dict[bytes, int] = {}
        self.unreadable_holders = 0
        self.latest: Optional[datetime] = None

    def copy(self) -> "GroupLedgerReplay":
        return copy.deepcopy(self)

    def _conflict(self, definition: GroupDefinition) -> Optional[str]:
        if any(name in self.cell_names for name in definition.names.folded_names):
            return "duplicate_cell_name"
        own = [definition.cell_owner_key, definition.custodian_key]
        if any(k.uuid in self.group_key_uuids or k.public_key in self.group_keys for k in own):
            return "duplicate_group_key"
        if (any(k.uuid in self.founder_uuids or k.public_key in self.founder_keys for k in own)
                or any(f.uuid in self.group_key_uuids or f.public_key in self.group_keys for f in definition.founders)):
            return "founder_is_group_identity"
        if definition.folded_display_name in self.display_names:
            return "display_name_taken"
        return None

    def _hold(self, definition: GroupDefinition) -> None:
        anchor = definition.anchor.id
        for name in definition.names.folded_names:
            self.cell_names[name] = anchor
        self.display_names[definition.folded_display_name] = anchor
        for key in (definition.cell_owner_key, definition.custodian_key):
            self.group_key_uuids[key.uuid] = anchor
            self.group_keys[key.public_key] = anchor
        for founder in definition.founders:
            self.founder_uuids[founder.uuid] = self.founder_uuids.get(founder.uuid, 0) + 1
            self.founder_keys[founder.public_key] = self.founder_keys.get(founder.public_key, 0) + 1

    def _let_go(self, definition: GroupDefinition) -> None:
        for name in definition.names.folded_names:
            self.cell_names.pop(name, None)
        self.display_names.pop(definition.folded_display_name, None)
        for key in (definition.cell_owner_key, definition.custodian_key):
            self.group_key_uuids.pop(key.uuid, None)
            self.group_keys.pop(key.public_key, None)
        for founder in definition.founders:
            for table, key in ((self.founder_uuids, founder.uuid), (self.founder_keys, founder.public_key)):
                count = table.get(key, 1)
                if count > 1:
                    table[key] = count - 1
                else:
                    table.pop(key, None)

    def apply(self, record: GroupLedgerRecord, appending: bool) -> None:
        record.check_shape()
        created = parse_date(record.created_at)
        if created is None:
            raise GroupLedgerRefusal("malformed_record")
        if self.latest is not None and created < self.latest:
            raise GroupLedgerRefusal("time_went_back")
        known = record.anchor in self.groups
        # A value, as in Swift: nothing is kept when the record is refused.
        group = copy.copy(self.groups[record.anchor]) if known else GroupLedgerGroup(record.anchor)
        if group.is_abandoned:
            raise GroupLedgerRefusal("anchor_abandoned")
        if appending and group.is_unreadable and record.kind in LEDGER_KINDS_WITH_HASHES:
            raise GroupLedgerRefusal("definition_unreadable")

        kind = record.kind
        if kind in ("declared", "reserved"):
            if record.definition is None or record.definition_hash is None or record.seal_hash is None:
                raise GroupLedgerRefusal("malformed_record")
            if group.declaration is not None or group.cells is not None:
                raise GroupLedgerRefusal("already_declared")
            try:
                definition: Optional[GroupDefinition] = checked_definition(
                    record.definition, record.anchor, record.definition_hash, record.seal_hash)
            except GroupLedgerRefusal:
                definition = None
            if definition is not None:
                if appending and self.unreadable_holders > 0:
                    raise GroupLedgerRefusal("definition_unreadable")
                conflict = self._conflict(definition)
                if conflict:
                    raise GroupLedgerRefusal(conflict)
                self._hold(definition)
            else:
                if appending:
                    raise GroupLedgerRefusal("malformed_record")
                self.unreadable_holders += 1
            group.declaration = {
                "kind": kind, "definition": definition, "definitionHash": record.definition_hash,
                "sealHash": record.seal_hash, "actor": record.actor, "expiresAt": record.expires_at,
                "sequence": record.sequence,
            }
            # A window opened for an earlier definition does not carry over,
            # and a reservation never has one.
            if kind == "reserved" or group.genesis_window is None or group.genesis_window[0] != record.definition_hash:
                group.genesis_window = None
        elif kind == "released":
            if group.declaration is None or group.declaration["kind"] != "reserved" or group.cells is not None:
                raise GroupLedgerRefusal("not_reserved")
            if group.declaration["definition"] is not None:
                self._let_go(group.declaration["definition"])
            else:
                self.unreadable_holders -= 1
            group.declaration = None
            group.genesis_window = None
        elif kind == "cells":
            if (record.group_cell_uuid is None or record.vault_cell_uuid is None or record.definition_hash is None
                    or record.seal_hash is None):
                raise GroupLedgerRefusal("malformed_record")
            if group.cells is not None:
                raise GroupLedgerRefusal("cells_already_recorded")
            if group.declaration is not None:
                declaration = group.declaration
                if declaration["definitionHash"] != record.definition_hash or declaration["sealHash"] != record.seal_hash:
                    raise GroupLedgerRefusal("definition_hash_differs")
                if declaration["kind"] == "reserved":
                    until = parse_date(declaration["expiresAt"] or "")
                    if until is None or not created < until:
                        raise GroupLedgerRefusal("reservation_expired")
                elif (group.genesis_window is None or group.genesis_window[0] != record.definition_hash
                      or not group.window_is_open(created)):
                    raise GroupLedgerRefusal("genesis_closed")
            elif group.genesis_window is not None and group.window_is_open(created):
                if group.genesis_window[0] != record.definition_hash:
                    raise GroupLedgerRefusal("definition_hash_differs")
            uuids = {record.group_cell_uuid.lower(), record.vault_cell_uuid.lower()}
            if uuids & self.cell_uuids:
                raise GroupLedgerRefusal("cell_uuid_taken")
            self.cell_uuids |= uuids
            group.cells = {
                "groupCellUUID": record.group_cell_uuid, "vaultCellUUID": record.vault_cell_uuid,
                "definitionHash": record.definition_hash, "sealHash": record.seal_hash, "sequence": record.sequence,
            }
        elif kind == "active":
            if group.cells is None:
                raise GroupLedgerRefusal("cells_not_recorded")
            if group.is_active:
                raise GroupLedgerRefusal("already_active")
            if group.cells["definitionHash"] != record.definition_hash or group.cells["sealHash"] != record.seal_hash:
                raise GroupLedgerRefusal("definition_hash_differs")
            group.is_active = True
        elif kind == "abandoned":
            if group.is_active:
                raise GroupLedgerRefusal("already_active")
            if group.declaration is None and group.cells is None:
                raise GroupLedgerRefusal("nothing_to_abandon")
            group.is_abandoned = True
            group.genesis_window = None
        elif kind == "genesisOpened":
            if record.definition_hash is None or record.expires_at is None:
                raise GroupLedgerRefusal("malformed_record")
            if group.cells is not None:
                raise GroupLedgerRefusal("cells_already_recorded")
            if group.declaration is not None:
                if group.declaration["kind"] != "declared":
                    raise GroupLedgerRefusal("already_declared")
                if (group.declaration["definitionHash"] != record.definition_hash
                        or group.declaration["sealHash"] != record.seal_hash):
                    raise GroupLedgerRefusal("definition_hash_differs")
            group.genesis_window = (record.definition_hash, record.expires_at)
        elif kind == "stopped":
            if record.reason is None:
                raise GroupLedgerRefusal("malformed_record")
            if group.stop is not None:
                raise GroupLedgerRefusal("already_stopped")
            group.stop = {"reason": record.reason, "at": record.created_at, "sequence": record.sequence}
        elif kind == "resumed":
            if group.stop is None:
                raise GroupLedgerRefusal("not_stopped")
            group.stop = None

        if not known:
            self.order.append(record.anchor)
        self.groups[record.anchor] = group
        self.latest = created


@dataclass
class GroupLedgerView:
    """A ledger that has been verified."""

    records: list[GroupLedgerRecord]
    head: GroupLedgerHead
    replay: GroupLedgerReplay

    @property
    def anchors(self) -> list[str]:
        return list(self.replay.order)

    def group(self, anchor: str) -> Optional[GroupLedgerGroup]:
        return self.replay.groups.get(anchor)

    def receipt_verdict(self, receipt: "GroupFoundingReceipt") -> str:
        if not receipt.is_issued_by(self.head.node_key) or receipt.record.sequence < 1:
            return "invalid"
        if receipt.head.sequence > self.head.sequence:
            return "truncated"
        return "valid" if self.records[receipt.record.sequence - 1] == receipt.record else "mismatch"

    def receipt(self, seal: OrganizationGenesisSeal) -> Optional["GroupFoundingReceipt"]:
        if not self.records:
            return None
        receipt = GroupFoundingReceipt(seal, self.records[-1], self.head)
        return receipt if receipt.is_issued_by(self.head.node_key) else None


def _verifying(records: list[GroupLedgerRecord], head: GroupLedgerHead, node_key: IdentityPublicKeyDescriptor,
               known_heads: Iterable[GroupLedgerHead]) -> tuple[str, Optional[GroupLedgerView]]:
    if not _ledger_key_usable(node_key) or not _same_key(head.node_key, node_key):
        return "unknown_node_key", None
    if not head.signature_is_valid():
        return "bad_signature", None
    if head.sequence != len(records):
        return "broken_chain", None
    hashes = [LEDGER_ORIGIN_HASH]
    for index, record in enumerate(records):
        if record.sequence != index + 1 or record.previous_record_hash != hashes[index]:
            return "broken_chain", None
        hashes.append(record.record_hash())
    if hashes[len(records)] != head.head_hash:
        return "broken_chain", None
    replay = GroupLedgerReplay()
    for record in records:
        try:
            replay.apply(record, appending=False)
        except GroupLedgerRefusal:
            return "malformed_record", None
    for known in known_heads:
        if not _same_key(known.node_key, node_key):
            return "unknown_node_key", None
        if not known.signature_is_valid():
            return "bad_signature", None
        if known.sequence > head.sequence:
            return "sequence_regression", None
        if hashes[known.sequence] != known.head_hash:
            return "broken_chain", None
    return "valid", GroupLedgerView(list(records), head, replay)


def verify_group_ledger(records: list[GroupLedgerRecord], head: GroupLedgerHead,
                        node_key: IdentityPublicKeyDescriptor, known_heads: Iterable[GroupLedgerHead] = ()) -> str:
    """`verifyGroupLedger`: one of `LEDGER_VERDICTS`."""
    return _verifying(records, head, node_key, known_heads)[0]


@dataclass(frozen=True)
class GroupLedgerAppend:
    record: GroupLedgerRecord
    head_hash: bytes
    node_key: IdentityPublicKeyDescriptor
    signing_data: bytes


@dataclass
class GroupLedger:
    records: list[GroupLedgerRecord]
    head: GroupLedgerHead

    @staticmethod
    def empty_signing_data(node_key: IdentityPublicKeyDescriptor) -> bytes:
        return GroupLedgerHead.signing_data_for(0, LEDGER_ORIGIN_HASH, node_key)

    @classmethod
    def empty(cls, node_key: IdentityPublicKeyDescriptor, signature: bytes) -> "GroupLedger":
        head = GroupLedgerHead(0, LEDGER_ORIGIN_HASH, node_key, signature)
        if not _ledger_key_usable(node_key) or not head.signature_is_valid():
            raise GroupLedgerError("signatureRefused")
        return cls([], head)

    def verdict(self, node_key: IdentityPublicKeyDescriptor, known_heads: Iterable[GroupLedgerHead] = ()) -> str:
        return verify_group_ledger(self.records, self.head, node_key, known_heads)

    def read(self, node_key: IdentityPublicKeyDescriptor,
             known_heads: Iterable[GroupLedgerHead] = ()) -> tuple[str, Optional[GroupLedgerView]]:
        """("valid", view) or (verdict, None)."""
        return _verifying(self.records, self.head, node_key, known_heads)

    def prepare(self, entry: tuple, actor: IdentityPublicKeyDescriptor, node_key: IdentityPublicKeyDescriptor,
                now: float, known_heads: Iterable[GroupLedgerHead] = ()) -> GroupLedgerAppend:
        """Builds the next record and checks that it may follow.

        `entry` is `(kind, ...)`: ("declared"|"reserved"|"active"|"genesisOpened", definition),
        ("cells", definition, groupCellUUID, vaultCellUUID), ("released"|"abandoned"|"resumed", anchor),
        ("stopped", anchor, reason).
        """
        verdict, view = _verifying(self.records, self.head, node_key, known_heads)
        if view is None:
            raise GroupLedgerError("notValid", verdict)
        created_at = iso8601(now)
        written = parse_date(created_at)
        assert written is not None

        def until(window: int) -> str:
            return iso8601((written + timedelta(seconds=window)).timestamp())

        def record(anchor: str, kind: str, definition: Optional[bytes] = None,
                   hashed: Optional[GroupDefinition] = None, **fields: Any) -> GroupLedgerRecord:
            return GroupLedgerRecord(
                sequence=view.head.sequence + 1, previous_record_hash=view.head.head_hash, anchor=anchor, kind=kind,
                actor=actor, created_at=created_at, definition=definition,
                definition_hash=hashed.definition_hash() if hashed else None,
                seal_hash=hashed.expected_seal_hash() if hashed else None, **fields)

        def require_declared(definition: GroupDefinition) -> None:
            if definition.trust != TRUST_NODE_LEDGER:
                return
            group = view.group(definition.anchor.id)
            if group is None or group.declaration is None:
                raise GroupLedgerRefusal("not_reserved")

        replay = view.replay.copy()
        kind = entry[0]
        try:
            if kind in ("declared", "reserved"):
                definition = entry[1]
                if definition.trust != TRUST_NODE_LEDGER:
                    raise GroupLedgerRefusal("definition_not_for_ledger")
                nxt = record(definition.anchor.id, kind, definition.canonical_file_data(), definition,
                             expires_at=until(MAXIMUM_RESERVATION) if kind == "reserved" else None)
            elif kind == "cells":
                definition, group_cell, vault_cell = entry[1], entry[2], entry[3]
                require_declared(definition)
                nxt = record(definition.anchor.id, "cells", hashed=definition, group_cell_uuid=group_cell,
                             vault_cell_uuid=vault_cell)
            elif kind == "active":
                require_declared(entry[1])
                nxt = record(entry[1].anchor.id, "active", hashed=entry[1])
            elif kind == "genesisOpened":
                require_declared(entry[1])
                nxt = record(entry[1].anchor.id, "genesisOpened", hashed=entry[1],
                             expires_at=until(MAXIMUM_GENESIS_WINDOW))
            elif kind == "stopped":
                nxt = record(_anchor_id(entry[1]), "stopped", reason=entry[2])
            elif kind in ("released", "abandoned", "resumed"):
                nxt = record(_anchor_id(entry[1]), kind)
            else:
                raise GroupLedgerRefusal("malformed_record")
            replay.apply(nxt, appending=True)
        except GroupLedgerRefusal as refusal:
            raise GroupLedgerError("refused", refusal.code) from refusal
        except (GroupDefinitionError, OrganizationFailure, ValueError) as error:
            raise GroupLedgerError("refused", "malformed_record") from error
        head_hash = nxt.record_hash()
        return GroupLedgerAppend(nxt, head_hash, view.head.node_key,
                                 GroupLedgerHead.signing_data_for(nxt.sequence, head_hash, view.head.node_key))

    def committing(self, append: GroupLedgerAppend, signature: bytes) -> "GroupLedger":
        if (append.record.sequence != self.head.sequence + 1 or append.record.previous_record_hash != self.head.head_hash
                or not _same_key(append.node_key, self.head.node_key)):
            raise GroupLedgerError("headMoved")
        head = GroupLedgerHead(append.record.sequence, append.head_hash, append.node_key, signature)
        if not head.signature_is_valid():
            raise GroupLedgerError("signatureRefused")
        return GroupLedger(self.records + [append.record], head)

    def appending(self, entry: tuple, sign: Signer, node_key: IdentityPublicKeyDescriptor, now: float,
                  actor: Optional[IdentityPublicKeyDescriptor] = None) -> "GroupLedger":
        prepared = self.prepare(entry, actor or node_key, node_key, now)
        return self.committing(prepared, sign(prepared.signing_data))


def _anchor_id(anchor: Any) -> str:
    return anchor.id if isinstance(anchor, GroupAnchor) else str(anchor)


@dataclass
class GroupFoundingReceipt(WireModel):
    seal: OrganizationGenesisSeal
    record: GroupLedgerRecord
    head: GroupLedgerHead

    SPECS = {
        "seal": _s("seal", "model", model=OrganizationGenesisSeal),
        "record": _s("record", "model", model=GroupLedgerRecord),
        "head": _s("head", "model", model=GroupLedgerHead),
    }

    def is_issued_by(self, node_key: IdentityPublicKeyDescriptor) -> bool:
        try:
            return (_same_key(self.head.node_key, node_key) and self.head.signature_is_valid()
                    and self.record.kind == "active" and self.record.is_well_formed
                    and self.record.sequence == self.head.sequence
                    and self.record.record_hash() == self.head.head_hash
                    and self.record.anchor == self.seal.anchor_id
                    and self.seal.seal_hash() == self.record.seal_hash)
        except (ValueError, WireDecodeError):
            return False


def receipt_verdict(receipt: GroupFoundingReceipt, records: list[GroupLedgerRecord], head: GroupLedgerHead,
                    node_key: IdentityPublicKeyDescriptor) -> str:
    """The verdict on a receipt. The ledger it is held against must verify."""
    verdict, view = _verifying(records, head, node_key, ())
    if view is None:
        raise GroupLedgerError("notValid", verdict)
    return view.receipt_verdict(receipt)


# ---------------------------------------------------------------------------
# The groupRole Agreement condition
# ---------------------------------------------------------------------------

GROUP_ROLE_CONDITION_TYPE = "groupRole"
ROLE_CONDITION_FAULTS = ("invalid_anchor", "issuer_not_did_key", "role_missing", "role_invalid",
                         "keypath_not_requesters", "trust_context_missing")
_DID_KEY_PREFIX = "did:key:"
_IDENTITY_PREFIX = "identity."

# Mc scalars that are neither Extend nor SpacingMark (GraphemeBreakProperty):
# they begin a new grapheme cluster, as Swift's `Character` view does.
_MC_NOT_SPACING_MARK = frozenset(
    [0x102B, 0x102C, 0x1038, 0x1062, 0x1063, 0x1064, 0x1083, 0x108F, 0x109A, 0x109B, 0x109C,
     0x11720, 0x11721, 0x1A61, 0x1A63, 0x1A64, 0xAA7B, 0xAA7D]
    + list(range(0x1067, 0x106E)) + list(range(0x1087, 0x108D))
)
# Extend, ZWJ and SpacingMark scalars outside Mn, Me and Mc.
_JOINS_OUTSIDE_MARKS = frozenset(
    [0x200C, 0x200D, 0x0E33, 0x0EB3, 0xFF9E, 0xFF9F]
    + list(range(0xE0020, 0xE0080)) + list(range(0x1F3FB, 0x1F400))
)


def _has_character_prefix(text: str, prefix: str) -> bool:
    """Swift `String.hasPrefix` for an ASCII `prefix` ending in punctuation.

    Swift compares Characters (grapheme clusters): a scalar that extends the
    cluster of the prefix's last character (Extend, ZWJ, SpacingMark) makes
    the prefix test false. A scalar unassigned in this Python's 15.x tables
    may be such a mark in Swift's newer tables (6.1 carries Unicode 16, 6.4
    Unicode 17), so it is refused too: fail closed, never open.
    """
    if not text.startswith(prefix):
        return False
    if len(text) == len(prefix):
        return True
    code = ord(text[len(prefix)])
    category = unicodedata.category(chr(code))
    if category in ("Mn", "Me", "Cn") or code in _JOINS_OUTSIDE_MARKS:
        return False
    if category == "Mc":
        return code in _MC_NOT_SPACING_MARK
    return True


@dataclass
class GroupRoleCondition(WireModel):
    uuid: str
    name: str
    organization_anchor_id: str
    issuer_did: str
    role: str
    credential_keypath: str
    trust_context_id: str
    credential_type: Optional[str] = None

    SPECS = {
        "uuid": _s("uuid"),
        "name": _s("name"),
        "organization_anchor_id": _s("organizationAnchorID"),
        "issuer_did": _s("issuerDID"),
        "role": _s("role"),
        "credential_type": _s("credentialType", optional=True),
        "credential_keypath": _s("credentialKeypath"),
        "trust_context_id": _s("trustContextID"),
    }

    @property
    def credential_path(self) -> Optional[str]:
        """The path under the requester's identity, read trimmed, or None."""
        keypath = trim(self.credential_keypath)
        if not _has_character_prefix(keypath, _IDENTITY_PREFIX) or len(keypath) <= len(_IDENTITY_PREFIX):
            return None
        return keypath[len(_IDENTITY_PREFIX):]

    @property
    def fault(self) -> Optional[str]:
        if not GroupAnchor.is_valid(self.organization_anchor_id):
            return "invalid_anchor"
        if (not _has_character_prefix(self.issuer_did, _DID_KEY_PREFIX)
                or len(self.issuer_did) <= len(_DID_KEY_PREFIX)):
            return "issuer_not_did_key"
        if not self.role:
            return "role_missing"
        # The id as given, not trimmed: a role is a group identifier.
        if not is_valid_group_id(self.role):
            return "role_invalid"
        if self.credential_path is None:
            return "keypath_not_requesters"
        if not trim(self.trust_context_id):
            return "trust_context_missing"
        return None

    def requirement(self) -> Optional[dict[str, Any]]:
        """anchor, issuerDID, role and credentialType (trimmed, None when empty), or None on a fault."""
        if self.fault is not None:
            return None
        credential_type = trim(self.credential_type) if self.credential_type is not None else None
        return {"anchor": self.organization_anchor_id, "issuerDID": self.issuer_did, "role": self.role,
                "credentialType": credential_type or None}


class AgreementUndecodable(ValueError):
    pass


def _identity(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or not isinstance(value.get("uuid"), str):
        raise AgreementUndecodable("identity")
    return value


def decode_group_role_template(data: bytes) -> tuple[dict[str, Any], list[GroupRoleCondition]]:
    """An Agreement template whose conditions are all `groupRole`.

    Returns the template's other fields and its conditions; raises
    `AgreementUndecodable` where Swift's `Agreement` does not decode or a
    condition is not `groupRole`. Owner, signatories and grants are carried
    as JSON: this port does not model `Identity`.
    """
    try:
        obj = json.loads(data)
    except ValueError as error:
        raise AgreementUndecodable("json") from error
    if not isinstance(obj, dict) or not isinstance(obj.get("name"), str):
        raise AgreementUndecodable("name")
    rest: dict[str, Any] = {"name": obj["name"], "owner": _identity(obj.get("owner"))}
    if "uuid" in obj and obj["uuid"] is not None:
        if not isinstance(obj["uuid"], str):
            raise AgreementUndecodable("uuid")
        rest["uuid"] = obj["uuid"]
    if isinstance(obj.get("state"), str):
        rest["state"] = obj["state"]
    if "signatories" in obj:
        if not isinstance(obj["signatories"], list):
            raise AgreementUndecodable("signatories")
        rest["signatories"] = [_identity(item) for item in obj["signatories"]]
    if "grants" in obj:
        grants = obj["grants"]
        if not isinstance(grants, list) or not all(
                isinstance(g, dict) and isinstance(g.get("keypath"), str) and isinstance(g.get("permission"), dict)
                for g in grants):
            raise AgreementUndecodable("grants")
        rest["grants"] = grants
    if "duration" in obj and obj["duration"] is not None:
        if isinstance(obj["duration"], bool) or not isinstance(obj["duration"], int):
            raise AgreementUndecodable("duration")
        rest["duration"] = obj["duration"]
    for key in ("timestamp", "authorizationPolicyBinding"):
        if obj.get(key) is not None:
            rest[key] = obj[key]
    conditions: list[GroupRoleCondition] = []
    raw_conditions = obj.get("conditions", [])
    if not isinstance(raw_conditions, list):
        raise AgreementUndecodable("conditions")
    for item in raw_conditions:
        if not isinstance(item, dict) or item.get("type") != GROUP_ROLE_CONDITION_TYPE:
            raise AgreementUndecodable("condition type")
        try:
            conditions.append(GroupRoleCondition.from_wire(item.get("condition")))
        except WireDecodeError as error:
            raise AgreementUndecodable("condition") from error
    return rest, conditions


def encode_group_role_template(rest: Mapping[str, Any], conditions: list[GroupRoleCondition]) -> bytes:
    """The template encoded again, sorted keys (`JSONSerialization`)."""
    obj = dict(rest)
    obj["conditions"] = [{"type": GROUP_ROLE_CONDITION_TYPE, "condition": c.to_wire()} for c in conditions]
    return canonical_json(obj)


def group_role_template_verdict(data: bytes) -> str:
    """`undecodable`, the first condition's fault code, or `valid`."""
    try:
        _, conditions = decode_group_role_template(data)
    except AgreementUndecodable:
        return "undecodable"
    if not conditions:
        return "undecodable"
    return next((c.fault for c in conditions if c.fault), "valid")


# ---------------------------------------------------------------------------
# Contract of the group cell, the vault cell and the node directory
# ---------------------------------------------------------------------------

GROUP_CELL_LABEL = "group"
GROUP_OPEN_KEYS = ("admission.admitted", "identity.describe", "credentials.mine", "status.list")
GROUP_READ_KEYS = ("state", "log", "genesis.seal")
GROUP_WRITE_KEYS = (
    "genesis.create", "proposal.create", "proposal.challenge", "proposal.approve", "proposal.reject",
    "owner.propose", "agreement.propose", "agreement.template.set", "role.revoke", "role.new",
    "newRole.recipient.set", "newRole.validUntil.set", "newRole.role.set", "newRole.cohort.set",
    "newRole.submit", "newRole.cancel", "catalogue.propose",
)
GROUP_PURPOSE_NAMES = ("owns-cells", "vault", "genesis", "owners", "roles", "revoke", "approve", "owner-surface",
                       "ownership-agreement", "owner-onboarding")
UNKNOWN_PURPOSE = "purpose://prompt.unknown"

VAULT_CELL_LABEL = "vault"
VAULT_OWNER_ONLY_READS = ("state", "ledger")
VAULT_OWNER_ONLY_MUTATIONS = ("genesis", "propose", "sign")
VAULT_OPERATOR_ADMISSION = "admission.operator"
VAULT_OPERATOR_KEYS = ("operate.state", "operate.stop", "operate.resume")

GROUP_REFUSAL_CODES = (
    "deployment_missing", "cell_owner_unavailable", "cell_owner_not_expected", "custodian_unavailable",
    "custodian_key_not_expected", "software_key_not_allowed", "snapshot_missing", "snapshot_undecodable",
    "snapshot_schema_unsupported", "seal_not_expected", "credential_type_not_expected", "policy_chain_invalid",
    "journal_invalid", "status_list_invalid", "credentials_invalid", "custodian_key_mismatch", "restore_failed",
    "cell_storage_missing", "cell_storage_unavailable", "cell_restore_rejected", "log_undecodable",
    "vault_behind_group_log", "vault_unreachable", "group_binding_mismatch", "not_registered",
    "definition_conflict", "vault_binding_mismatch", "storage_missing", "ledger_unavailable", "ledger_invalid",
    "key_store_not_durable", "creation_closed", "creation_limit", "display_name_taken",
    "owner_descriptor_label_differs", "host_already_attached", "catalogue_invalid",
)


def accepted_purposes(prefix: str) -> set[str]:
    return {prefix + name for name in GROUP_PURPOSE_NAMES}


DIRECTORY_LABEL = "groups"
DIRECTORY_OPEN_KEYS = ("admission.admitted", "identity.describe")
DIRECTORY_READ_KEYS = ("groups.mine", "groups.policy", "groups.head")
DIRECTORY_WRITE_KEYS = ("groups.verify",)
DIRECTORY_CREATION_KEYS = ("create.prepare", "create.confirm", "create.cancel")
DIRECTORY_NODE_OWNER_READS = ("operate.state",)
DIRECTORY_NODE_OWNER_WRITES = ("declare.prepare", "declare.confirm", "genesis.open", "operate.stop",
                               "operate.resume", "trust.list")
DIRECTORY_NODE_OWNER_MUTATION_ACCESS = "-w-s"
DIRECTORY_ADMISSION_KEYPATH = "target.admission.admitted"
CREATION_POLICIES = ("closed", "nodeOwnerApproval", "credential")


def directory_admission_policy(creation: str) -> str:
    return "automaticWhenConditionsMet" if creation == "closed" else "ownerApprovalRequired"


def directory_template_grants(creation: str) -> list[tuple[str, str]]:
    """(keypath, permission): the read keys, `groups.verify`, and `create.*` while creation is open."""
    grants = [(key, "r---") for key in DIRECTORY_READ_KEYS]
    writes = list(DIRECTORY_WRITE_KEYS) + ([] if creation == "closed" else list(DIRECTORY_CREATION_KEYS))
    return grants + [(key, "-w--") for key in writes]


def directory_contract() -> dict[str, Any]:
    def row(method: str, permission: str, access: str) -> dict[str, str]:
        return {"method": method, "permission": permission, "access": access}

    keys: dict[str, Any] = {}
    for key in DIRECTORY_OPEN_KEYS:
        keys[key] = row("get", "r---", "open")
    for key in DIRECTORY_READ_KEYS:
        keys[key] = row("get", "r---", "agreement")
    for key in DIRECTORY_WRITE_KEYS:
        keys[key] = row("set", "-w--", "agreement")
    for key in DIRECTORY_CREATION_KEYS:
        keys[key] = row("set", "-w--", "agreementWhileCreationOpen")
    for key in DIRECTORY_NODE_OWNER_READS:
        keys[key] = row("get", "r---", "nodeOwner")
    for key in DIRECTORY_NODE_OWNER_WRITES:
        keys[key] = row("set", DIRECTORY_NODE_OWNER_MUTATION_ACCESS, "nodeOwner")
    return {
        "label": DIRECTORY_LABEL,
        "cellName": DIRECTORY_CELL_NAME,
        "keys": keys,
        "admissionCondition": {"type": "lookup", "keypath": DIRECTORY_ADMISSION_KEYPATH, "expectedValue": True},
        "admission": {
            name: {"policy": directory_admission_policy(name),
                   "grants": sorted(f"{k}:{p}" for k, p in directory_template_grants(name))}
            for name in CREATION_POLICIES
        },
    }


def ledger_contract() -> dict[str, Any]:
    return {
        "recordHashTag": LEDGER_RECORD_HASH_TAG,
        "headSigningTag": LEDGER_HEAD_SIGNING_TAG,
        "originTag": LEDGER_ORIGIN_TAG,
        "originHashBase64": base64.b64encode(LEDGER_ORIGIN_HASH).decode("ascii"),
        "kinds": list(LEDGER_KINDS),
        "kindsWithHashes": list(LEDGER_KINDS_WITH_HASHES),
        "verdicts": list(LEDGER_VERDICTS),
        "appendRefusals": list(LEDGER_APPEND_REFUSALS),
        "receiptVerdicts": list(RECEIPT_VERDICTS),
        "maximumReservationSeconds": MAXIMUM_RESERVATION,
        "maximumGenesisWindowSeconds": MAXIMUM_GENESIS_WINDOW,
        "reasonLength": list(REASON_LENGTHS),
        "maximumCellUUIDLength": MAXIMUM_CELL_UUID_LENGTH,
    }


def group_contract(table_sha256_hex: Optional[str] = None) -> dict[str, Any]:
    """What `group.contract` holds, from this module's constants.

    The text-rules table digest walks every scalar; pass a value already
    computed to skip that walk.
    """
    message_codes: dict[str, Any] = {}
    for code in MESSAGE_CODES:
        entry: dict[str, Any] = {
            "placeholders": sorted(code.placeholders),
            "requiredPlaceholders": sorted(code.required_placeholders),
            "kind": code.kind,
            "neutralEnglish": code.neutral_english,
        }
        if code.surface:
            entry["surface"] = code.surface
        if code.code == NEW_ROLE_VALID_UNTIL_PLACEHOLDER:
            entry["unwordedIsLowercased"] = DATE_FORMAT
        if code.unworded_falls_back_to is not None:
            entry["unwordedFallsBackTo"] = code.unworded_falls_back_to
        message_codes[code.code] = entry
    return {
        "group": {
            "label": GROUP_CELL_LABEL,
            "open": list(GROUP_OPEN_KEYS),
            "read": list(GROUP_READ_KEYS),
            "write": list(GROUP_WRITE_KEYS),
            "readPermission": "r---",
            "writePermission": "-w--",
            "purposeNames": list(GROUP_PURPOSE_NAMES),
            "unknownPurpose": UNKNOWN_PURPOSE,
        },
        "vault": {
            "label": VAULT_CELL_LABEL,
            "ownerOnlyReads": sorted(VAULT_OWNER_ONLY_READS),
            "ownerOnlyMutations": sorted(VAULT_OWNER_ONLY_MUTATIONS),
            "operatorAdmission": VAULT_OPERATOR_ADMISSION,
            "operator": list(VAULT_OPERATOR_KEYS),
        },
        "refusalCodes": list(GROUP_REFUSAL_CODES),
        "nonceRefusalCodes": list(NONCE_REFUSAL_CODES),
        "approval": {
            "domainSeparator": APPROVAL_DOMAIN_SEPARATOR,
            "maximumAgeSeconds": int(APPROVAL_MAXIMUM_AGE),
            "nonceLength": NONCE_LENGTH,
            "maximumOutstanding": MAXIMUM_OUTSTANDING,
            "maximumOutstandingPerApprover": MAXIMUM_OUTSTANDING_PER_APPROVER,
        },
        "messageCodes": message_codes,
        "textRules": {
            "lengthUnit": "unicode-scalar",
            "maximumUnicodeAge": f"{MAXIMUM_UNICODE_AGE[0]}.{MAXIMUM_UNICODE_AGE[1]}",
            "refusedGeneralCategories": list(REFUSED_GENERAL_CATEGORIES),
            "invisibleRangesHex": [[format(low, "x"), format(high, "x")] for low, high in INVISIBLE_RANGES],
            "joinersHex": [format(value, "x") for value in sorted(JOINERS)],
            "tableSHA256Hex": table_sha256_hex if table_sha256_hex is not None else text_rules_table_sha256_hex(),
            "limits": {
                "displayName": MAXIMUM_DISPLAY_NAME_LENGTH,
                "credentialType": MAXIMUM_CREDENTIAL_TYPE_LENGTH,
                "purposePrefix": MAXIMUM_PURPOSE_PREFIX_LENGTH,
                "keyUUID": MAXIMUM_KEY_UUID_LENGTH,
                "timeZoneID": MAXIMUM_TIME_ZONE_ID_LENGTH,
                "founders": MAXIMUM_FOUNDERS,
                "roles": MAXIMUM_ROLES,
                "roleID": MAXIMUM_ROLE_ID_LENGTH,
                "roleLabel": MAXIMUM_ROLE_LABEL_LENGTH,
                "sentence": MAXIMUM_SENTENCE_LENGTH,
                "separator": MAXIMUM_SEPARATOR_LENGTH,
                "keyNoteLetters": MINIMUM_KEY_NOTE_LETTERS,
            },
        },
        "proposalEventKinds": sorted(PROPOSAL_EVENT_KINDS),
        "ledger": ledger_contract(),
        "directory": directory_contract(),
    }


# ---------------------------------------------------------------------------
# The membership cell (iteration 6, access-in-agreement; GroupMembershipContract)
# ---------------------------------------------------------------------------
#
# Moderators admit and remove members through a cell of their own, with its
# own Agreement template, and a holder reads its own roles there (label
# myRole, key state: «Mine roller»). The template's one condition
# (admission.agreement): a moderator, or a holder of a credential the group
# issued to the requester's key. Every moderator key asks admission.admitted
# again: a member of the policy in force holding a role a rule naming
# membership.admit or membership.revoke requires, matched on uuid, key,
# algorithm and curve, in a policy that names its member role
# (`GovernancePolicy.membership_cell_member`). The group cell is still for
# owners only (`GovernancePolicy.owner_member`); its contract is unchanged.

MEMBERSHIP_CELL_LABEL = "membership"
# The label «Mine roller» reads the membership cell by: myRole.state.roles.
MEMBERSHIP_HOLDER_LABEL = "myRole"
# Asked again by every moderator key at every call.
MEMBERSHIP_ADMISSION_KEY = "admission.admitted"
# The template's condition: a moderator, or a holder of a credential the
# group issued to the requester's key.
MEMBERSHIP_AGREEMENT_KEY = "admission.agreement"
MEMBERSHIP_OPEN_KEYS = (MEMBERSHIP_ADMISSION_KEY, MEMBERSHIP_AGREEMENT_KEY)
MEMBERSHIP_READ_KEYS = ("proposals.mine", "state")
MEMBERSHIP_WRITE_KEYS = ("admit.propose", "revoke.propose", "proposal.challenge", "proposal.approve",
                         "proposal.reject")
MEMBERSHIP_PURPOSE_NAMES = ("access-in-agreement",)
MEMBERSHIP_CELL_NAME_SUFFIX = "-membership"
ADMISSION_CONDITION_KEYPATH = "target.admission.admitted"
MEMBERSHIP_CONDITION_KEYPATH = "target." + MEMBERSHIP_AGREEMENT_KEY


def membership_contract() -> dict[str, Any]:
    """The `membership` and `group` parts of `group.membership-contract`."""
    from .organization import MEMBERSHIP_CELL_ACTION_CLASSES

    condition = [{"keypath": ADMISSION_CONDITION_KEYPATH, "expectedValue": True}]
    membership_condition = [{"keypath": MEMBERSHIP_CONDITION_KEYPATH, "expectedValue": True}]
    return {
        "membership": {
            "label": MEMBERSHIP_CELL_LABEL,
            "holderLabel": MEMBERSHIP_HOLDER_LABEL,
            "moderatorCheck": MEMBERSHIP_ADMISSION_KEY,
            "open": list(MEMBERSHIP_OPEN_KEYS),
            "read": list(MEMBERSHIP_READ_KEYS),
            "write": list(MEMBERSHIP_WRITE_KEYS),
            "readPermission": "r---",
            "writePermission": "-w--",
            "purposeNames": list(MEMBERSHIP_PURPOSE_NAMES),
            "actionClasses": list(MEMBERSHIP_CELL_ACTION_CLASSES),
            "cellNameSuffix": MEMBERSHIP_CELL_NAME_SUFFIX,
            "template": {"admission": "automaticWhenConditionsMet", "conditions": membership_condition},
        },
        "group": {"label": GROUP_CELL_LABEL, "conditions": condition},
    }


def membership_cell_admits(policy: GovernancePolicy, presented: IdentityPublicKeyDescriptor) -> bool:
    """admission.admitted: the moderator check every moderator key asks."""
    return policy.membership_cell_member(presented) is not None


def issued_subject_ids(credentials: Iterable[Mapping[str, Any]]) -> list[str]:
    """The `credentialSubject.id` of each credential, where it is a string
    (Swift `GroupMembershipContract.issuedSubjectIDs`)."""
    out: list[str] = []
    for credential in credentials:
        subject = credential.get("credentialSubject") if isinstance(credential, Mapping) else None
        value = subject.get("id") if isinstance(subject, Mapping) else None
        if isinstance(value, str):
            out.append(value)
    return out


def membership_holder(presented: IdentityPublicKeyDescriptor, issued_subjects: Iterable[str]) -> bool:
    """The holder check `state` and the template's condition ask (Swift
    `GroupMembershipContract.isHolder`): the did:key of the presented key is
    the subject of a credential the group issued, revoked or not. The key
    decides; the uuid and the label take no part. False for a key that has
    no did:key."""
    try:
        did = did_key(presented)
    except (LinkFailure, ValueError, TypeError):
        return False
    return did in set(issued_subjects)


def membership_agreement_admits(policy: GovernancePolicy, issued_subjects: Iterable[str],
                                presented: IdentityPublicKeyDescriptor) -> bool:
    """admission.agreement, the membership cell template's one condition, in
    a ready group: a moderator or a holder (Swift
    `GroupMembershipContract.agreementAdmits`)."""
    return membership_cell_admits(policy, presented) or membership_holder(presented, issued_subjects)


def group_cell_admits(policy: GovernancePolicy, presented: IdentityPublicKeyDescriptor) -> bool:
    """The group cell's condition in a ready group: a member holding the owner role."""
    return policy.owner_member(presented) is not None


__all__ = [name for name in dir() if not name.startswith("_")]
