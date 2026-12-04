"""Labels a group shows, and the text of a signed summary, as CellBase does it.

Iteration 6, localized-labels (CellBase `GroupLabels.swift`).

What a person sees for a role, an action class, an ownership agreement
template or a signed summary is a label, looked up by an id or a code. Role
labels are in the group's role catalogue, which the owners govern. Action,
template and summary labels ship with CellBase as data:
`data/group-labels.v1.json` here, byte for byte the same file as
`fixtures/interop/v1/group-labels.v1.json` (a test holds them equal). None of
them comes from the group's message table, which the node operator writes.

A label is looked up as `resolve_text` does it: the language asked for, its
base language, then the fallback order. A label shown from another language
than the one asked for is reported as a gap. When no language has one, a
neutral placeholder with a short fingerprint of the id is shown and reported;
an id is never shown as a name. A label never decides anything.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from .group import GroupRoleCatalogue, parse_date
from .localization import is_valid_label_locale, normalized_locale, resolve_text
from .identity_link import did_key
from .organization import GovernancePolicy, OrganizationSummary

SCHEMA = "haven.localization-catalog.v1"
NAMESPACE = "haven.group-labels"
NEUTRAL_LOCALE = "en-US"
SHIPPED_PATH = Path(__file__).parent / "data" / "group-labels.v1.json"

GAP_KINDS = ("role", "action", "template", "admission", "message")


@dataclass(frozen=True)
class GroupLabelGap:
    """A label shown from another language than the one asked for, or not at
    all (`shown_locale` None: a placeholder was shown)."""

    kind: str
    id: str
    locale: str
    shown_locale: Optional[str]

    def to_wire(self) -> dict[str, Any]:
        return {"kind": self.kind, "id": self.id, "locale": self.locale, "shownLocale": self.shown_locale}


@dataclass(frozen=True)
class GroupLabel:
    text: str
    gap: Optional[GroupLabelGap]


@dataclass(frozen=True)
class GroupSummaryCredential:
    """What one revoked credential was, for a revocation summary."""

    role_id: str
    holder: str


@dataclass
class GroupSummaryContext:
    """What a summary is shown with. None of it is signed or decides anything."""

    locale: str
    catalogue: GroupRoleCatalogue
    policy: Optional[GovernancePolicy] = None
    next_policy: Optional[GovernancePolicy] = None
    names: Mapping[str, str] = field(default_factory=dict)
    credentials: Mapping[str, GroupSummaryCredential] = field(default_factory=dict)
    time_zone_id: str = "UTC"
    # For a catalogue proposal: the catalogue in force, so that a role that
    # keeps its id and changes its label is said to change.
    previous_catalogue: Optional[GroupRoleCatalogue] = None
    # When it is shown (ISO 8601), so that a date that is today is said as
    # today. None: every date is said as a date.
    now: Optional[str] = None
    # For a line in the group's journal rather than for an approver: names
    # without their identity suffix, no dates on what an amendment grants,
    # and no line saying which version becomes which.
    journal: bool = False


@dataclass(frozen=True)
class GroupSummaryText:
    code: Optional[str]
    text: str
    fingerprint: str
    display: str
    gaps: list[GroupLabelGap]

    def to_wire(self) -> dict[str, Any]:
        return {"code": self.code, "text": self.text, "display": self.display, "fingerprint": self.fingerprint,
                "gaps": [gap.to_wire() for gap in self.gaps]}


def identity_suffix(id: str) -> str:
    """The suffix an identity is shown by: the last four characters of `id`,
    which is its did:key wherever the group has its key."""
    return id[-4:]


def identity_keys(policies) -> dict[str, str]:
    """uuid to did:key for every member of `policies` (Swift
    `GroupLabels.identityKeys`): a summary that names people by uuid shows
    them by the suffix of their key, as a role summary that names them by DID
    does."""
    keys: dict[str, str] = {}
    for policy in policies:
        if policy is None:
            continue
        for member in policy.members:
            if member.identity.uuid in keys:
                continue
            try:
                keys[member.identity.uuid] = did_key(member.identity)
            except Exception:
                continue
    return keys


def fingerprint(text: str) -> str:
    """The first three bytes of SHA-256 of `text`, in hex, as `7f3a·c2`."""
    digest = hashlib.sha256(text.encode("utf-8")).digest()[:3].hex()
    return digest[:4] + "·" + digest[4:]


def fill(pattern: str, values: Mapping[str, str]) -> str:
    """Each `{name}` with a value replaced once; a value is never read as a pattern."""
    out: list[str] = []
    rest = pattern
    while True:
        opened = rest.find("{")
        if opened < 0:
            break
        out.append(rest[:opened])
        closed = rest.find("}", opened + 1)
        if closed < 0:
            out.append(rest[opened:])
            return "".join(out)
        name = rest[opened + 1:closed]
        out.append(values[name] if name in values else rest[opened:closed + 1])
        rest = rest[closed + 1:]
    out.append(rest)
    return "".join(out)


_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December")


def format_date(moment, pattern: str) -> str:
    """`DateFormatter` with `en_US_POSIX` for the fields a date pattern may
    hold (d, M, y, H, m); any other character is kept as it is."""
    out: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        run = 1
        while index + run < len(pattern) and pattern[index + run] == char:
            run += 1
        index += run
        if char == "d":
            out.append(str(moment.day).zfill(run))
        elif char == "M":
            if run <= 2:
                out.append(str(moment.month).zfill(run))
            elif run == 3:
                out.append(_MONTHS[moment.month - 1][:3])
            elif run == 4:
                out.append(_MONTHS[moment.month - 1])
            else:
                out.append(_MONTHS[moment.month - 1][0])
        elif char == "y":
            out.append(str(moment.year % 100).zfill(2) if run == 2 else str(moment.year).zfill(run))
        elif char == "H":
            out.append(str(moment.hour).zfill(run))
        elif char == "m":
            out.append(str(moment.minute).zfill(run))
        else:
            out.append(char * run)
    return "".join(out)


def _zone(time_zone_id: str):
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(time_zone_id)
    except Exception:  # unknown zone: GMT, as `TimeZone(secondsFromGMT: 0)`
        return timezone.utc


class GroupLabels:
    """The labels CellBase ships, with the lookups and the summary text built from them."""

    def __init__(self, messages: Mapping[str, Mapping[str, str]]):
        self.messages = {key: dict(values) for key, values in messages.items()}

    @classmethod
    def from_json(cls, data: bytes) -> "GroupLabels":
        catalog = json.loads(data)
        if catalog.get("schema") != SCHEMA or catalog.get("namespace") != NAMESPACE:
            raise ValueError("not the group labels")
        messages: dict[str, dict[str, str]] = {}
        for key, message in catalog["messages"].items():
            messages[key] = {locale: translation["value"]
                             for locale, translation in message["translations"].items()
                             if is_valid_label_locale(locale)}
        return cls(messages)

    # -- lookup ---------------------------------------------------------------

    @staticmethod
    def resolve(values: Mapping[str, str], locale: str) -> Optional[tuple[str, str, bool]]:
        resolved = resolve_text(values, locale)
        if resolved is None or resolved.resolved_locale is None:
            return None
        shown = resolved.resolved_locale
        return resolved.value, shown, shown != normalized_locale(locale)

    def message(self, key: str, locale: str) -> Optional[tuple[str, str, bool]]:
        """(text, shown locale, is gap), or None when no language has `key`."""
        return self.resolve(self.messages.get(key, {}), locale)

    def sentence(self, key: str, values: Optional[Mapping[str, str]], locale: str, gaps: list) -> str:
        found = self.message(key, locale)
        if found is None:
            gaps.append(GroupLabelGap("message", key, locale, None))
            return key
        if found[2]:
            gaps.append(GroupLabelGap("message", key, locale, found[1]))
        return fill(found[0], values or {})

    def placeholder(self, unknown_key: str, id: str, locale: str, gaps: list) -> str:
        name = self.sentence(unknown_key, None, locale, gaps)
        return self.sentence("label.placeholder", {"name": name, "fingerprint": fingerprint(id)}, locale, gaps)

    def _label(self, key: str, kind: str, id: str, unknown_key: str, locale: str) -> GroupLabel:
        found = self.message(key, locale)
        if found is not None:
            return GroupLabel(found[0], GroupLabelGap(kind, id, locale, found[1]) if found[2] else None)
        text = self.placeholder(unknown_key, id, locale, [])
        return GroupLabel(text, GroupLabelGap(kind, id, locale, None))

    def action_name(self, action_class: str, locale: str) -> GroupLabel:
        return self._label("action." + action_class, "action", action_class, "action.unknown", locale)

    def template_name(self, template_id: str, locale: str) -> GroupLabel:
        return self._label("template." + template_id, "template", template_id, "template.unknown", locale)

    def admission_name(self, admitted_via: str, locale: str) -> GroupLabel:
        found = self._label("admitted-via." + admitted_via, "admission", admitted_via, "admitted-via.unknown",
                            locale)
        if found.gap is not None and found.gap.shown_locale is None:
            # An unknown route is named as one, not with a fingerprint.
            return GroupLabel(self.sentence("admitted-via.unknown", None, locale, []), found.gap)
        return found

    def role_name(self, role_id: str, catalogue: GroupRoleCatalogue, policy: Optional[GovernancePolicy],
                  locale: str) -> GroupLabel:
        """Its label in the catalogue; else the name of its place in `policy`
        (owner, moderator, member role); else a placeholder with a fingerprint."""
        role = catalogue.role(role_id)
        if role is not None:
            found = self.resolve(role.labels, locale)
            if found is not None:
                return GroupLabel(found[0], GroupLabelGap("role", role_id, locale, found[1]) if found[2] else None)
        if policy is not None:
            place = None
            if role_id == policy.owner_role_id:
                place = "role.owner"
            elif role_id in policy.moderator_role_ids:
                place = "role.moderator"
            elif role_id == policy.member_role_id:
                place = "role.member"
            if place is not None:
                found = self.message(place, locale)
                if found is not None:
                    return GroupLabel(found[0],
                                      GroupLabelGap("role", role_id, locale, found[1]) if found[2] else None)
        text = self.placeholder("role.unknown", role_id, locale, [])
        return GroupLabel(text, GroupLabelGap("role", role_id, locale, None))

    def identity_name(self, id: str, names: Mapping[str, str], locale: str, gaps: list,
                      with_suffix: bool = False, keys: Optional[Mapping[str, str]] = None) -> str:
        """An identity as named in `names`, or by its suffix. With
        `with_suffix`, a named identity is said with its suffix too (Swift
        `identityName(withSuffix:)`). The suffix is the last four characters
        of the identity's did:key, whichever id a summary keys it by: `keys`
        maps a uuid to the DID of the key the group has for it."""
        key = (keys or {}).get(id, id)
        suffix = identity_suffix(key)
        name = names.get(id) or names.get(key)
        if name:
            if with_suffix:
                return self.sentence("identity.named", {"name": name, "suffix": suffix}, locale, gaps)
            return name
        return self.sentence("identity.short", {"suffix": suffix}, locale, gaps)

    def date(self, iso: str, time_zone_id: str, locale: str, gaps: list) -> str:
        moment = parse_date(iso)
        if moment is None:
            return iso
        pattern = self.sentence("format.date", None, locale, gaps)
        return format_date(moment.astimezone(_zone(time_zone_id)), pattern)

    # -- summary text -----------------------------------------------------------

    def render(self, payload_summary: str, context: GroupSummaryContext) -> GroupSummaryText:
        """The summary an approver signs over, as text in `context.locale`, with
        the fingerprint of the signed summary (`GroupLabels.render`)."""
        locale = context.locale
        gaps: list[GroupLabelGap] = []
        print_ = fingerprint(payload_summary)
        parts: list[str] = []
        summary = OrganizationSummary.decode(payload_summary)
        separator = self.sentence("separator.list", None, locale, gaps)

        def role(id: str, policy: Optional[GovernancePolicy]) -> str:
            found = self.role_name(id, context.catalogue, policy, locale)
            if found.gap is not None:
                gaps.append(found.gap)
            return found.text

        keys = identity_keys([context.policy, context.next_policy])

        def name(id: str) -> str:
            return self.identity_name(id, context.names, locale, gaps, with_suffix=not context.journal, keys=keys)

        def say(key: str, values: Mapping[str, str]) -> None:
            parts.append(self.sentence(key, values, locale, gaps))

        code = summary.code if summary is not None else None
        if code == "summary.role-issue":
            values = {"group": summary.text("group") or "?"}
            values["holder"] = name(summary.text("holder") or "?")
            values["role"] = role(summary.text("role") or "?", context.policy)
            values["validUntil"] = self.date(summary.text("validUntil") or "?", context.time_zone_id, locale, gaps)
            key = "summary.role-issue"
            via = summary.text("admittedVia")
            if via is not None:
                found = self.admission_name(via, locale)
                if found.gap is not None:
                    gaps.append(found.gap)
                values["admittedVia"] = found.text
                key = "summary.member-admit"
            cohort = summary.text("cohort")
            if cohort is not None:
                values["cohort"] = cohort
                key += "-cohort"
            say(key, values)
        elif code == "summary.role-revoke":
            credentials = []
            for id in summary.list("credentials"):
                known = context.credentials.get(id)
                if known is not None:
                    shown_role = role(known.role_id, context.policy)
                    holder = name(known.holder)
                    credentials.append(self.sentence("summary.credential", {"role": shown_role, "holder": holder},
                                                     locale, gaps))
                else:
                    credentials.append(self.sentence("credential.short", {"suffix": id[-4:]}, locale, gaps))
            # One credential is said as the role it was; more as a count.
            say("summary.role-revoke-one" if summary.text("count") == "1" else "summary.role-revoke", {
                "group": summary.text("group") or "?",
                "count": summary.text("count") or "?",
                "credentials": separator.join(credentials),
                "sequence": summary.text("sequence") or "?",
            })
        elif code == "summary.status-list-genesis":
            say("summary.status-list-genesis", {})
        elif code == "summary.policy-amend":
            def date(iso: str) -> str:
                return self.date(iso, context.time_zone_id, locale, gaps)

            self._render_amendment(summary, context, separator, role, name, date, say, gaps.append)
        elif code == "summary.catalogue":
            version = summary.text("version") or "?"
            roles = separator.join(role(id, context.policy) for id in summary.list("roles"))
            say("summary.catalogue", {"version": version, "roles": roles})
            previous = context.previous_catalogue
            if previous is not None and previous.roles is not None:
                for id in summary.list("roles"):
                    old = next((r for r in previous.roles if r.id == id), None)
                    if old is None or context.catalogue.role(id) is None:
                        continue
                    before = self.role_name(id, GroupRoleCatalogue(roles=(old,)), None, locale)
                    after = self.role_name(id, context.catalogue, None, locale)
                    if before.text == after.text:
                        continue
                    if before.gap is not None:
                        gaps.append(before.gap)
                    if after.gap is not None:
                        gaps.append(after.gap)
                    say("summary.catalogue-relabel", {"from": before.text, "to": after.text,
                                                       "fingerprint": fingerprint(id)})
        elif code == "summary.catalogue-open":
            say("summary.catalogue-open", {"version": summary.text("version") or "?"})
        else:
            gaps.append(GroupLabelGap("message", "summary", locale, None))
            say("summary.unknown", {})
        text = " ".join(parts)
        reference = self.sentence("summary.reference", {"fingerprint": print_}, locale, gaps)
        unique: list[GroupLabelGap] = []
        for gap in gaps:
            if gap not in unique:
                unique.append(gap)
        return GroupSummaryText(code=code, text=text, fingerprint=print_, display=text + " " + reference,
                                gaps=unique)

    def _render_amendment(self, summary: OrganizationSummary, context: GroupSummaryContext, separator: str,
                          role: Callable[[str, Optional[GovernancePolicy]], str], name: Callable[[str], str],
                          date: Callable[[str], str],
                          say: Callable[[str, Mapping[str, str]], None],
                          note: Callable[[GroupLabelGap], None]) -> None:
        locale = context.locale
        after = context.next_policy if context.next_policy is not None else context.policy

        def by_role(pairs: list[str]) -> list[tuple[str, list[str]]]:
            out: list[tuple[str, list[str]]] = []
            for pair in pairs:
                pieces = pair.split(" ", 1)
                if len(pieces) != 2:
                    continue
                for entry in out:
                    if entry[0] == pieces[0]:
                        entry[1].append(pieces[1])
                        break
                else:
                    out.append((pieces[0], [pieces[1]]))
            return out

        # Who gets a role is said first, with the day they get it from when all
        # of them get it from the same day, and that day as today when it is
        # the day the summary is shown. A member's validFrom is when the change
        # was proposed; nobody gets a role before the vault signs it, so a day
        # already past is said as the day the summary is shown (the later of
        # validFrom and now).
        today = date(context.now) if context.now is not None else None
        shown_at = parse_date(context.now) if context.now is not None else None

        def since(valid_from: str) -> str:
            at = parse_date(valid_from)
            if shown_at is not None and at is not None and at < shown_at:
                return date(context.now)
            return date(valid_from)
        for role_id, ids in by_role(summary.list("granted")):
            values = {"names": separator.join(name(id) for id in ids), "role": role(role_id, after)}
            key = "summary.policy.role-granted"
            days = set()
            for id in ids:
                member = None
                if context.next_policy is not None:
                    member = next((m for m in context.next_policy.members if m.identity.uuid == id), None)
                days.add(since(member.valid_from) if member is not None else None)
            if not context.journal and len(days) == 1:
                day = next(iter(days))
                if day is not None:
                    if day == today:
                        key = "summary.policy.role-granted-today"
                    else:
                        key = "summary.policy.role-granted-from"
                        values["date"] = day
            say(key, values)
        for role_id, ids in by_role(summary.list("withdrawn")):
            names = separator.join(name(id) for id in ids)
            say("summary.policy.role-withdrawn", {"names": names, "role": role(role_id, context.policy)})
        if not context.journal:
            say("summary.policy-amend", {"from": summary.text("from") or "?", "to": summary.text("to") or "?"})
        changed = summary.list("membersChanged")
        if changed:
            say("summary.policy.members-changed", {"names": separator.join(name(id) for id in changed)})
        rule = summary.text("membershipRule")
        if rule in ("added", "removed", "changed"):
            say(f"summary.policy.membership-rule-{rule}", {})
        actions = summary.list("actions")
        if actions:
            names_: list[str] = []
            for action in actions:
                found = self.action_name(action, locale)
                if found.gap is not None:
                    note(found.gap)
                if found.text not in names_:
                    names_.append(found.text)
            say("summary.policy.rules-changed", {"actions": separator.join(names_)})
        amendment_rule = summary.text("amendmentRuleID")
        if amendment_rule is not None:
            say("summary.policy.amendment-rule", {"fingerprint": fingerprint(amendment_rule)})
        owner = summary.text("ownerRoleID")
        if owner is not None:
            say("summary.policy.owner-role", {"role": role(owner, after)})
        member = summary.text("memberRoleID")
        if member is not None:
            if not member:
                say("summary.policy.member-role-removed", {})
            else:
                say("summary.policy.member-role", {"role": role(member, after)})
        template = summary.text("template")
        if template is not None:
            found = self.template_name(template, locale)
            if found.gap is not None:
                note(found.gap)
            say("summary.policy.template", {"template": found.text})
        added = summary.list("rolesAdded")
        if added:
            say("summary.policy.roles-added", {"roles": separator.join(role(id, after) for id in added)})
        removed = summary.list("rolesRemoved")
        if removed:
            say("summary.policy.roles-removed",
                {"roles": separator.join(role(id, context.policy) for id in removed)})


def shipped_json() -> bytes:
    """The shipped label file, byte for byte."""
    return SHIPPED_PATH.read_bytes()


SHIPPED = GroupLabels.from_json(shipped_json())
