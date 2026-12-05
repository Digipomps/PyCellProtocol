# Interop fixtures v1

Public, synthetic test data for the three flows that must work between Swift,
Python and Go scaffolds: entity extension (`extend`), invitation (`invite`) and
chat (`chat`), plus the identity proof a bridge asks for (`bridge`).

Every key here is a **public test key** derived from
`SHA-256("haven-interop-v1/<name>")`. Never use them for anything else.

## What each case file holds

| Field | Meaning |
|---|---|
| `type` | The Swift type, e.g. `HavenInviteTicket` |
| `encodedBase64` | The wire JSON exactly as Swift `JSONEncoder` wrote it (sorted keys). Decode this, not `object` |
| `object` | The same JSON, for reading |
| `excludedTopLevelKeys` | Keys removed before signing (`proof`, or `pf` for the ticket) |
| `canonicalBase64` | The exact bytes the signature covers |
| `canonicalSHA256Hex` | SHA-256 of those bytes |
| `signer` | The public key descriptor the verifier must use |
| `signatureBase64` | Ed25519 signature (RFC 8032) over the canonical bytes |
| `expect.signatureValid` | Whether the signature verifies against `signer` |
| `expect.verdict` | What the Swift verifier for this type answers at `verifyAt` in `manifest.json`. For `extend` it is the envelope signature only (`valid` or `bad_signature`); the full `IdentityLinkProtocolService` verdicts come with the extend cell |
| `related` | Links to other cases, and derived values such as `requestHashBase64` |

## How another implementation passes

For every case in `manifest.json`:

1. Decode `encodedBase64` into your model of `type`.
2. Re-encode it canonically and compare **byte for byte** with `canonicalBase64`.
3. Verify `signatureBase64` with `signer.publicKey` over your bytes and compare with `expect.signatureValid`.
4. Once your verifier exists for the type, compare its answer with `expect.verdict`.

## The canonical rule (where implementations go wrong)

Swift encodes with `JSONEncoder()` (default strategies: `Data` as standard
base64 with padding, `Date` is not used in these types), removes the excluded
top-level keys, and writes the result with
`JSONSerialization.data(withJSONObject:options:[.sortedKeys])`. That means:

- `/` is written as `\/`.
- Non-ASCII text (æøå, emoji) is written as raw UTF-8, not `\u` escapes.
- `"` `\` newline and tab are escaped as `\"` `\\` `\n` `\t`.
- No spaces between tokens.
- Keys are sorted, and the order is **not** plain byte order:
  `JSONSerialization` compares case-insensitively with numeric runs as
  numbers, so in `extend.request.valid` `requestID` comes after
  `requestedScopes`. `JSONEncoder` with `.sortedKeys` (the wire JSON in
  `encodedBase64`, the ticket token, the signed bridge challenge) uses plain
  code-point order and puts `requestID` first. The fixtures were made on
  Linux; the macOS run of this test shows whether Darwin agrees.
- Optional fields that are `nil` are left out, not written as `null`.
- `HavenInviteTicket` uses short coded keys (`v`, `t`, `is`, ...) and leaves
  out `capabilities` when they equal the default, `basis` when empty and
  `nonce` when empty.

`IdentitySigningChallenge` is the exception: its signed bytes are the
`JSONEncoder` output with `.sortedKeys` directly, with nothing removed.

## Bridge channel admission (`BridgeChannelAuthV1`)

The `bridge.channel-auth.*` cases are the four WebSocket messages of
`org.haven.bridge-channel.v1` (see `Docs/BridgeIdentitySecurity.md`) with fixed
nonces, session ID and generation. `encodedBase64` is the transcript,
`canonicalBase64` the `IdentitySigningChallenge` bytes the client signs, and
`related` holds each full envelope and the transcript digest.

- Envelopes and bodies use `JSONEncoder` with `.sortedKeys` **and**
  `.withoutEscapingSlashes`, in code-point key order.
- The signed challenge escapes slashes like every other `IdentitySigningChallenge`.
- `issuedAt` is `issuedAtMilliseconds / 1000` through Foundation `Date`, which
  stores seconds since 2001. `expiresAt` is that date plus 30 seconds, read back.
  Do the same arithmetic in doubles to get the same digits.

## Organizations owned by a group (`org`)

The `org.*` cases come from `Tests/CellBaseTests/InteropFixturesV1OrganizationCases.swift`
(PDD `informasjonssystemer-gruppeentitet`). The manifest has a fourth party,
`custodian`: the organization key that the vault holds.

| Type | Excluded | Verdict |
|---|---|---|
| `GovernancePolicy` | nothing, unsigned | `valid`, or for `org.policy-validate.*` the `GovernancePolicyValidationError` case name (`memberRoleMissing`, …); `related.policyHashBase64` is SHA-256 of the canonical bytes |
| `OrganizationGenesisSeal` | `signatures` | `OrganizationGenesisSeal.verify(initialPolicy:)` against `related.policy`: `valid` or the error case name (`founderSignatureInvalid`, `unexpectedSigner`, ...) |
| `OrganizationActionProposal` | nothing, unsigned | `valid`; `related.proposalHashBase64` is what approvals sign |
| `OrganizationApproval` | `signature` | `valid` or `bad_signature` |
| `ApprovalBundle` | nothing, unsigned | `GovernancePolicyEvaluator.decide` against `related.policy` at `verifyAt`: `met:<ruleID>:<clauseIndex>` or the `GovernanceEvaluationError` case name. A `policy.amend` proposal is evaluated under the rule `amendmentRuleID` names only; any other action class under every rule covering it |
| `VCClaim` (role) | `proof` | `valid` or `invalid`. Signed by `custodian`; `related.payloadHashBase64` is the hash the owners approve |
| `OrganizationRoleStatusList` | `signature` | `valid` or `bad_signature`, verified with the key inside `issuerDID` (did:key) |

The evaluator rules a port must copy exactly:

- An approval is refused, in this order, when it is for another proposal, its signature fails, the approver is not a member, the approver lacks the role, the approval falls outside the member's validity, or the decision is `reject`.
- A person who approves twice counts once.
- A clause's role counts are filled with distinct people, trying people in sorted uuid order.
- When no candidate rule holds, the error is the first gate failure (exclusion, limit, fresh auth) if any rule had one, otherwise the first `clauseNotSatisfied`.
- The candidate rules are the rules whose `actionClasses` hold the proposal's action class or `*`, in policy order; for `policy.amend` only the rule `amendmentRuleID` names (`noRuleCoversAction` when it does not cover `policy.amend`). `org.bundle.amend-two-rules.*` has a first rule that also covers `policy.amend` with one owner: one owner is refused, both are `met:<amendmentRuleID>:0`.

A policy says itself which role owns the group (`ownerRoleID`) and which role a
membership credential carries (`memberRoleID`); no code knows a role by a
word. Genesis and every amendment refuse a policy, in this order, when: a role
of a member or of a role count, `ownerRoleID` or `memberRoleID` is not a role
id (`invalidRoleID`); a rule id is not an id of the same format
(`invalidRuleID`) or is used by two rules (`duplicateRuleID`), checked in
rule order; no member holds `ownerRoleID` (`ownerRoleNotHeld`);
`amendmentRuleID` names no rule (`amendmentRuleMissing`); no role count of
that rule requires `ownerRoleID` (`ownerRoleNotRequiredByAmendmentRule`); a
rule names a `membership.*` action class and `memberRoleID` is absent
(`memberRoleMissing`); `memberRoleID` equals `ownerRoleID`
(`memberRoleIsOwnerRole`) or is required by any role count
(`memberRoleApproves`). A wildcard rule (`*`) does not count as covering
`membership.*`. A role, rule or template id is 12 bytes of ASCII `a-z0-9-`,
checked as written, and means nothing: the template ids and rule ids the
ownership templates use are fixed constants (`OwnershipAgreement`), copied
as they are.
The vault signs a credential under `membership.admit` only when its role is
the policy's `memberRoleID`, and under `role.issue` only when it is not; a
credential carries `admittedVia` exactly when its role is `memberRoleID`.

`org.access-matrix.json` is not a signed case but a shared table: eight
scenarios (valid, stranger, wrong role, revoked, expired, tampered, issuer not
trusted, stale status mirror) with the decision (`met` or `unresolved`) and the
TrustedIssuer reason every implementation must reach. In `stranger` an account
other than the credential's subject presents it (`requester: stranger`). Swift checks it in
`OrganizationVaultTests.testAccessMatrixMatchesSharedTable` through
`ProvedClaimCondition` and `TrustedIssuerCell`.

## Group entities (`group`)

The `group.*` cases come from `Tests/CellBaseTests/InteropFixturesV1GroupCases.swift`.
They cover the pure types of the group entity in `Sources/CellBase/Organization/GroupEntity/`.
Apart from the ledger heads (below) none is signed: `signer` and
`signatureBase64` are absent and `expect.signatureValid` is `false`. The manifest has a fifth party,
`group-cell-owner`: the identity that owns a group's two cells.

What `canonicalBase64` holds, and what its SHA-256 is, depends on `type`:

| `type` | `encodedBase64` | `canonicalBase64` | `canonicalSHA256Hex` |
|---|---|---|---|
| `GroupDefinition` | a definition file | the canonical file bytes: every field written, sorted keys | not used |
| `GroupDefinitionRefused` | a definition file that must be refused | the input, unchanged | not used; `expect.verdict` is the reason code |
| `GroupDefinitionHashInput` | a definition file | `"haven.group.definition.v1\n"` + the canonical fields without `initialRoles`, `messages` and `genesisOpenUntil` | the definition hash |
| `GroupDefinitionSeal` | a definition file | the unsigned genesis seal, canonical | the seal hash a stored vault must match |
| `GroupNames`, `GroupNamesRefused` | `{"group":..,"vault":..}` | the same, sorted keys | not used |
| `GroupRoleCatalogue` | `{"mode":"closed","roles":[..]}` or `{"mode":"open"}` | the same, sorted keys | not used |
| `GroupApprovalChallengeInput` | proposal hash, decision, approver uuid and nonce | `"haven.group.approval.v2\n"` then the four fields, each as a four-byte big-endian length and its bytes | the challenge the passkey answers |
| `GroupProposalEvent` | one event of a group's own log | `"haven.group.proposal-event.v1\n"` + the canonical event | the event hash |
| `GroupDisplayName` | `{"displayName":..}` | the folded name as UTF-8 | not used |
| `GroupContract` | keys, grants, refusal codes, sentence codes and placeholders of the two cells, and the node directory's keys and template | the same | not used |
| `GroupMembershipContract` | the membership cell's keys, its template's one condition, the group cell's condition, policies, presented descriptors and verdicts | the same | not used; `expect.verdict` is `valid` |
| `GroupRoleAgreementTemplate` | an Agreement template whose one condition is `{"type":"groupRole","condition":{..}}` | the template decoded and encoded again, sorted keys | not used; `expect.verdict` is `valid` |
| `GroupRoleAgreementTemplateRefused` | the same template with one field of the condition changed | the input, unchanged | not used; `expect.verdict` is a fault code or `undecodable` |
| `GroupSummaryText` | a signed summary with what it is shown with: `payloadSummary`, `locale`, `catalogue`, `policy` and `nextPolicy` (optional), `names` (identity to name), `credentials` (id to `roleID` and `holder`), `timeZoneID` | `{"code","display","fingerprint","gaps","text"}`, sorted keys; `code` is null for a summary that is not a code; each gap is `{"id","kind","locale","shownLocale"}`, `shownLocale` null when a placeholder was shown | not used; `related.fingerprint` is the summary's fingerprint |

Rules another implementation must match:

- A definition file is refused on any key the format does not have, at the
  top level and one level down (`names`, `initialRoles`, a role, a key
  descriptor). `keyCustody` is required. `names`, `messages` and
  `genesisOpenUntil` may be left out; the canonical bytes then carry the
  derived names (`Group-<slug>`, `GroupVault-<slug>`) and `"messages":{}`.
- JSON `null` is never read as a key left out: a definition that holds a
  `null` anywhere is refused with `null_value`, as a file and as a record.
  A writer leaves the key out.
- A role of a closed catalogue is `{"id":..,"labels":{<language tag>:<label>}}`
  (iteration 6). A role has 1 to 16 labels. A language tag is 2 or 3 ASCII
  letters, then any number of `-` and 1 to 8 ASCII letters or digits, at most
  35 bytes, checked as written. A label is not empty, has no white space at
  either end, and follows the text rules for text a person reads. Two roles
  may not have the same label in one language, compared folded as display
  names are (`duplicate_role_label`). A role with `label` (one string) is
  refused as an unknown key. The definition may name its language
  (`locale`, a language tag, `invalid_locale` otherwise); it is outside the
  definition hash, like the catalogue and the sentences, and is written in
  the canonical bytes only when present.
- A role id (of the catalogue, and the definition's required `ownerRoleID`)
  is exactly 12 bytes of ASCII `a-z0-9-`, checked as written: nothing is
  trimmed or normalised first (`invalid_role_catalogue`,
  `invalid_owner_role_id`). It means nothing; the label is what a person
  reads. `ownerRoleID` is in the definition hash and in policy version 1.
- An anchor is `entity:<slug>`, the slug 3 to 48 of `a-z0-9-`, starting and
  ending with a letter or digit. A cell name is 3 to 64 ASCII characters, a
  letter first, then letters, digits, `-` or `_`; the two names differ when
  lower-cased and neither is `groups`.
- Every length limit is a number of Unicode scalars (code points): Python
  `len`, Go `utf8.RuneCountInString`. Not grapheme clusters and not UTF-16
  units. The limits are in `group.contract.json` under `textRules.limits`.
- A text is refused when it holds a scalar of general category Cc, Cf, Zl,
  Zp, Cs, Co or Cn, a scalar assigned after Unicode 15.0 (so a runtime with
  newer tables refuses what one with 15.0 tables cannot know), or a scalar in
  `textRules.invisibleRangesHex` (Default_Ignorable_Code_Point as of 15.0 and
  U+2800). One exception, for text a person reads (display name, role label,
  sentence) and never for an identifier (role id, credential type, purpose
  prefix, key uuid, separator): U+200C, U+200D and U+FE0F are let through
  when they are not first, do not follow white space and do not follow
  themselves.
- Display names are folded with NFKC, lower case, upper case, lower case
  (full, context-free mappings), final sigma (U+03C2) written as sigma
  (U+03C3), NFKC again, U+200C, U+200D and U+FE0F taken out, then every run
  of Unicode white space becomes one space and the ends are trimmed. In
  Python: `normalize("NFKC", normalize("NFKC", s).lower().upper().lower().replace("ς", "σ"))`.
- `textRules.tableSHA256Hex` pins both rules over all of Unicode: one line
  per scalar that text may hold (the three joiners included), in code point
  order, `<scalar hex>;<the scalars of its fold in hex, one space between>\n`,
  hex in lower case without padding; the value is the SHA-256 of the lines.
  The value in the contract was reproduced with Python's `unicodedata`
  (Unicode 15.1 with the 15.1 additions taken out) before it was committed.
- A time zone is `UTC` or an IANA name of two or three parts (`Area/Location`)
  in ASCII letters, digits, `_`, `+` and `-`, at most 64 long, that the
  runtime's time zone database has. Abbreviations and offsets are refused.
- A sentence uses only the placeholders its code has and all of
  `requiredPlaceholders`; `key.note.software` holds at least
  `textRules.limits.keyNoteLetters` alphabetic scalars. A date pattern holds
  only `dMy.-/` and space (with `Hm:` for `format.day-month-time`); a
  separator is 1 to 8 scalars and may be white space.
- A code the group does not word is said in `neutralEnglish`, except
  `new-role.valid-until.placeholder` (`unwordedIsLowercased`: the group's
  date pattern in lower case) and a code with `unwordedFallsBackTo`, which,
  when the group words that other code, is said with the group's pattern for
  it (`requires.all-only-you` → `requires.all`,
  `proposal.rule.none-approved` → `proposal.rule`, with `{approved}` 0).
- The approval challenge binds the nonce the group cell issued. A nonce is
  32 random bytes, used once, valid at most 120 seconds and kept in memory
  only. One approver holds at most 16 at a time; asking for one more drops
  that approver's oldest.

### Labels and signed summaries

`group-labels.v1.json` is not a case: it is the labels CellBase ships, in the
`haven.localization-catalog.v1` envelope (namespace `haven.group-labels`),
keyed by message key, with `nb-NO` and `en-US` for every key. Swift carries
it as a string literal (`GroupLabelsData.swift`, generated by
`Scripts/generate-group-labels.py`; a test checks the bytes are the same).
Python and Go copy the file. Keys: `action.<action class>` (and `action.*`),
`template.<template id>`, `role.owner`, `role.moderator`, `role.member`,
`role.unknown`, `admitted-via.<value>`, `label.placeholder`,
`identity.short`, `credential.short`, `separator.list`, `format.date` and
`summary.*`. The operator's message table has no code for any of these:
`rule.*`, `agreement.template.*`, `action.*` and `catalogue.summary*` are
unknown codes there.

A proposal's `payloadSummary` is language neutral: the canonical JSON of
`{"args":{..},"code":..}`, each argument a string or a list of strings.
Codes: `summary.role-issue` (`group`, `holder`, `role`, `validUntil`, and
`cohort`, `admittedVia` when the credential has them),
`summary.role-revoke` (`group`, `count`, `credentials` sorted, `sequence`),
`summary.status-list-genesis` (no arguments), `summary.policy-amend` and
`summary.catalogue` / `summary.catalogue-open` (`version`, and `roles` in
catalogue order). For `summary.policy-amend` every argument but `from` and
`to` is present only when something changed: `granted`, `withdrawn`
(`"<roleID> <uuid>"`, sorted), `membersChanged` (uuids of members whose
entry changed while their roles did not), `membershipRule` (`added`,
`removed`, `changed`, over the rules naming a `membership.*` class),
`actions` (the action classes of every rule added, removed or changed under
its id, sorted), `amendmentRuleID`, `ownerRoleID`, `memberRoleID` (`""`
when removed), `template`, `rolesAdded`, `rolesRemoved` (sorted).

Showing a summary (`GroupSummaryText`):

- A label is looked up as `LocalizationDefaults.resolveText`: the language
  asked for, its base language, then `nb-NO`, `nb`, `en-US`, `en`, then the
  first language in sorted order. Keys are read in sorted order. A label
  shown from another language than the one asked for is a gap.
- A role is named by its catalogue labels; when the catalogue has none, by
  its place in the policy (`policy` for what it was, `nextPolicy` for what an
  amendment makes it): `ownerRoleID` is `role.owner`, a role the membership
  rule requires other than the owner role is `role.moderator`, `memberRoleID`
  is `role.member`. Otherwise `label.placeholder` with `role.unknown` and the
  fingerprint of the id, and a gap with `shownLocale` null. An id is never
  shown.
- The fingerprint of a text is the first three bytes of its SHA-256 in lower
  case hex, the first four characters, `·` (U+00B7), the last two.
- An identity is its name in `names`, or `identity.short` with the last four
  characters of its id. A credential not in `credentials` is
  `credential.short`. Dates are `format.date` (`dd`, `MM`, `yyyy`) in
  `timeZoneID`.
- The summary's sentences are joined with one space; `display` is `text`, a
  space and `summary.reference`. A `{name}` is replaced once; a value is
  never read as a pattern.
- Gaps are listed once each, in the order they were found.

### The node ledger

The `group.ledger-*` cases come from
`Tests/CellBaseTests/InteropFixturesV1GroupLedgerCases.swift` and cover
`GroupNodeLedger.swift`. The manifest has a sixth party, `group-node-owner`:
the key that signs ledger heads. The head cases are signed
(`signer`, `signatureBase64`, `expect.signatureValid`); the others are not.

| `type` | `encodedBase64` | `canonicalBase64` | `expect.verdict` |
|---|---|---|---|
| `GroupLedgerRecord` | one record | `"haven.group.ledger-record.v1\n"` + the canonical record (a nil field is left out); its SHA-256 is the record hash, also in `related.recordHashBase64` | `valid` |
| `GroupLedgerHead` | a head with its signature | `"haven.group.ledger-head.v1\n"` + the canonical head without `signature`: the bytes the node owner signs | `valid`, or `bad_signature` |
| `GroupLedgerVerdictInput` | `{"records":[..],"head":{..},"nodeKey":{..},"knownHeads":[..]}` | the same, sorted keys | one of `ledger.verdicts` in `group.contract.json` |
| `GroupReceiptVerdictInput` | `{"receipt":{"seal","record","head"},"records":[..],"head":{..},"nodeKey":{..}}` | the same, sorted keys | `valid`, `mismatch`, `truncated` or `invalid` |

Rules another implementation must match. The constants are in
`group.contract.json` under `ledger`.

- Records count from 1. The first carries the origin hash, SHA-256 of
  `"haven.group.ledger-origin.v1\n"`, as `previousRecordHash`; each later one
  carries the hash of the record before it. The head holds the number of
  records and the hash of the last one (the origin hash when there is none)
  and is signed by the node owner.
- The verdict is the first of these that applies:
  1. `unknown_node_key`: the head's `nodeKey` is not the expected key. Keys
     are compared by `uuid`, `publicKey`, `algorithm` and `curveType`;
     `displayName` is a label and is not compared.
  2. `bad_signature`: the head's signature does not verify.
  3. `broken_chain`: `head.sequence` is not the number of records, a record's
     `sequence` is not its position, a `previousRecordHash` is not the hash
     before it, or the last hash is not `head.headHash`.
  4. `malformed_record`: a record has a field its kind does not have or lacks
     one it must have, or it may not follow the records before it (below).
  5. For each known head in order: `unknown_node_key` or `bad_signature` when
     it is not the node's (it is never skipped); `sequence_regression` when
     its `sequence` is above the ledger's; `broken_chain` when the hash the
     ledger has at that sequence is not its `headHash`.
  6. `valid`.
- Fields by kind. `declared`: `definition`, `definitionHash`, `sealHash`.
  `reserved`: those and `expiresAt`, at most 600 seconds after `createdAt`.
  `cells`: both hashes, `groupCellUUID`, `vaultCellUUID` (1 to 128 ASCII
  letters, digits and `-`, different when lower-cased). `active`: both hashes.
  `genesisOpened`: both hashes and `expiresAt`, at most 86 400 seconds after
  `createdAt`. `stopped`: `reason`, trimmed, 8 to 512 code points, under the
  text rule for text a person reads. `released`, `abandoned`, `resumed`:
  none. Any other field present refuses. Hashes are 32 bytes. `expiresAt` is
  after `createdAt`. `definition` is the canonical file bytes of a recorded
  definition (no genesis window) for the record's anchor, and the two hashes
  are that definition's.
- Steps, per anchor. Nothing follows `abandoned`. `declared` and `reserved`
  need an anchor without a definition and without cells, and a definition
  that shares no cell name, group key or folded display name with a
  definition the ledger holds, and whose founders are no other group's keys
  and whose keys are no other group's founders; a released definition is no
  longer held, an abandoned one is. `released` needs a reservation without
  cells. `cells` are recorded once, with UUIDs no other `cells` record has
  (compared lower-cased) and the hashes of the anchor's definition when the
  ledger holds one: for a declared group inside a window opened for that
  definition (`createdAt` before the window's `expiresAt`), for a reserved one
  before the reservation's `expiresAt`. `active` needs `cells` with the same
  hashes and comes once. `abandoned` needs a definition or cells and no
  `active`. `genesisOpened` needs no cells, no reservation, and the hashes of
  a declared definition when there is one. `stopped` needs a group that is
  not stopped; `resumed` one that is. A `reserved` record closes a window
  opened before it; a `declared` record closes one opened for other hashes.
- A receipt is `invalid` unless its head is the node's and verifies, its
  record is a well-formed `active` record whose hash and sequence are the
  head's, and the record's anchor and `sealHash` are the seal's. Then
  `truncated` when the receipt's head is above the ledger's, `mismatch` when
  the ledger holds another record at that sequence, else `valid`. The ledger a
  receipt is held against has itself verified.

### The node directory and the role condition

`group.contract` holds, under `directory`, the node directory cell
(`cell:///Groups`, label `groups`): every key with `method`, `permission`
and `access` (`open` before any Agreement; `agreement` through the
template; `agreementWhileCreationOpen` granted only while creation is not
closed; `nodeOwner` on the node owner's own proof, never granted), the
template's one condition (a `lookup` on `target.admission.admitted`), and
under `admission` the admission policy and the template's grants
(`<keypath>:<permission>`, sorted) for each creation policy.

A `groupRole` condition has the fields `uuid`, `name`,
`organizationAnchorID`, `issuerDID`, `role`, `credentialType` (may be left
out), `credentialKeypath` and `trustContextID`; every one but
`credentialType` is required, or the Agreement does not decode
(`undecodable`). It is checkable only when, in this order: the anchor is an
anchor (`invalid_anchor`); the issuer starts with `did:key:` and has at least
one character after it, untrimmed (`issuer_not_did_key`: `did:key:` alone is
refused); the role is not empty (`role_missing`), and is a role id as
written, untrimmed: exactly 12 characters of ASCII `[a-z0-9-]`
(`role_invalid`: a role of white space only, a word such as `Student`, or
an id with white space at an end is refused); the keypath, after trimming white
space at both ends, starts with `identity.` and has at least one character
after it (`keypath_not_requesters`: ` identity.claims.x` is checkable,
`identity.` alone is not); and the trust context is not empty after trimming
white space (`trust_context_missing`). Trimming removes Unicode white space
and newlines at both ends; it only decides the verdict and never changes the
encoded field. The keypath read is the trimmed one; the role compared with
`credentialSubject.role` is the field as written.
The verdict is the first fault, else `valid`. A runtime that evaluates the
condition meets it only when the presented role is good on the group's
mirrored status list and the node's TrustedIssuers trusts the issuer for
`trustContextID`.

### The membership cell (`group.membership-contract`)

Iteration 6, `access-in-agreement`. A group's moderators admit and remove
members through a cell of their own (label `membership`, cell name the group
cell's name followed by `-membership`), and a holder of a role the group
issued reads its own roles there (label `myRole`, key `state`, the holder's
surface «Mine roller»). Its template grants `proposals.mine` and `state`
(`r---`) and `admit.propose`, `revoke.propose`, `proposal.challenge`,
`proposal.approve` and `proposal.reject` (`-w--`), and nothing else; its one
condition is a `lookup` on `target.admission.agreement`. Every moderator key
asks `admission.admitted` again, and `state` asks the holder check again.
The group cell's keys and template are unchanged (`group.contract`).

What the checks answer is a function of the policy in force, what the group
issued and the presented descriptor only. Under `issued`, each credential
the group issued, by its `credentialSubject.id` (a `did:key`) and whether it
is revoked. Under `verdicts`, for each `policy` (under `policies`, the policy
object and its hash) and each `presented` descriptor (under `presented`):

- `membershipAdmitted` (`admission.admitted`) is true exactly when the
  policy names a `memberRoleID`, and a member whose descriptor has the same
  `uuid`, `publicKey`, `algorithm` and `curveType` as the presented one (the
  display name plays no part) holds a role that a requirement of a clause of
  a rule requires, where the rule's `actionClasses` names `membership.admit`
  or `membership.revoke` itself. A wildcard (`*`) rule names neither.
- `holder` is true exactly when the `did:key` of the presented key (its
  `publicKey` and `curveType`) is the `credentialSubject.id` of a credential
  under `issued`, revoked or not. The key decides; the `uuid` and the display
  name play no part. A key that has no `did:key` holds nothing.
- `agreementAdmitted` (`admission.agreement`, the template's condition in a
  ready group) is `membershipAdmitted` or `holder`.
- `groupAdmitted` is the group cell's condition in a ready group: a member
  with the same key holding `ownerRoleID`.

A runtime that serves the cells asks the condition again at every call. The
signing rule in the vault decides whether the group acts; the condition only
decides who reaches the cell's keys.

## Regenerating

On Linux, where swift-crypto's Ed25519 is deterministic, through the Linux gate
in `.github/workflows/cellprotocol-swift-linux.yml`:

```bash
HAVEN_WRITE_INTEROP_FIXTURES=1 swift test --filter InteropFixturesV1Tests
```

`InteropFixturesV1Tests.testInteropFixturesV1MatchThisPlatform` runs on every
platform and fails by case id if this platform's Foundation produces other
bytes than the committed ones.

## Not in v1

`ChatMessage` (unsigned, carries a full `Identity`) and the Cell commands after
admission. They come with the chat and bridge work packages.
