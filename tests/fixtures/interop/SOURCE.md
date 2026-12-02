Copied from Digipomps/CellProtocol `fixtures/interop/v1`, branch
`claude/cellbase-group-entity` at 37f1d37 (the `group.*` cases and the `org.*`
cases with the decision-4 rule ids `roles` and `governance`). Do not edit
here: regenerate in CellProtocol and copy again, so Python is always measured
against Swift.

One exception, until CellProtocol merges main into that branch: the membership
cases (`org.policy.moderated`, `org.membership.*`,
`org.bundle.membership-admit.moderator`, `org.bundle.role-issue.moderator`,
`org.status.membership-revoked`) and the `carol` party are kept from
CellProtocol main at 32673b3 (PR #120), which the group-entity branch does not
have yet. Their files are unchanged; `manifest.json` is the branch's manifest
with those seven cases and `carol` added back. They predate decision 4 and still
carry the rule ids `roller` and `styring`.
Until they are regenerated, Swift does not pin the moderated policy under the
new rule ids: `tests/test_interop_organization.py` compares Python with the
Swift bytes after renaming the ids, so neither that policy's hash nor the
membership credentials' binding to it (they carry the old Swift hash) is
measured against Swift.
