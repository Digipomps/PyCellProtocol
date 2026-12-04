Copied from Digipomps/CellProtocol `fixtures/interop/v1`, branch
`claude/cellbase-group-entity` at 6f515ca (iteration 6, I6-1 to I6-4: role,
rule and template ids that mean nothing, `ownerRoleID` and `memberRoleID` in
the policy, language-neutral summaries, `group-labels.v1.json` and the
membership cell's contract). The whole folder is byte for byte the same as
CellProtocol's: `diff -r` between the two gives nothing. Do not edit here:
regenerate in CellProtocol and copy again, so Python is always measured
against Swift.

`group-labels.v1.json` is also shipped with the package
(`src/cellprotocol/interop/data/group-labels.v1.json`); a test holds the two
byte for byte equal.
