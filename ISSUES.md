# Draft issues

## Describe severity labels in check documentation

**Labels** `documentation`, `good first issue`

Explain how the module uses `Information`, `Review` and `High` so readers can triage report rows.

**Acceptance criteria**

- Define the three labels in `docs/checks.md` using current check behavior.
- Give one current check example for each label.

## Add a report fixture for duplicate GPO names

**Labels** `tests`, `good first issue`

Exercise two GPO entries with the same display name and different setting values.

**Acceptance criteria**

- The fixture uses synthetic names and values.
- The test verifies the parser returns both policy rows.

## Cover the empty GPO inventory path

**Labels** `tests`, `good first issue`

Add a fixture for valid report XML with no GPO entries.

**Acceptance criteria**

- The test asserts one report-scoped row per policy name and checks the no-entries detail.
- The test runs through the mocked `Get-GPOReport` command.

## Document output directory reuse

**Labels** `documentation`, `good first issue`

Document how report files behave when an output directory is reused for a smaller check subset.

**Acceptance criteria**

- Describe how to identify current rows using the summary.
- Explain that CSVs from earlier runs can remain for checks outside the subset.
