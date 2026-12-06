# Good first issues

## Define the severity labels

Labels: `documentation`, `good first issue`

Readers see `Information`, `Review` and `High` in every CSV but nowhere is it said how they differ. Add a short section to `docs/checks.md` that defines the three labels and names one check row that uses each. Rows with `Error` status can be mentioned in a closing sentence.

## Cover duplicate GPO display names

Labels: `tests`, `good first issue`

Display names are not unique in a domain, so two GPOs can share a name and carry different values.

1. Add a synthetic fixture under `tests/fixtures/gpo/` with two `GPO` entries that share one `Name`.
2. Assert that `Get-ADSBGpoSetting` returns a row set for each entry.

## Test an empty GPO inventory

Labels: `tests`

Add one Pester case: a valid `GPOs` report with no `GPO` children, returned by the mocked `Get-GPOReport`. The result is one `Not configured` row per policy name with the "no GPO entries" detail.

## Count Compliant and Deviates rows in summary.html

Labels: `enhancement`, `good first issue`

**Where to look:** `Invoke-ADSBAudit.ps1`, the HTML block, and `Get-ADSBGpoSetting.ps1` for the status values.

**Done when:** the GpoSetting section of `summary.html` shows how many rows are `Compliant`, `Deviates` and `Not configured`, the counts are HTML-encoded like the rest of the page, and a test covers a run with mixed statuses.
