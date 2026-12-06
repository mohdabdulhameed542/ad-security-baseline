# Changelog

## Unreleased

- Prefix spreadsheet formula characters in CSV string cells with an apostrophe.
- Write each audit to a fresh timestamped directory with a JSON record of the domain, run times, module version, check statuses and row counts. Continue the audit when a check fails.
- Match ACL exclusions by trustee SID, target distinguished name and right. Report unreadable ACLs and continue checking other targets.
- Read GPO settings by registry key and report missing settings and read errors explicitly. Add XML fixtures for configured, absent and malformed values.
- Clarify Kerberos and LAPS findings, document GPO XML paths and group Microsoft Learn references by check.
- Run repository checks in Windows PowerShell 5.1 as well as PowerShell 7 and document PowerShell 7.4 or later on Windows with RSAT.

## [0.1.0] - 2026-12-06

### Added

- Read-only Active Directory and Group Policy checks with per-check CSVs and an HTML summary.
- Documentation for check inputs, permissions, the enterprise access model and Kerberos hardening.
- Offline Pester fixtures, PowerShell linting and command usage validation in CI.
