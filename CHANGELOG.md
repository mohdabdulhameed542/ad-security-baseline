# Changelog

## [0.1.0] - 2026-12-06

### Added

- Read-only Active Directory and Group Policy checks that write one CSV per check plus an HTML summary and a `run.json` record. Each run goes to a fresh timestamped directory, and a failing check does not stop the others.
- CSV cells that begin with a formula character receive a leading apostrophe.
- Default exclusions for the well-known trustees of the domain root, AdminSDHolder and privileged groups (`-NoDefaultExclusion` turns them off), and `-Exclusion` on `Invoke-ADSBAudit` and `Get-ADSBDangerousAcl` matched by trustee SID, distinguished name and right. Unreadable ACLs are reported and the remaining targets are still checked.
- GPO settings are read by registry key from `Get-GPOReport` XML. Six of the nine policies have an expected value and are reported as `Compliant` or `Deviates`; missing settings and unreadable values are reported explicitly.
- Kerberos severity follows the AES bits of `msDS-SupportedEncryptionTypes`: only DES or RC4 without AES is High, and a mask that also lists AES is Information.
- Computer accounts, including domain controllers, are skipped by the Protected Users and `NOT_DELEGATED` checks.
- Documentation for check inputs, GPO XML paths, permissions, the enterprise access model, Kerberos hardening and Microsoft Learn sources. The module can be published to a gallery with project and license links.
- Offline Pester fixtures, PSScriptAnalyzer linting and a command usage check, run in CI under Windows PowerShell 5.1 and PowerShell 7.
