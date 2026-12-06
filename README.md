# ad-security-baseline

`ad-security-baseline` reads on-premises Active Directory and Group Policy to surface security settings for review. It exports per-check CSVs and a self-contained HTML report. The audit makes zero directory changes.

## Quickstart

On a domain-joined Windows admin workstation with the RSAT modules installed, run from the repository root using a domain account with read access.

```powershell
Import-Module ./src/ADSecurityBaseline/ADSecurityBaseline.psd1
Invoke-ADSBAudit -OutputPath ./audit-results
```

Select checks by name to run a subset.

```powershell
Invoke-ADSBAudit -Check KerberosRisk,LapsCoverage -OutputPath ./audit-results
```

Run the lint, command usage and mocked tests offline after installing the build dependencies. [Local build setup](CONTRIBUTING.md)

```powershell
./build/Invoke-Checks.ps1
```

## Requirements and permissions

- Use PowerShell 7.2 or later on Windows, or Windows PowerShell 5.1.
- Directory checks use the workstation's on-premises domain, the current domain user's read access and the `ActiveDirectory` RSAT module. The ACL check also needs the `AD:` drive. [Get-ADDomain](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomain), [AD provider on Windows Server 2008 R2](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932(v=ws.10))
- The GPO check needs the `GroupPolicy` RSAT module and read access to the GPOs in scope. Delegated read permissions vary by environment. [Get-GPOReport](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport)
- The report directory needs filesystem write access. [Audit permissions](docs/permissions.md)

## Design

Each check returns `Check`, `Severity`, `ObjectName`, `DistinguishedName`, `Detail` and `Reference`. `Invoke-ADSBAudit` returns those rows and writes a CSV for each selected check, including a header when there are zero rows, plus `summary.html`. Reusing an output directory replaces the files for the selected checks and the summary.

- [Checks and inputs](docs/checks.md)
- [Enterprise access model](docs/access-model.md)
- [Kerberos hardening](docs/kerberos-hardening.md)

## Limitations

- CI runs against mocks and never audits a real domain. When an RSAT module is absent, the command usage check lists its commands as `unverified-local`.
- Results depend on the caller's read permissions. Review findings and inferences in the context of the audited domain.
- The GPO check reads only the settings in the report XML and matches the listed English policy names exactly. Its results describe individual GPO reports. [Get-GPOReport](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport)
