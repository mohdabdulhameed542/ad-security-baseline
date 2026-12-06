# ad-security-baseline

`ad-security-baseline` reads on-premises Active Directory and Group Policy to surface security settings for review. It exports per-check CSVs, an HTML summary and a JSON record for each run. The audit makes zero directory changes.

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

- Use Windows PowerShell 5.1 or PowerShell 7.4 or later on Windows with RSAT.
- Directory checks use the workstation's on-premises domain, the current domain user's read access and the `ActiveDirectory` RSAT module. The ACL check also needs the `AD:` drive. [Get-ADDomain](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomain), [AD provider on Windows Server 2008 R2](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932(v=ws.10))
- The GPO check needs the `GroupPolicy` RSAT module and read access to the GPOs in scope. Delegated read permissions vary by environment. [Get-GPOReport](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport)
- The report directory needs filesystem write access. [Audit permissions](docs/permissions.md)

## Design

Each check returns `Check`, `Severity`, `ObjectName`, `DistinguishedName`, `Detail`, `Reference` and `Status`. `Invoke-ADSBAudit` returns those rows and writes a CSV for each selected check, including a header when there are zero rows, plus `summary.html` and `run.json`. CSV string cells starting with `=`, `+`, `-`, `@`, a tab or a carriage return receive a leading apostrophe.

By default, each run creates a directory such as `audit-results/contoso.com-20261206-153045` using the UTC start time. Runs with the same name receive a numeric suffix. Use `-UseOutputPath` to write directly to a new or empty `-OutputPath` directory.

`run.json` records the domain DNS name, UTC start and end timestamps, module version, and the status and row count of every check. Selected checks finish as `Completed` or `Error`, and an error includes a message. The audit continues with the other checks. Checks outside the selection have status `Skipped`.

- [Checks and inputs](docs/checks.md)
- [Enterprise access model](docs/access-model.md)
- [Kerberos hardening](docs/kerberos-hardening.md)

## Limitations

- CI uses mocked directory and Group Policy commands. The command usage check compares calls against RSAT command metadata when the modules are installed.
- Results depend on the caller's read permissions.
- The GPO check reports computer settings per GPO using registry keys from the report XML. A `Compliant` row describes that GPO's configured value, not the effective policy on a given computer. [Get-GPOReport](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport)
