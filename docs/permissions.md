# Permissions

Run the live checks as a domain user with read access. Delegated read permissions vary by environment. Results reflect the objects, attributes and security descriptors available to the caller.

| Scope | Read access |
| --- | --- |
| Directory checks | Read the user's and computer's audited attributes, privileged group objects and group membership, and the domain object for the machine account quota. On child-domain runs, the privileged group checks also read the selected forest-root groups. [Get-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser), [Get-ADComputer](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adcomputer), [Get-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember), [Machine account quota](https://learn.microsoft.com/en-us/windows/win32/adschema/a-ms-ds-machineaccountquota) |
| ACL check | Read permissions on the domain root, AdminSDHolder and resolved privileged group objects through the `AD:` drive. The legacy provider example documents this path form. [ActiveDirectoryRights](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights), [AD provider ACL example](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932(v=ws.10)) |
| LAPS coverage | Read visibility of the two LAPS expiry attributes on computers. The check does not read Windows LAPS or legacy LAPS password attributes. [LAPS technical reference](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference) |
| GPO check | `Get-GPOReport` needs read access on the GPOs to include in the report. [Get-GPOReport](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport) |

Writing reports requires filesystem write access to the output directory. The offline build and tests need no domain credentials.
