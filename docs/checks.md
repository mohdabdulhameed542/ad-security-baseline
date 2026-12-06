# Audit checks

## PrivilegedGroupMember

Resolves local privileged groups by well-known SID or domain RID. The list covers the SID-resolvable protected groups and the policy administrators group at RID `520`. On child-domain runs the check also looks up RIDs `518`, `519` and `527` in the forest root. It emits each recursive membership and flags enabled accounts in the audited domain that are outside Protected Users. Review account eligibility before using Protected Users. [Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids), [Protected accounts and groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory), [Get-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember), [Protected Users](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)

Flags users with `adminCount` set whose SID is absent from the audited recursive memberships. The comparison is limited to the groups and membership results available to the checker. [adminCount](https://learn.microsoft.com/en-us/windows/win32/adschema/a-admincount), [Get-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember)

## KerberosRisk

- Reads user `servicePrincipalName` values. Inference: a user account with an SPN is a lead for kerberoasting exposure. [servicePrincipalName](https://learn.microsoft.com/en-us/windows/win32/adschema/a-serviceprincipalname), [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- Flags accounts with `DONT_REQUIRE_PREAUTH`. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- Flags explicit RC4 or DES bits in `msDS-SupportedEncryptionTypes`, and unset or zero values on SPN-bearing accounts for KDC fallback review. [msDS-SupportedEncryptionTypes](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-supportedencryptiontypes), [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- Looks up `krbtgt` by account name and reports age in whole days from `pwdLastSet` without a threshold. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol), [Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)

## Delegation

Reads user and computer `userAccountControl` plus the two delegation attributes. Flags unconstrained delegation on users and non-DC computers, constrained delegation with protocol transition when target SPNs are present, resource-based constrained delegation when its security descriptor is present, and privileged accounts missing `NOT_DELEGATED`. It reports descriptor presence for review. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol), [Get-ADDomainController](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomaincontroller), [msDS-AllowedToDelegateTo](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtodelegateto), [msDS-AllowedToActOnBehalfOfOtherIdentity](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity)

## AccountHygiene

- Flags `PASSWD_NOTREQD` on accounts and `DONT_EXPIRE_PASSWD` on privileged accounts. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- Reads inactivity using `Search-ADAccount -AccountInactive -TimeSpan`. The default is 90 days and `-InactiveTimeSpan` can override it. The search depends on replicated logon data and requires a Windows Server 2003 or later domain functional level. [Search-ADAccount](https://learn.microsoft.com/en-us/powershell/module/activedirectory/search-adaccount)
- Reads `ms-DS-MachineAccountQuota` on the domain object and flags values above zero. The quota covers how many computer accounts a user can create. Administrators and users with delegated permission to create computer accounts on containers are outside that quota. [ms-DS-MachineAccountQuota](https://learn.microsoft.com/en-us/windows/win32/adschema/a-ms-ds-machineaccountquota), [Default workstation join limit](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain)

## DangerousAcl

Uses `Get-Acl` on the `AD:` drive to read the domain root, AdminSDHolder and resolved privileged group objects. The AD path syntax is documented on the legacy Windows Server 2008 R2 page. [AD provider ACL example](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932(v=ws.10)), [Get-Acl](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl), [AdminSDHolder](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

Reports allow entries that grant `GenericAll`, `WriteDacl`, `WriteOwner`, `GenericWrite` or unscoped extended rights. It also reports the three scoped rights below. Findings include inheritance and object-scope data for manual review of the entry. [ActiveDirectoryRights](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights)

| Extended right | rightsGuid |
| --- | --- |
| DS-Replication-Get-Changes | `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` [Right reference](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes) |
| DS-Replication-Get-Changes-All | `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` [Right reference](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all) |
| User-Force-Change-Password | `00299570-246d-11d0-a768-00aa006e0529` [Right reference](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password) |

The built-in allow list contains the Administrators SID, the audited domain's Administrator, Domain Admins and Domain Controllers SIDs, and the root domain's Enterprise Admins SID. The check inspects entries by trustee SID and leaves effective access assessment to the reviewer. [Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids)

## LapsCoverage

Checks presence of `msLAPS-PasswordExpirationTime` or legacy `ms-Mcs-AdmPwdExpirationTime` on computer objects. Inference: absence of both visible expiry attributes is a lead to review LAPS coverage. The query reads computer identities and tests expiry-attribute presence. It does not read passwords. [LAPS technical reference](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference)

## GpoSetting

Reads `Get-GPOReport -All -ReportType Xml` computer configuration. Within each GPO it matches the exact English names below and reports configured values where present. An absent name or a value of `Not defined` is reported as not configured in that GPO's report. An exact name without a readable value is reported separately. The policy references identify settings. The XML mappings are unverified in the supplied sources. [Get-GPOReport](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport)

| Exact policy name | Reference |
| --- | --- |
| Domain controller: LDAP server signing requirements | [LDAP signing](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/domain-controller-ldap-server-signing-requirements) |
| Domain controller: LDAP server channel binding token requirements | [LDAP channel binding](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) |
| Microsoft network server: Digitally sign communications (always) | [SMB signing](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always) |
| Microsoft network client: Digitally sign communications (always) | [Companion SMB signing setting](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always) |
| Network security: Restrict NTLM: Incoming NTLM traffic | [Incoming NTLM traffic](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic) |
| Network security: Restrict NTLM: Audit Incoming NTLM traffic | [Companion audit setting](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic) |
| Network security: Restrict NTLM: Add server exceptions in this domain | [Related NTLM exception setting](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic) |
| Network security: Do not store LAN Manager hash value on next password change | [LM hash storage](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change) |
| Network security: LAN Manager authentication level | [LmCompatibilityLevel](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level) |
