# Audit checks

## Severity

Every finding carries one severity.

- High marks a configuration the check treats as a direct weakness. Example: a KerberosRisk account whose `msDS-SupportedEncryptionTypes` mask lists DES or RC4 and no AES bit.
- Review marks a finding that needs an administrator's judgment. Example: a GpoSetting row reported as `Deviates`.
- Information records a value without calling it a weakness. Example: a KerberosRisk mask that lists AES next to RC4, such as `28`.

Severity grades a single finding, while check status (completed, skipped or failed) records whether the check ran at all.

## PrivilegedGroupMember

Resolves local privileged groups by well-known SID or domain RID. The list covers the SID-resolvable protected groups and the policy administrators group at RID `520`. On child-domain runs the check also looks up RIDs `518`, `519` and `527` in the forest root. It emits each recursive membership and flags enabled user accounts in the audited domain that are outside Protected Users. Computer accounts, including domain controllers in the Domain Controllers (516) and Read-only Domain Controllers (521) groups, are skipped because Protected Users applies to users. Review account eligibility before using Protected Users. [Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids), [Protected accounts and groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory), [Get-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember), [Protected Users](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)

Flags users with `adminCount` set whose SID is absent from the audited recursive memberships. The comparison is limited to the groups and membership results available to the checker. [adminCount](https://learn.microsoft.com/en-us/windows/win32/adschema/a-admincount), [Get-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember)

## KerberosRisk

- Reads user `servicePrincipalName` values. Kerberos can issue service tickets for user accounts with an SPN. Ticket encryption and password strength affect exposure to offline password cracking. [servicePrincipalName](https://learn.microsoft.com/en-us/windows/win32/adschema/a-serviceprincipalname), [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- Reports user accounts with `USE_DES_KEY_ONLY` set in `userAccountControl` as High, as a separate finding, because they are restricted to DES Kerberos keys.
- Flags accounts with `DONT_REQUIRE_PREAUTH`. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- Reads the weak bits of `msDS-SupportedEncryptionTypes`. A mask with DES or RC4 and no AES bit (`0x18`) is reported as High. A mask that adds AES next to RC4 or DES, such as `28`, is reported as Information. Unset or zero values on SPN-bearing accounts are reported for KDC fallback review. [msDS-SupportedEncryptionTypes](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-supportedencryptiontypes), [Kerberos encryption and RC4](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- Looks up the `krbtgt` account by the domain SID plus RID `502`, so a renamed account is still found, and reports age in whole days from `pwdLastSet` without a threshold. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol), [Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)

## Delegation

Reads user and computer `userAccountControl` plus the two delegation attributes. Flags unconstrained delegation on users and non-DC computers, constrained delegation with protocol transition when target SPNs are present, resource-based constrained delegation when its security descriptor is present, and privileged user accounts missing `NOT_DELEGATED`. Privileged computer accounts such as domain controllers are not checked for `NOT_DELEGATED`. It reports descriptor presence for review. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol), [Get-ADDomainController](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomaincontroller), [msDS-AllowedToDelegateTo](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtodelegateto), [msDS-AllowedToActOnBehalfOfOtherIdentity](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity)

## AccountHygiene

- Flags `PASSWD_NOTREQD` on accounts and `DONT_EXPIRE_PASSWD` on privileged accounts. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- Reads inactivity using `Search-ADAccount -AccountInactive -TimeSpan`. The default is 90 days and `-InactiveTimeSpan` can override it. The search depends on replicated logon data and requires a Windows Server 2003 or later domain functional level. [Search-ADAccount](https://learn.microsoft.com/en-us/powershell/module/activedirectory/search-adaccount)
- Reads `ms-DS-MachineAccountQuota` on the domain object and flags values above zero. The quota covers how many computer accounts a user can create. Administrators and users with delegated permission to create computer accounts on containers are outside that quota. [ms-DS-MachineAccountQuota](https://learn.microsoft.com/en-us/windows/win32/adschema/a-ms-ds-machineaccountquota), [Default workstation join limit](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain)

## DangerousAcl

Uses `Get-Acl` on the `AD:` drive to read the domain root, AdminSDHolder and resolved privileged group objects. The AD path syntax is documented on the legacy Windows Server 2008 R2 page. [AD provider ACL example](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932(v=ws.10)), [Get-Acl](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl), [AdminSDHolder](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

Reports allow entries that grant `GenericAll`, `WriteDacl`, `WriteOwner`, `GenericWrite` or unscoped extended rights. It also reports the three scoped rights below. Findings include inheritance and object-scope data for manual review of the entry. [ActiveDirectoryRights](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights)

| Extended right | Reference |
| --- | --- |
| DS-Replication-Get-Changes | [Right reference](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes) |
| DS-Replication-Get-Changes-All | [Right reference](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all) |
| User-Force-Change-Password | [Right reference](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password) |

Allow entries held by the default trustees of these objects are skipped: `S-1-5-18` (SYSTEM), `S-1-5-9` (Enterprise Domain Controllers), `S-1-5-32-544` (BUILTIN\Administrators), Domain Admins (RID 512), Domain Controllers (RID 516) and Enterprise Admins (RID 519 in the forest root domain). Pass `-NoDefaultExclusion` to report them as well.

Pass `-Exclusion` to `Get-ADSBDangerousAcl` or `Invoke-ADSBAudit` to omit further grants. Each exclusion requires the trustee SID, the target's exact distinguished name and the right shown in the report.

```powershell
Get-ADSBDangerousAcl -Exclusion @{
    Trustee = 'S-1-5-21-1-2-3-1100'
    DistinguishedName = 'CN=Example group,DC=contoso,DC=com'
    Right = 'WriteDacl'
}
```

An ACL read failure yields an `Unreadable` row for that target with the error message. The check continues reading the other ACLs.

## LapsCoverage

Checks whether `msLAPS-PasswordExpirationTime` or legacy `ms-Mcs-AdmPwdExpirationTime` is visible on each computer object. When neither attribute is visible, check the computer's LAPS backup configuration and the audit account's read permissions. The query reads computer identities and tests expiry-attribute presence. [LAPS technical reference](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference)

## GpoSetting

Reads computer settings from `Get-GPOReport -All -ReportType Xml`. Each result describes a single GPO. A setting with an expected value yields `Compliant` when the reported value matches and `Deviates` (severity Review) when it does not; the other settings yield `Configured` with the reported value. An absent setting or one explicitly marked `Not defined` or `Not configured` yields an informational `Not configured` row. Rows are per GPO and do not model GPO precedence. A malformed value yields an `Error` row for the setting. A report that cannot be read or parsed yields an `Error` row for the check. [Get-GPOReport](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport)

The paths start at `g:GPO/g:Computer/g:ExtensionData/g:Extension`. The namespace prefix `g` denotes `http://www.microsoft.com/GroupPolicy/Settings`, and `sec` and `reg` denote that namespace with `/Security` and `/Registry` appended, respectively.

- In an extension with `xsi:type="sec:SecuritySettings"`, the check matches `sec:SecurityOptions/sec:KeyName` against `MACHINE\System\CurrentControlSet\` plus the suffix in the table. The value path is relative to `sec:SecurityOptions`. If no typed value is present, `sec:Display/sec:DisplayString` can explicitly mark the setting as undefined.
- In an extension with `xsi:type="reg:RegistrySettings"`, the check matches `reg:RegistrySetting/reg:KeyPath` against `System\CurrentControlSet\` plus the key portion of the suffix and matches `reg:Value/reg:Name` against the final component. The value path is relative to that `reg:Value`. The extension type and element names are matched by namespace URI, so the XML can use any prefix.

| Policy | Registry key suffix | Expected | XML value path | Reference |
| --- | --- | --- | --- | --- |
| Domain controller: LDAP server signing requirements | `Services\NTDS\Parameters\LDAPServerIntegrity` | 2 (Require signing) | `sec:SettingNumber` or `reg:Number` | [LDAP signing](https://learn.microsoft.com/en-us/windows-server/identity/manage-ldap-signing-group-policy) |
| Domain controller: LDAP server channel binding token requirements | `Services\NTDS\Parameters\LdapEnforceChannelBinding` | 2 (Always) | `sec:SettingNumber` or `reg:Number` | [LDAP channel binding](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) |
| Microsoft network server: Digitally sign communications (always) | `Services\LanManServer\Parameters\RequireSecuritySignature` | 1 (Enabled) | `sec:SettingNumber` or `sec:SettingBoolean`, or `reg:Number` or `reg:Boolean` | [SMB server signing](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always) |
| Microsoft network client: Digitally sign communications (always) | `Services\LanmanWorkstation\Parameters\RequireSecuritySignature` | 1 (Enabled) | `sec:SettingNumber` or `sec:SettingBoolean`, or `reg:Number` or `reg:Boolean` | [SMB client signing](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-client-digitally-sign-communications-always) |
| Network security: Restrict NTLM: Incoming NTLM traffic | `Control\Lsa\MSV1_0\RestrictReceivingNTLMTraffic` | none | `sec:SettingNumber` or `reg:Number` | [Incoming NTLM traffic](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic) |
| Network security: Restrict NTLM: Audit Incoming NTLM traffic | `Control\Lsa\MSV1_0\AuditReceivingNTLMTraffic` | none | `sec:SettingNumber` or `reg:Number` | [Audit incoming NTLM traffic](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-audit-incoming-ntlm-traffic) |
| Network security: Restrict NTLM: Add server exceptions in this domain | `Services\Netlogon\Parameters\DCAllowedNTLMServers` | none | `sec:SettingString` or `sec:SettingStrings/*`, or `reg:String` or `reg:MultiString/*` | [Server exceptions](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-add-server-exceptions-in-this-domain) |
| Network security: Do not store LAN Manager hash value on next password change | `Control\Lsa\NoLMHash` | 1 (Enabled) | `sec:SettingNumber` or `sec:SettingBoolean`, or `reg:Number` or `reg:Boolean` | [LM hash storage](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change) |
| Network security: LAN Manager authentication level | `Control\Lsa\LmCompatibilityLevel` | 5 (NTLMv2 only, refuse LM and NTLM) | `sec:SettingNumber` or `reg:Number` | [LAN Manager authentication level](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level) |

The NTLM restriction, audit and exception policies have no single correct value, so they are reported as `Configured` with the value found. Microsoft's default for the authentication level is 3 (NTLMv2 only); level 5 is the stricter target this check expects.
