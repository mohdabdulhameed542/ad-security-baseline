# Sources

## PrivilegedGroupMember

- Well-known SIDs identify built-in groups and domain-relative RIDs across localized or renamed objects. [Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids)
- Recursive group queries expand nested memberships and return members without child objects. [Get-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember)
- The system sets `adminCount` when an account gains administrative group membership and its ACL is changed. [adminCount](https://learn.microsoft.com/en-us/windows/win32/adschema/a-admincount)
- Protected Users restricts credential caching, authentication protocols and delegation for eligible accounts. [Protected Users security group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)

## KerberosRisk

- A service principal name identifies a service instance for Kerberos authentication. [servicePrincipalName](https://learn.microsoft.com/en-us/windows/win32/adschema/a-serviceprincipalname)
- The `userAccountControl` attribute includes a flag that disables Kerberos pre-authentication. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- The KDC uses `msDS-SupportedEncryptionTypes` when generating service tickets, and RC4 increases exposure to offline password cracking. [msDS-SupportedEncryptionTypes](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-supportedencryptiontypes), [Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- `pwdLastSet` stores the time an account password last changed. Microsoft's forest recovery procedure covers resetting the `krbtgt` password. [pwdLastSet](https://learn.microsoft.com/en-us/windows/win32/adschema/a-pwdlastset), [Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)

## Delegation

- The `userAccountControl` attribute stores delegation flags. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- `msDS-AllowedToDelegateTo` stores the target SPNs for constrained delegation. [msDS-AllowedToDelegateTo](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtodelegateto)
- `msDS-AllowedToActOnBehalfOfOtherIdentity` contains the security descriptor used to check which principals may act on behalf of other identities to services running as the account. [msDS-AllowedToActOnBehalfOfOtherIdentity](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity)
- `Get-ADDomainController -Filter` retrieves directory domain controller objects. [Get-ADDomainController](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomaincontroller)

## AccountHygiene

- `userAccountControl` includes flags for accounts that require no password and accounts whose passwords never expire. [userAccountControl](https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol)
- `Search-ADAccount -AccountInactive -TimeSpan` searches for accounts inactive for a specified interval. [Search-ADAccount](https://learn.microsoft.com/en-us/powershell/module/activedirectory/search-adaccount)
- `ms-DS-MachineAccountQuota` controls how many computer accounts a user can create in the domain. The default limit is ten, with exceptions for administrators and users with delegated create permissions. [ms-DS-MachineAccountQuota](https://learn.microsoft.com/en-us/windows/win32/adschema/a-ms-ds-machineaccountquota), [Default workstation join limit](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain)

## DangerousAcl

- The Active Directory provider exposes an `AD:` drive for reading directory ACLs with `Get-Acl`. [Active Directory provider ACL example](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932(v=ws.10))
- AdminSDHolder supplies the permissions template for protected directory accounts and groups. [Protected accounts and groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
- Active Directory rights distinguish broad access, DACL changes, ownership changes, writes and extended rights. [ActiveDirectoryRights](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights)
- The two replication rights govern replication of directory changes and replication of secret domain data. [DS-Replication-Get-Changes](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes), [DS-Replication-Get-Changes-All](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all)
- The password reset extended right permits resetting a password without the current password. [User-Force-Change-Password](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password)

## LapsCoverage

- Windows LAPS stores the scheduled expiration timestamp in `msLAPS-PasswordExpirationTime`. The corresponding legacy attribute is `ms-Mcs-AdmPwdExpirationTime`. [LAPS technical reference](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference)

## GpoSetting

- `Get-GPOReport -ReportType Xml` generates XML for one or all Group Policy objects in a domain. [Get-GPOReport](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport)
- LDAP server signing controls whether a domain controller accepts unsigned LDAP binds. [LDAP server signing](https://learn.microsoft.com/en-us/windows-server/identity/manage-ldap-signing-group-policy)
- LDAP server channel binding controls how domain controllers enforce channel binding tokens for LDAP authentication over TLS. [LDAP channel binding](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding)
- Separate SMB policies control whether servers and clients require signing. [SMB server signing](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always), [SMB client signing](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-client-digitally-sign-communications-always)
- Incoming NTLM restriction controls which accounts may authenticate with NTLM. The audit policy logs incoming requests for review. [Incoming NTLM traffic](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic)
- The domain NTLM exception list identifies servers exempt from domain NTLM authentication restrictions. [NTLM authentication in this domain](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-ntlm-authentication-in-this-domain)
- The LAN Manager hash storage policy governs whether Windows stores the LM hash on the next password change. [LAN Manager hash storage](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change)
- LAN Manager authentication level controls which LM, NTLM or NTLMv2 responses Windows sends or accepts. [LAN Manager authentication level](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level)
