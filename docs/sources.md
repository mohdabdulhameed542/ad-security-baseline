# Sources

Fetched 2026-12-06 from learn.microsoft.com only. Each fact lists the page URL fetched that day. Anything not confirmed on a fetched page is listed in the last section and was left out of the main facts. Values marked "derived" are my arithmetic on a fetched value (for example hex to decimal), not text on the page. Placeholder domain: contoso.com.

## 1. Access model, Protected Users, AdminSDHolder

Enterprise access model
- URL: <https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model> (page dated 2026-11-10)
- Summary line 1: The enterprise access model has a control plane (centralized identity, plus network access control where it is the only option), a management plane (enterprise-wide IT management), and a data/workload plane (per-workload management and the business data and apps), plus separate user access and app access pathways and privileged access pathways.
- Summary line 2: It builds on and evolves the AD tier model: Tier 0 expands into the control plane, Tier 1 splits into management plane and data/workload plane, Tier 2 splits into user access and app access. Rule stated: enforce hierarchy so higher planes cannot be controlled from lower planes, and continuously audit for configuration issues that allow escalation.
- The page text says it "builds on the AD tier model"; it does not use the word "replaced" but describes the old tiers mapping into the new planes.

Protected Users group
- URL: <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group>
- Global security group; well-known SID S-1-5-21-domain-525; default container CN Users; default members none; not protected by AdminSDHolder; Domain Global type.
- Requirements: domain functional level Windows Server 2012 R2 or later; client hosts Windows 10, Windows 11, or Windows Server 2012 R2 or later with latest updates.
- Members can only use Kerberos with AES; AES keys must exist for the account (password must have been changed on a DC at Windows Server 2008 or later level, otherwise the account may lock out).
- Device protections for a signed-in member: CredSSP and Windows Digest do not cache plaintext credentials; NTLM does not cache plaintext or NT one-way function; Kerberos stops creating DES or RC4 keys and does not cache long-term keys after the initial TGT; no cached verifier at sign-in, so no offline sign-in.
- Domain controller protections for members: cannot use NTLM authentication; cannot use DES or RC4 in Kerberos pre-authentication; cannot use unconstrained or constrained delegation; TGT lifetime and renewal are fixed at 240 minutes (4 hours).
- Guidance on the page: never add service accounts or computer accounts to the group; do not add members of highly privileged groups such as Enterprise Admins or Domain Admins until tested, because of lockout risk.
- The built-in domain Administrator (RID 500) is always exempt from authentication policies.
- Operational logs (disabled by default) are under Applications and Services Logs, Microsoft, Windows, Authentication: ProtectedUser-Client, ProtectedUserFailures-DomainController, ProtectedUserSuccesses-DomainController.

AdminSDHolder, SDProp, adminCount
- URL for AdminSDHolder and SDProp: <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory>
- AdminSDHolder is an object at CN AdminSDHolder, CN System, DC contoso, DC com. It holds template permissions for protected accounts and groups in the domain.
- SDProp runs every 60 minutes by default on the PDC Emulator. It resets the ACL on protected accounts and groups to match AdminSDHolder. Inheritance is disabled on protected objects.
- The interval can be changed via the AdminSDProtectFrequency DWORD under HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters on the PDCE, range 60 to 7200 seconds.
- Protected accounts and groups listed on that page: Account Operators, Administrator, Administrators, Backup Operators, Domain Admins, Domain Controllers, Enterprise Admins, Enterprise Key Admins, Key Admins, Krbtgt, Print Operators, Read-only Domain Controllers, Replicator, Schema Admins, Server Operators.
- URL for adminCount: <https://learn.microsoft.com/en-us/windows/win32/adschema/a-admincount>
- adminCount (ldapDisplayName adminCount): indicates an object has had its ACL changed to a more secure value by the system because it was a member (directly or transitively) of an administrative group. Set by the system when an object is added to an administrative group; used on Group and User classes.
- Not stated on the fetched pages: that the system does not clear adminCount when membership is removed (see unconfirmed list).

## 2. Cmdlets confirmed on reference pages (Windows Server 2025 moniker pages fetched; 2016, 2019, 2022 versions are linked from each)

Get-ADUser
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser>
- Three parameter sets: Filter (parameter -Filter), Identity, LdapFilter (parameter -LDAPFilter). -Properties (String array, alias Property) and -SearchBase are present; also -SearchScope (Base, OneLevel, Subtree), -Server, -Credential, -ResultPageSize (default 256), -ResultSetSize.
- Returns a default property set only; extra attributes need -Properties; -Properties with an asterisk returns everything; non-default attributes must be named by LDAP display name.
- The -Filter parameter uses PowerShell expression syntax; operators include -eq -ne -like -notlike -band -bor -recursivematch and join operators -and -or and -not. Wildcards other than asterisk are not supported in -Filter.
- LDAP matching rule OID 1.2.840.113556.1.4.803 appears in the page example for an LDAP filter on userAccountControl (bit test for the disabled flag).
- SearchBase set to an empty string and connected to a Global Catalog port searches all partitions; empty string without a GC port is an error.

Get-ADComputer
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adcomputer>
- Same three parameter sets and same parameters: -Filter, -LDAPFilter, -Properties, -SearchBase, -SearchScope, -Server, -ResultSetSize. Returns default properties only. The example output lists TrustedForDelegation, TrustedToAuthForDelegation, PasswordNotRequired, DoesNotRequirePreAuth, UseDESKeyOnly, servicePrincipalName, LastLogonDate, OperatingSystem as available properties.

Get-ADGroupMember
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember>
- Parameters: -Identity (required, position 0), -Recursive (switch), -Partition, -Server, -Credential, -AuthType. Output type is ADPrincipal (users, computers, groups).
- -Recursive returns all members in the hierarchy that do not themselves contain child objects (nested groups are expanded, group objects are not returned). If the group has no members, nothing is returned.
- Notes on the page: does not work with an AD snapshot; does not work when a group has members in a different forest whose AD Web Services is not running.

Get-ADObject
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adobject>
- Parameters: -Filter, -LDAPFilter, -Identity (DN or GUID), -SearchBase, -SearchScope, -Properties, -IncludeDeletedObjects (adds LDAP controls Show Deleted Objects 1.2.840.113556.1.4.417 and Show Deactivated Links 1.2.840.113556.1.4.2065), -Server, -ResultPageSize, -ResultSetSize.
- Page examples use SearchBase CN Configuration, DC contoso, DC com style paths.

Get-ADDomain
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomain>
- Parameter sets Current (-Current LocalComputer or LoggedOnUser) and Identity. Also -Server, -Credential.
- Example output properties confirmed: DomainMode, DomainSID, NetBIOSName, DNSRoot, PDCEmulator, RIDMaster, InfrastructureMaster, ReplicaDirectoryServers, ReadOnlyReplicaDirectoryServers, LinkedGroupPolicyObjects, ComputersContainer, UsersContainer, DistinguishedName, Forest, ChildDomains, ParentDomain.
- Does not work with AD LDS.

Get-ADForest
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adforest>
- Parameter sets Current (-Current LocalComputer or LoggedOnUser) and Identity. Example output properties confirmed: ForestMode, SchemaMaster, DomainNamingMaster, Domains, GlobalCatalogs, Sites, RootDomain, ApplicationPartitions, SPNSuffixes, UPNSuffixes.
- The page example shows enumerating all DCs with the domains list piped into Get-ADDomainController with -Filter and -Server.

Get-ADDefaultDomainPasswordPolicy
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addefaultdomainpasswordpolicy>
- Parameters: -Current (LocalComputer or LoggedOnUser, position 1), -Identity (domain DN, GUID, SID, DNS name or NetBIOS name), -Server. Returns an ADDefaultDomainPasswordPolicy object. Does not work with AD LDS.
- The specific property names of the returned object are not listed on this page (see unconfirmed list).

Get-ADFineGrainedPasswordPolicy
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adfinegrainedpasswordpolicy>
- Parameters: -Filter, -LDAPFilter, -Identity (DN or GUID per the page), -Properties, -SearchBase, -Server.
- Default output properties confirmed in the examples: Name, AppliesTo, ComplexityEnabled, LockoutDuration, LockoutObservationWindow, LockoutThreshold, MaxPasswordAge, MinPasswordAge, MinPasswordLength, PasswordHistoryCount, Precedence, ReversibleEncryptionEnabled. Backing attributes shown in the -Properties output include msDS-PSOAppliesTo and msDS-PasswordSettingsPrecedence. Class is msDS-PasswordSettings; objects live in CN Password Settings Container, CN System.

Get-ADServiceAccount
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adserviceaccount>
- Gets managed service accounts and group managed service accounts. Parameters: -Filter, -LDAPFilter, -Identity, -Properties, -SearchBase, -Server. Example filters on HostComputers. Object class shown: msDS-ManagedServiceAccount; default container CN Managed Service Accounts. Does not work with AD LDS.

Search-ADAccount
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/search-adaccount>
- Each switch is its own parameter set and is mandatory in that set: -AccountDisabled, -AccountExpired, -AccountExpiring, -AccountInactive, -LockedOut, -PasswordExpired, -PasswordNeverExpires. These cannot be combined in one call.
- -TimeSpan and -DateTime apply to -AccountInactive and -AccountExpiring. TimeSpan format is days dot hours colon minutes colon seconds, for example 90.00:00:00 for 90 days.
- -AccountInactive depends on the lastLogonTimestamp style replicated attribute and only works at domain functional level Windows Server 2003 or higher.
- Filters: -UsersOnly, -ComputersOnly, -SearchBase, -SearchScope, -Server, -ResultSetSize. Output type ADAccount.

Get-ADDomainController
- URL: <https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomaincontroller>
- Parameter sets: Identity (default), DiscoverByService (-Discover, -Service PrimaryDC GlobalCatalog KDC TimeService ReliableTimeService ADWS, -SiteName, -DomainName, -ForceDiscover, -NextClosestSite, -AvoidSelf, -Writable), and Filter (-Filter).
- There is no -Properties and no -LDAPFilter on this cmdlet; the page states an LDAP query string cannot be used. With -Identity or -Filter it returns all properties of the DC object; with -Discover it returns a default set.
- With -Discover the Name and HostName semantics differ from -Identity and -Filter (second DCLocator call; Name may be unset if WINS is unavailable).

Get-Acl with the AD: drive
- Cmdlet page: <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl> (Windows only). Parameters: -Path (wildcards allowed), -LiteralPath, -InputObject, -Audit, -Filter, -Include, -Exclude. The page documents FileSystem and Registry providers only and does not mention the AD: drive.
- AD: drive usage is confirmed on a legacy Windows Server 2008 R2 page: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932> (the Learn URL carries a version suffix in parentheses, ws.10 for Windows Server 2008 R2; the equals sign in that suffix is omitted here, so add it back when opening the link)
- That page states AD is the Active Directory PowerShell drive provided by the Active Directory module, and shows the pattern: Get-Acl on a path like AD:\CN TempUser, CN Users, DC contoso, DC com, then read the Access property, selecting IdentityReference and AccessControlType.
- Treat the AD: drive path form as confirmed by that legacy page only; note that the ActiveDirectory module must be loaded for the drive to exist (stated on the page as the module provides the drive).

Get-GPOReport
- URL: <https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport>
- Module GroupPolicy. Parameter sets: ByGUID (-Guid), ByName (-Name), ReportAll (-All, mandatory in that set). -ReportType is mandatory with accepted values Xml and Html (case insensitive). Optional: -Path (file path; if omitted the report is printed to the display), -Domain (FQDN, alias DomainName), -Server (alias DC; if omitted the PDC emulator is contacted).
- Page example for all GPOs: parameters All, Domain contoso.com style, Server, ReportType XML, Path to a single output xml file. One combined file is written for all GPOs.
- Report content includes details, links, security filtering, WMI filtering, delegation, computer and user configuration.

## 3. Kerberos hardening facts

userAccountControl flags
- URL: <https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol>
- Attribute userAccountControl, 4 bytes, OID 1.2.840.113556.1.4.8, indexed, in Global Catalog, single valued.
- Flags (hex, with decimal derived by me):
  - ADS_UF_ACCOUNTDISABLE 0x2 (2)
  - ADS_UF_PASSWD_NOTREQD 0x20 (32)
  - ADS_UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED 0x80 (128)
  - ADS_UF_NORMAL_ACCOUNT 0x200 (512)
  - ADS_UF_WORKSTATION_TRUST_ACCOUNT 0x1000 (4096)
  - ADS_UF_SERVER_TRUST_ACCOUNT 0x2000 (8192)
  - ADS_UF_DONT_EXPIRE_PASSWD 0x10000 (65536)
  - ADS_UF_SMARTCARD_REQUIRED 0x40000 (262144)
  - ADS_UF_TRUSTED_FOR_DELEGATION 0x80000 (524288): service account is trusted for Kerberos delegation; any such service can impersonate a client.
  - ADS_UF_NOT_DELEGATED 0x100000 (1048576): the user context is not delegated to a service even if the service account is trusted for delegation.
  - ADS_UF_USE_DES_KEY_ONLY 0x200000 (2097152)
  - ADS_UF_DONT_REQUIRE_PREAUTH 0x400000 (4194304): no Kerberos pre-authentication required.
  - ADS_UF_PASSWORD_EXPIRED 0x800000 (8388608): system-computed from pwdLastSet and policy.
  - ADS_UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION 0x1000000 (16777216): protocol transition delegation; page calls it security sensitive.
- The page text for 0x10 calls it ADS_UF_LOCKOUT (currently locked out); the page lists no 0x10 flag called PASSWORD_NOT_REQUIRED, which is 0x20.

msDS-AllowedToDelegateTo
- URL: <https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtodelegateto>
- ldapDisplayName msDS-AllowedToDelegateTo; multi-valued Unicode string list of SPNs; set on service accounts (user or computer, class Organizational-Person); configures constrained delegation; OID 1.2.840.113556.1.4.1787.

msDS-AllowedToActOnBehalfOfOtherIdentity
- URL: <https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity>
- ldapDisplayName msDS-AllowedToActOnBehalfOfOtherIdentity; syntax NT security descriptor; single valued; used in access checks to decide whether a requestor may act on behalf of other identities to services running as this account (resource-based constrained delegation); introduced in Windows Server 2012; OID 1.2.840.113556.1.4.2182.
- The security descriptor needs to be parsed to list principals (page confirms syntax NT-Sec-Desc only).

msDS-SupportedEncryptionTypes
- Attribute page: <https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-supportedencryptiontypes> (OID 1.2.840.113556.1.4.1963; the KDC uses it when issuing service tickets; classes User and Trusted-Domain).
- Bit values page: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos> (updated 2026-04-13). Table confirmed: 0x1 DES_CBC_CRC, 0x2 DES_CBC_MD5, 0x4 RC4, 0x8 AES 128, 0x10 AES 256. Value 0 means not defined, defaults to RC4_HMAC_MD5. Value 0x18 (24) is AES128 plus AES256. 0x1F (31) is all five.
- Sample from that page: msDS-SupportedEncryptionTypes of 28 (0x1C) is RC4 plus AES128 plus AES256; 0x4 alone means only RC4 is configured.
- Event log values shown there are processed values: on Windows Server 2022 and earlier the event shows DES and RC4 regardless of the stored value; from Windows Server 2025 only AES-SHA1 and stronger are shown.

servicePrincipalName on user accounts
- URL: <https://learn.microsoft.com/en-us/windows/win32/adschema/a-serviceprincipalname>
- ldapDisplayName servicePrincipalName; multi-valued Unicode string; indexed; in Global Catalog; class User in the schema listing (computers inherit through User).
- Kerberoasting exposure text: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos> describes Kerberoasting as capturing service tickets and cracking them offline, and says RC4 default encryption type can be abused for it. The page does not itself say "user accounts with an SPN" in those words; the user-account SPN link is my inference from how service tickets are issued for SPN accounts, so treat it as a lead, not a Learn quote.
- The same page says no msDS-SupportedEncryptionTypes value is needed for user accounts without an SPN.

Reset krbtgt password
- URL: <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password>
- Applies to writable DCs, not RODCs. RODC krbtgt accounts are named krbtgt_number and should not be deleted if recovering an RODC.
- Reset the password twice. Wait 10 hours between resets (default Maximum lifetime for user ticket and for service ticket); if those policy values were changed, wait longer than the configured value.
- krbtgt password history value is 2, so two resets clear old passwords.
- The password typed is not significant, the system generates a strong password.
- Custom password filters (for example passfilt.dll) can cause an error on reset.
- The page is a forest recovery procedure; it is not a periodic rotation policy page.
- Replication wait: the page ties the wait to ticket lifetime (10 hours default), not to a replication interval value. Also confirm replication to all DCs before the second reset is common practice but not stated on this page.

RC4 deprecation in Kerberos
- URL: <https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos> (updated 2026-04-13)
- Windows updates on or after November 8, 2022 (CVE-2022-37966) changed the Kerberos default to AES-SHA1 instead of RC4 for accounts where an encryption type was not explicitly set.
- Dated statement from the page: Microsoft plans to disable RC4 use as the default assumed supported encryption type for AD domain controllers by the end of the second quarter of 2026. The page links to support article 5073381 about KDC usage of RC4 for service account ticket issuance (CVE-2026-20833). I did not fetch that support.microsoft.com article (outside the allowed sources).
- Starting with Windows Server 2025, domain controllers do not issue RC4 TGTs.
- Registry option to disable RC4 on DCs: key HKEY_LOCAL_MACHINE\System\CurrentControlSet\services\KDC, value DefaultDomainSupportedEncTypes, REG_DWORD, data 0x18 (AES128 plus AES256 only).
- When msDS-SupportedEncryptionTypes is not defined on an account, the KDC applies DefaultDomainSupportedEncTypes.
- Detection events on KDCs: 4768 (TGT) and 4769 (service ticket); fields include MSDS-SupportedEncryptionTypes, Available Keys, Advertized Etypes, Session Encryption Type. Ticket type values: 0x11 AES128, 0x12 AES256, 0x17 RC4-HMAC, 0x18 RC4-HMAC-EXP, 0x1 and 0x3 DES.
- Group policy name for client-side configuration: Network security: Configure encryption types allowed for Kerberos (Computer Configuration, Windows Settings, Security Settings, Local Policies, Security Options). Policy reference page: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-configure-encryption-types-allowed-for-kerberos> (archived). Options on that page: DES_CBC_CRC, DES_CBC_MD5, RC4_HMAC_MD5, AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types. DES is not supported by default on Windows 7, Server 2008 R2 and later.
- Microsoft open source helper scripts named on the page: List-AccountKeys.ps1 and Get-KerbEncryptionUsage.ps1 in the Microsoft Kerberos-Crypto GitHub repository (not fetched).

## 4. Privileged groups and well-known SIDs

- Source: <https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids> (updated 2025-10-01). The page gives domain-relative RIDs in hex; decimal is derived by me.
- Domain Admins: RID 0x200 (512). Page name: DOMAIN_GROUP_RID_ADMINS. Example SID with domain placeholder: S-1-5-21-domain-512 (the Get-ADGroupMember page also shows a Domain Admins SID ending in 512).
- Schema Admins: RID 0x206 (518).
- Enterprise Admins: RID 0x207 (519). The Get-ADGroupMember page shows an Enterprise Admins SID ending in 519.
- Page entry DOMAIN_GROUP_RID_POLICY_ADMINS: RID 0x208 (520), described as the policy administrators group. The page does not name it Group Policy Creator Owners; the mapping of 520 to Group Policy Creator Owners is not stated on the page (see unconfirmed list).
- Protected Users: RID 0x20D (525); also stated in the Protected Users page as S-1-5-21-domain-525.
- Key Admins: RID 0x20E (526).
- Enterprise Key Admins: RID 0x20F (527).
- Built-in domain Administrator user: RID 0x1F4 (500). Guest: 0x1F5 (501).
- Domain Controllers group: RID 0x204 (516). Read-only domain controllers: 0x209 (521). Enterprise read-only domain controllers: 0x1F2 (498). Cloneable domain controllers: 0x20A (522). Certificate publishers entry DOMAIN_GROUP_RID_CERT_ADMINS: 0x205 (517).
- Built-in local-domain groups, with string SIDs given on the page:
  - Administrators: S-1-5-32-544
  - Account Operators: S-1-5-32-548
  - Server Operators (DOMAIN_ALIAS_RID_SYSTEM_OPS): S-1-5-32-549
  - Print Operators: S-1-5-32-550
  - Backup Operators: S-1-5-32-551
  - Replicator: S-1-5-32-552
  - Pre-Windows 2000 Compatible Access: S-1-5-32-554
  - Remote Desktop Users: S-1-5-32-555
  - Hyper-V Administrators: S-1-5-32-578
- Account Operators, Server Operators and Print Operators are described on the page as existing only on systems running server operating systems.
- Protected-by-AdminSDHolder list from the Appendix C page (see section 1) includes: Account Operators, Administrator, Administrators, Backup Operators, Domain Admins, Domain Controllers, Enterprise Admins, Enterprise Key Admins, Key Admins, Krbtgt, Print Operators, Read-only Domain Controllers, Replicator, Schema Admins, Server Operators. Group Policy Creator Owners and DnsAdmins are not in that list.

## 5. Dangerous ACL rights

ActiveDirectoryRights enumeration
- URL: <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights>
- Flags enum with values: CreateChild 1, DeleteChild 2, ListChildren 4, Self 8, ReadProperty 16, WriteProperty 32, DeleteTree 64, ListObject 128, ExtendedRight 256, Delete 65536, ReadControl 131072, GenericExecute 131076, GenericWrite 131112, GenericRead 131220, WriteDacl 262144, WriteOwner 524288, GenericAll 983551, Synchronize 1048576, AccessSystemSecurity 16777216.
- GenericAll: create or delete children, delete a subtree, read and write properties, examine children and the object, add and remove the object from the directory, and read or write with an extended right.
- GenericWrite: read permissions, write all properties, perform all validated writes.
- WriteDacl: modify the DACL in the object security descriptor.
- WriteOwner: take ownership of the object (user must be a trustee; cannot transfer ownership to others).
- ExtendedRight (256): a customized control access right; the page points to the Extended Rights list and Control Access Rights articles.

Extended rights with rightsGuid
- DS-Replication-Get-Changes: display name Replicating Directory Changes; Rights-GUID 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2; applies to Domain-DNS, Configuration, DMD; page description: right needed to replicate changes from a given naming context. URL: <https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes>
- DS-Replication-Get-Changes-All: display name Replicating Directory Changes All; Rights-GUID 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2; applies to Domain-DNS, Configuration, DMD; page description: control access right that allows the replication of secret domain data. URL: <https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all>
- User-Force-Change-Password: display name Reset Password; Rights-GUID 00299570-246d-11d0-a768-00aa006e0529; applies to User, Computer, inetOrgPerson (and ms-DS-Managed-Service-Account from Server 2008 R2); permits resetting a password on a user account without knowing the current one. URL: <https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password>
- Both replication rights are the pair behind DCSync-style exposure when held together by a non-DC principal on the domain naming context head. The page statements above are Learn text; the DCSync label is common industry usage and is not on those pages.

## 6. LAPS

- Schema page: <https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference>
- Windows LAPS attributes on the computer object (added by Update-LapsADSchema):
  - msLAPS-PasswordExpirationTime: 64-bit integer, scheduled password expiration time in UTC; OID 1.2.840.113556.1.6.44.1.1; SearchFlags 0.
  - msLAPS-Password: Unicode string holding a clear-text JSON string with keys n (account name), t (UTC update time as 64-bit hex), p (clear-text password); OID 1.2.840.113556.1.6.44.1.2; SearchFlags 904 (confidential, RODC filtered, never value audit, preserve on delete).
  - msLAPS-EncryptedPassword: byte string, encrypted current password; OID 1.2.840.113556.1.6.44.1.3.
  - msLAPS-EncryptedPasswordHistory: multi-valued byte string of older encrypted passwords.
  - msLAPS-EncryptedDSRMPassword and msLAPS-EncryptedDSRMPasswordHistory: DSRM account password and history on domain controllers.
  - msLAPS-CurrentPasswordVersion: binary GUID; only with the Windows Server 2025 forest schema; not added by Update-LapsADSchema.
- Extended right ms-LAPS-Encrypted-Password-Attributes, rights GUID f3531ec6-6330-4f8e-8d39-7a671fbac605, valid accesses 48 (read property plus write property).
- Mapping from the same page, Windows LAPS to legacy: msLAPS-PasswordExpirationTime maps to ms-Mcs-AdmPwdExpirationTime; msLAPS-Password maps to ms-Mcs-AdmPwd; the encrypted and history attributes have no legacy equivalent.
- Audit logic implied by those facts: a computer is covered by LAPS if either msLAPS-PasswordExpirationTime or ms-Mcs-AdmPwdExpirationTime has a value (my inference from the mapping table).
- Get-LapsADPassword: <https://learn.microsoft.com/en-us/powershell/module/laps/get-lapsadpassword> (module LAPS). Parameters: -Identity (required; accepts DN starting CN, sAMAccountName ending with dollar, DNS host name, or name), -Domain, -DomainController, -Credential, -DecryptionCredential, -IncludeHistory, -AsPlainText, -Port, -RecoveryMode. Default returns the password as a SecureString. Output properties in examples: ComputerName, DistinguishedName, Account, Password, PasswordUpdateTime, ExpirationTimestamp, Source, DecryptionStatus, AuthorizedDecryptor. Source values in examples: CleartextPassword, EncryptedPassword, EncryptedPasswordHistory, EncryptedDSRMPassword, LegacyLapsCleartextPassword.
- This cmdlet retrieves the actual password; a read-only audit that only checks coverage should read the expiration attributes instead and avoid calling it. That design point is my advice, not Learn text.
- Overview page: <https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview> (updated 2026-10-12). Windows LAPS is available on Windows 11 23H2 and later, Windows 10 and Windows Server 2019 and 2022 with the April 11, 2023 update or later, and Windows Server 2025. Legacy Microsoft LAPS is deprecated as of Windows 11 23H2 and later; newer OS versions block its MSI. Legacy emulation mode stores passwords only in clear text and has no encryption or history.

## 7. GPO security settings and registry values

All of these are under Computer Configuration, Windows Settings, Security Settings, Local Policies, Security Options unless noted.

- Domain controller: LDAP server signing requirements
  - URL: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/domain-controller-ldap-server-signing-requirements> (archived page, applies to Windows Server)
  - Values: None, Require signature, Not defined. Recommended: Require signature. Default effective on DCs: None. Does not affect LDAP simple bind over SSL on port 636. If signing is required, unsigned simple binds on port 389 are rejected. Registry value name is not given on this page.
- Domain controller: LDAP server channel binding token requirements
  - URL: <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding> (page dated 2026-10-02)
  - Registry value LdapEnforceChannelBinding (key path not given on the page). Values: 0 Never, 1 When supported, 2 Always. Applies only to TLS-secured SASL sessions.
  - Defaults: Windows Server 2025 and later default to When supported; Windows Server 2022 and earlier default to Never. Audit events 3039, 3040, 3041, 3074, 3075 in Applications and Services Logs, Directory Service. Event 3040 and 3041 appear when the policy is Never.
- Microsoft network server: Digitally sign communications (always)
  - URL: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always>
  - Registry value mentioned on the page: RequireSecuritySignature. Values: Enabled, Disabled. Recommended: Enabled. Defaults: Default Domain Controller Policy Enabled; DC effective Enabled; member server and client effective Disabled.
  - The page says the companion setting is Microsoft network client: Digitally sign communications (always). It says Microsoft does not recommend the if-client-agrees or if-server-agrees variants nor the EnableSecuritySignature registry value, as they only affect SMBv1.
- Network security: Do not store LAN Manager hash value on next password change
  - URL: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change>
  - Values: Enabled, Disabled, Not defined. Recommended: Enabled. Effective default on current Windows is Enabled. Users must change passwords for existing LM hashes to be removed. The page does not give the registry value name (see unconfirmed list).
- Network security: LAN Manager authentication level
  - URL: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level>
  - Registry location given: HKLM\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel
  - Values: 0 Send LM and NTLM responses; 1 Send LM and NTLM, use NTLMv2 session security if negotiated; 2 Send NTLM response only; 3 Send NTLMv2 response only; 4 Send NTLMv2 response only, refuse LM; 5 Send NTLMv2 response only, refuse LM and NTLM. Recommended: Send NTLMv2 response only (level 3 on the page countermeasure text; levels 4 and 5 are stricter, set on DCs to refuse). Effective default on servers: Send NTLMv2 response only.
- Network security: Restrict NTLM: Incoming NTLM traffic
  - URL: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic>
  - Values: Allow all, Deny all domain accounts, Deny all accounts, Not defined (same as Allow all). Audit companion: Network security: Restrict NTLM: Audit Incoming NTLM traffic. Operational log: Applications and Services Logs, Microsoft, Windows, NTLM. Related setting: Network security: Restrict NTLM: Add server exceptions in this domain. Registry value names are not on the page.
- Kerberos encryption policy name: Network security: Configure encryption types allowed for Kerberos (see section 3).
- Reading GPO settings through Get-GPOReport XML is the route for these checks; mapping of each policy to its XML element name was not verified on Learn.

## 8. Machine account quota

- Attribute page: <https://learn.microsoft.com/en-us/windows/win32/adschema/a-ms-ds-machineaccountquota>
- ldapDisplayName ms-DS-MachineAccountQuota; the number of computer accounts a user is allowed to create in a domain; stored on the domain object (class Sam-Domain), so read it from the domain naming context head, for example DC contoso, DC com; 4 bytes; updating requires domain administrator; OID 1.2.840.113556.1.4.1411.
- Default value page: <https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain> (updated 2026-02-18). Text: authenticated users can join 10 machine accounts to the domain by default.
- Not restricted by the quota: members of Administrators or Domain Administrators, and users with delegated permission to create computer accounts on containers.
- The page notes ms-DS-CreatorSID on machine accounts shows who created them.
- Both Learn pages describe this attribute; neither says "set to 0 as a hardening step". The hardening recommendation is not Learn text.

## Not confirmed (left out of the facts above)

- Cmdlet returned property names of Get-ADDefaultDomainPasswordPolicy (page lists none).
- Get-Acl AD: drive on a current Learn page (only on the legacy 2008 R2 page; Get-Acl cmdlet page does not mention it).
- DnsAdmins group: no RID or SID (it is a domain local group with no fixed RID); not on the well-known SIDs page.
- Group Policy Creator Owners by name on a Learn page (RID 520 appears as policy administrators group only).
- RID 502 for krbtgt on the well-known SIDs page (not listed there).
- That adminCount is not cleared automatically when membership ends (not stated).
- Registry value names for LDAP server signing (LDAPServerIntegrity) and for the NoLMHash setting; Restrict NTLM registry value names. None given on the fetched Learn pages.
- Microsoft guidance requiring a specific replication wait between krbtgt resets beyond the 10 hour ticket lifetime rule.
- Full text of the RC4 enforcement timeline in support articles 5073381 and 5021131 (outside allowed sources; only the Learn statement is quoted above).
- CIS benchmark naming: not fetched (cisecurity.org not needed for any fact above). Plan to cite it only by name, "CIS Microsoft Windows Server Benchmark", without copying content, and confirm the exact current benchmark title on cisecurity.org before publishing.
