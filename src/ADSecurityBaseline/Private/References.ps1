$script:ADSBReference = @{
    AdminCount        = 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-admincount'
    GroupMember       = 'https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroupmember'
    ProtectedUsers    = 'https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group'
    Uac               = 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol'
    KerberosRc4       = 'https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos'
    Krbtgt            = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password'
    Constrained       = 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtodelegateto'
    ResourceBased     = 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity'
    Inactive          = 'https://learn.microsoft.com/en-us/powershell/module/activedirectory/search-adaccount'
    MachineQuota      = 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-ms-ds-machineaccountquota'
    DirectoryRights   = 'https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights'
    Laps              = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference'
    GpoReport         = 'https://learn.microsoft.com/en-us/powershell/module/grouppolicy/get-gporeport'
    LdapSigning       = 'https://learn.microsoft.com/en-us/windows-server/identity/manage-ldap-signing-group-policy'
    LdapChannelBinding = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding'
    SmbSigning        = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always'
    SmbClientSigning  = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-client-digitally-sign-communications-always'
    NtlmIncoming      = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic'
    NtlmAudit         = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-audit-incoming-ntlm-traffic'
    NtlmExceptions    = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-add-server-exceptions-in-this-domain'
    LanManagerHash    = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change'
    LanManagerLevel   = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level'
}

$script:ADSBExtendedRight = @{
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = @{
        Name = 'DS-Replication-Get-Changes'
        Reference = 'https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes'
    }
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = @{
        Name = 'DS-Replication-Get-Changes-All'
        Reference = 'https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all'
    }
    '00299570-246d-11d0-a768-00aa006e0529' = @{
        Name = 'User-Force-Change-Password'
        Reference = 'https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password'
    }
}
