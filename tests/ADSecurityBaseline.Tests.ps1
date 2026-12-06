BeforeAll {
    . "$PSScriptRoot/Stubs.ps1"
    Import-Module -Name "$PSScriptRoot/../src/ADSecurityBaseline/ADSecurityBaseline.psd1" -Force
    $script:domain = [pscustomobject]@{
        Name = 'contoso'; DNSRoot = 'contoso.com'; Forest = 'contoso.com'
        DistinguishedName = 'DC=contoso,DC=com'; DomainSID = 'S-1-5-21-1-2-3'; PDCEmulator = 'contoso.com'
    }
    $script:privGroup = [pscustomobject]@{ Name = 'Renamed admin group'; DistinguishedName = 'CN=Renamed admin group,DC=contoso,DC=com' }
    $script:protectedGroup = [pscustomobject]@{ Name = 'Renamed protected group'; DistinguishedName = 'CN=Renamed protected group,DC=contoso,DC=com' }

    function Get-TestAccount {
        param([string]$Name, [int]$Rid, [int]$Uac = 0x200, [string]$Class = 'user')
        [pscustomobject]@{
            Name = $Name; DistinguishedName = "CN=$Name,DC=contoso,DC=com"
            SID = "$($script:domain.DomainSID)-$Rid"; ObjectClass = $Class; userAccountControl = $Uac
            adminCount = $null; servicePrincipalName = $null; 'msDS-SupportedEncryptionTypes' = $null
            'msDS-AllowedToDelegateTo' = $null; 'msDS-AllowedToActOnBehalfOfOtherIdentity' = $null
        }
    }
}

AfterAll {
    foreach ($name in 'Get-ADDomain', 'Get-ADForest', 'Get-ADObject', 'Get-ADGroupMember', 'Get-ADUser', 'Get-ADComputer', 'Get-ADDomainController', 'Search-ADAccount', 'Get-GPOReport') {
        Remove-Item -LiteralPath "Function:\$name" -ErrorAction SilentlyContinue
    }
}

Describe 'RSAT runtime checks' {
    It 'reports the missing ActiveDirectory module before querying the domain' {
        Mock -CommandName Get-Command -ModuleName ADSecurityBaseline -MockWith { throw 'Module unavailable.' } -ParameterFilter { $Name -eq 'ActiveDirectory\Get-ADDomain' }
        Mock -CommandName Get-Module -ModuleName ADSecurityBaseline -MockWith {} -ParameterFilter { $ListAvailable -and $Name -eq 'ActiveDirectory' }
        { Get-ADSBLapsCoverage } | Should -Throw '*ActiveDirectory RSAT module is required*'
    }

    It 'reports the missing GroupPolicy module before querying GPOs' {
        Mock -CommandName Get-Command -ModuleName ADSecurityBaseline -MockWith { throw 'Module unavailable.' } -ParameterFilter { $Name -eq 'GroupPolicy\Get-GPOReport' }
        Mock -CommandName Get-Module -ModuleName ADSecurityBaseline -MockWith {} -ParameterFilter { $ListAvailable -and $Name -eq 'GroupPolicy' }
        $row = Get-ADSBGpoSetting
        $row.Status | Should -Be 'Error'
        $row.Detail | Should -Match 'GroupPolicy RSAT module is required'
    }
}

Describe 'Audit checks' {
    BeforeEach {
        Mock -CommandName Test-ADSBDependency -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Get-ADDomain -ModuleName ADSecurityBaseline -MockWith { $script:domain }
        Mock -CommandName Get-ADForest -ModuleName ADSecurityBaseline -MockWith { [pscustomobject]@{ RootDomain = 'contoso.com' } }
        Mock -CommandName Get-ADObject -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Get-ADObject -ModuleName ADSecurityBaseline -MockWith { $script:privGroup } -ParameterFilter { $LDAPFilter -like '*\00\02\00\00*' }
        Mock -CommandName Get-ADObject -ModuleName ADSecurityBaseline -MockWith { $script:protectedGroup } -ParameterFilter { $LDAPFilter -like '*\0d\02\00\00*' }
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Get-ADDomainController -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Search-ADAccount -ModuleName ADSecurityBaseline -MockWith {}
    }

    It 'resolves renamed groups by SID, expands members, and checks enabled accounts and adminCount' {
        $script:review = Get-TestAccount -Name 'Operator' -Rid 1100
        $script:protected = Get-TestAccount -Name 'Protected' -Rid 1101
        $script:disabled = Get-TestAccount -Name 'Disabled' -Rid 1102 -Uac 0x202
        $script:stale = Get-TestAccount -Name 'Former operator' -Rid 1103
        $script:stale.adminCount = 1
        $script:review.adminCount = 1
        $script:dc = Get-TestAccount -Name 'DC01' -Rid 1000 -Class computer -Uac 0x82000
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith { $script:review; $script:protected; $script:disabled; $script:dc } -ParameterFilter { $Identity -eq $script:privGroup.DistinguishedName }
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith { $script:protected } -ParameterFilter { $Identity -eq $script:protectedGroup.DistinguishedName }
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:review; $script:protected; $script:disabled } -ParameterFilter { $Filter -eq '*' }
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:stale; $script:review } -ParameterFilter { $LDAPFilter -eq '(adminCount=*)' }
        Mock -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -MockWith { $script:dc } -ParameterFilter { $Filter -eq '*' }

        $rows = @(Get-ADSBPrivilegedGroupMember)
        $rows | Should -HaveCount 6
        @($rows | Where-Object Severity -eq 'Information') | Should -HaveCount 4
        ($rows | Where-Object Severity -eq 'Review').ObjectName | Should -Be @('Operator', 'Former operator')
        ($rows | Where-Object Severity -eq 'Review').Reference | Should -Match '^https://learn\.microsoft\.com/'
        @($rows | Where-Object { $_.ObjectName -eq 'DC01' -and $_.Severity -eq 'Review' }) | Should -BeNullOrEmpty
        Should -Invoke -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -Times 2 -Exactly -ParameterFilter { $Recursive -and $Server -eq 'contoso.com' }
    }

    It 'resolves forest-wide groups against the root domain on a child-domain run' {
        Mock -CommandName Get-ADDomain -ModuleName ADSecurityBaseline -MockWith { $script:domain } -ParameterFilter { $Identity -eq 'contoso.com' }
        Mock -CommandName Get-ADDomain -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ DNSRoot = 'child.contoso.com'; Forest = 'contoso.com'; DistinguishedName = 'DC=child,DC=contoso,DC=com'; DomainSID = 'S-1-5-21-4-5-6'; PDCEmulator = 'child.contoso.com' }
        } -ParameterFilter { $Current -eq 'LocalComputer' }
        Mock -CommandName Get-ADObject -ModuleName ADSecurityBaseline -MockWith { $script:privGroup } -ParameterFilter { $Server -eq 'contoso.com' -and $LDAPFilter -like '*\07\02\00\00*' }
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith { Get-TestAccount -Name 'Forest operator' -Rid 1110 } -ParameterFilter { $Server -eq 'contoso.com' }
        $rows = @(Get-ADSBPrivilegedGroupMember)
        $rows | Should -HaveCount 1
        $rows[0].Detail | Should -Match '\(contoso\.com\)'
        Should -Invoke -CommandName Get-ADObject -ModuleName ADSecurityBaseline -Times 1 -Exactly -ParameterFilter { $Server -eq 'contoso.com' -and $SearchBase -eq 'DC=contoso,DC=com' -and $LDAPFilter -like '*\07\02\00\00*' }
    }

    It 'reports Kerberos flags, service ticket exposure, stored weak bits, and krbtgt age found by RID 502 after a rename' {
        $script:weak = Get-TestAccount -Name 'Service' -Rid 1120 -Uac 0x400200
        $script:weak.servicePrincipalName = 'host/example.com'
        $script:weak.'msDS-SupportedEncryptionTypes' = 0x1F
        $script:unset = Get-TestAccount -Name 'Unset' -Rid 1121
        $script:unset.servicePrincipalName = 'host/contoso.com'
        $script:zero = Get-TestAccount -Name 'Zero' -Rid 1122 -Class computer
        $script:zero.servicePrincipalName = 'host/contoso.com'
        $script:zero.'msDS-SupportedEncryptionTypes' = 0
        $script:aes = Get-TestAccount -Name 'AES' -Rid 1123 -Class computer
        $script:aes.servicePrincipalName = 'host/example.com'
        $script:aes.'msDS-SupportedEncryptionTypes' = 0x18
        $script:legacy = Get-TestAccount -Name 'Legacy' -Rid 1125
        $script:legacy.'msDS-SupportedEncryptionTypes' = 0x3
        $script:rc4Aes = Get-TestAccount -Name 'RC4 and AES' -Rid 1126 -Class computer
        $script:rc4Aes.'msDS-SupportedEncryptionTypes' = 0x1C
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:weak; $script:unset; $script:legacy; Get-TestAccount -Name 'No SPN' -Rid 1124 } -ParameterFilter { $Filter -eq '*' }
        Mock -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -MockWith { $script:zero; $script:aes; $script:rc4Aes } -ParameterFilter { $Filter -eq '*' }
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ Name = 'kdc-renamed'; DistinguishedName = 'CN=kdc-renamed,DC=contoso,DC=com'; pwdLastSet = [datetime]::UtcNow.AddDays(-31).AddHours(-1).ToFileTimeUtc() }
        } -ParameterFilter { "$Identity" -eq 'S-1-5-21-1-2-3-502' }

        $rows = @(Get-ADSBKerberosRisk)
        $rows | Should -HaveCount 9
        @($rows | Where-Object Detail -like 'Kerberos service tickets can be issued*') | Should -HaveCount 2
        @($rows | Where-Object Detail -like '*unset or zero*') | Should -HaveCount 2
        ($rows | Where-Object Severity -eq 'High').ObjectName | Should -Be @('Service', 'Legacy')
        ($rows | Where-Object { $_.Severity -eq 'High' -and $_.ObjectName -eq 'Service' }).Detail | Should -Match 'DONT_REQUIRE_PREAUTH'
        ($rows | Where-Object { $_.ObjectName -eq 'Legacy' }).Detail | Should -Match 'only DES_CBC_CRC, DES_CBC_MD5'
        ($rows | Where-Object { $_.ObjectName -eq 'Legacy' }).Severity | Should -Be 'High'
        $withAes = @($rows | Where-Object { $_.ObjectName -in 'RC4 and AES' } )
        $withAes | Should -HaveCount 1
        $withAes[0].Severity | Should -Be 'Information'
        $withAes[0].Detail | Should -Match 'RC4 next to AES'
        ($rows | Where-Object { $_.ObjectName -eq 'Service' -and $_.Detail -like '*stored mask*' }).Severity | Should -Be 'Information'
        ($rows | Where-Object ObjectName -eq 'kdc-renamed').Detail | Should -Match '31 days'
        @($rows | Where-Object ObjectName -in @('No SPN', 'AES')) | Should -BeNullOrEmpty
    }

    It 'reports unknown krbtgt age when the lookup has no readable value' {
        $row = Get-ADSBKerberosRisk
        $row.Severity | Should -Be 'Review'
        $row.Detail | Should -Match 'age unavailable'
    }

    It 'names a renamed krbtgt account when its password age is unreadable' {
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ Name = 'kdc-renamed'; DistinguishedName = 'CN=kdc-renamed,DC=contoso,DC=com'; pwdLastSet = 0 }
        } -ParameterFilter { "$Identity" -eq 'S-1-5-21-1-2-3-502' }
        $row = @(Get-ADSBKerberosRisk) | Where-Object Detail -Match 'age unavailable'
        $row.ObjectName | Should -Be 'kdc-renamed'
    }

    It 'keeps earlier findings and reports a failed krbtgt lookup' {
        $script:desOnly = Get-TestAccount -Name 'DES only' -Rid 1130 -Uac 0x200200
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:desOnly } -ParameterFilter { $Filter -eq '*' }
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { throw 'server unavailable' } -ParameterFilter { "$Identity" -eq 'S-1-5-21-1-2-3-502' }
        $rows = @(Get-ADSBKerberosRisk)
        @($rows | Where-Object ObjectName -eq 'DES only') | Should -Not -BeNullOrEmpty
        ($rows | Where-Object Detail -Match 'lookup failed').Severity | Should -Be 'Review'
    }

    It 'reports accounts restricted to DES keys by USE_DES_KEY_ONLY as High' {
        $script:desOnly = Get-TestAccount -Name 'DES only' -Rid 1130 -Uac 0x200200
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:desOnly } -ParameterFilter { $Filter -eq '*' }
        Mock -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ Name = 'krbtgt'; DistinguishedName = 'CN=krbtgt,DC=contoso,DC=com'; pwdLastSet = [datetime]::UtcNow.AddDays(-5).ToFileTimeUtc() }
        } -ParameterFilter { "$Identity" -eq 'S-1-5-21-1-2-3-502' }

        $rows = @(Get-ADSBKerberosRisk)
        $desRows = @($rows | Where-Object { $_.ObjectName -eq 'DES only' -and $_.Severity -eq 'High' })
        $desRows | Should -HaveCount 1
        $desRows[0].Check | Should -Be 'KerberosRisk'
        $desRows[0].Detail | Should -Match 'DES'
    }

    It 'finds the requested delegation types and excludes DCs from unconstrained delegation findings' {
        $script:operator = Get-TestAccount -Name 'Delegating operator' -Rid 1130 -Uac 0x80200
        $script:sensitive = Get-TestAccount -Name 'Sensitive operator' -Rid 1131 -Uac 0x100200
        $script:service = Get-TestAccount -Name 'Protocol transition' -Rid 1132 -Uac 0x1000200
        $script:service.'msDS-AllowedToDelegateTo' = @('host/example.com')
        $script:resource = Get-TestAccount -Name 'Resource' -Rid 1133 -Class computer -Uac 0x81000
        $script:resource.'msDS-AllowedToActOnBehalfOfOtherIdentity' = [byte[]]@(1, 2)
        $script:targetsOnly = Get-TestAccount -Name 'Targets only' -Rid 1134
        $script:targetsOnly.'msDS-AllowedToDelegateTo' = @('host/example.com')
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:operator; $script:sensitive; $script:service; $script:targetsOnly }
        Mock -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -MockWith {
            $script:resource
            Get-TestAccount -Name 'Writable DC' -Rid 1135 -Class computer -Uac 0x82000
            Get-TestAccount -Name 'Read-only DC' -Rid 1136 -Class computer -Uac 0x81000
        }
        Mock -CommandName Get-ADDomainController -ModuleName ADSecurityBaseline -MockWith { [pscustomobject]@{ Name = 'Read-only DC' } }
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith { $script:operator; $script:sensitive; Get-TestAccount -Name 'Writable DC' -Rid 1135 -Class computer -Uac 0x82000 }

        $rows = @(Get-ADSBDelegation)
        $rows | Should -HaveCount 5
        @($rows | Where-Object Detail -like '*Unconstrained*') | Should -HaveCount 2
        ($rows | Where-Object Detail -like '*protocol transition*').Detail | Should -Match 'host/example\.com'
        ($rows | Where-Object Detail -like '*Resource-based*').ObjectName | Should -Be 'Resource'
        ($rows | Where-Object Detail -like '*NOT_DELEGATED*').ObjectName | Should -Be 'Delegating operator'
        @($rows | Where-Object ObjectName -in @('Writable DC', 'Read-only DC', 'Targets only', 'Sensitive operator')) | Should -BeNullOrEmpty
    }

    It 'checks password flags, inactivity and a positive quota without treating LOCKOUT as PASSWD_NOTREQD' {
        $script:hygiene = Get-TestAccount -Name 'Review account' -Rid 1140 -Uac 0x10220
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith {
            $script:hygiene
            Get-TestAccount -Name 'Locked account' -Rid 1141 -Uac 0x210
            Get-TestAccount -Name 'Unprivileged account' -Rid 1142 -Uac 0x10200
        }
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith { $script:hygiene }
        Mock -CommandName Search-ADAccount -ModuleName ADSecurityBaseline -MockWith { Get-TestAccount -Name 'Inactive account' -Rid 1143 }
        Mock -CommandName Get-ADObject -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ DistinguishedName = 'DC=contoso,DC=com'; 'ms-DS-MachineAccountQuota' = 10 }
        } -ParameterFilter { $Identity -eq 'DC=contoso,DC=com' }

        $rows = @(Get-ADSBAccountHygiene -InactiveTimeSpan ([timespan]::FromDays(30)))
        $rows | Should -HaveCount 4
        ($rows | Where-Object Detail -like '*Quota*').DistinguishedName | Should -Be 'DC=contoso,DC=com'
        @($rows | Where-Object ObjectName -eq 'Review account') | Should -HaveCount 2
        Should -Invoke -CommandName Search-ADAccount -ModuleName ADSecurityBaseline -Exactly -Times 1 -ParameterFilter { $AccountInactive -and $TimeSpan.TotalDays -eq 30 }
    }

    It 'returns no hygiene findings on clean data and a zero quota' {
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { Get-TestAccount -Name 'Clean account' -Rid 1144 }
        Mock -CommandName Get-ADObject -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ DistinguishedName = 'DC=contoso,DC=com'; 'ms-DS-MachineAccountQuota' = 0 }
        } -ParameterFilter { $Identity -eq 'DC=contoso,DC=com' }
        @(Get-ADSBAccountHygiene) | Should -BeNullOrEmpty
        Should -Invoke -CommandName Search-ADAccount -ModuleName ADSecurityBaseline -Exactly -Times 1 -ParameterFilter { $TimeSpan.TotalDays -eq 90 }
    }

    It 'reports only computers missing both LAPS expiry attributes and never requests password values' {
        $script:modern = Get-TestAccount -Name 'Windows LAPS' -Rid 1150 -Class computer
        $script:legacy = Get-TestAccount -Name 'Legacy LAPS' -Rid 1151 -Class computer
        Mock -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -MockWith { $script:modern; $script:legacy } -ParameterFilter { $LDAPFilter -eq '(|(msLAPS-PasswordExpirationTime=*)(ms-Mcs-AdmPwdExpirationTime=*))' }
        Mock -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -MockWith {
            $script:modern; $script:legacy; Get-TestAccount -Name 'Missing expiry' -Rid 1152 -Class computer
        } -ParameterFilter { $Filter -eq '*' }
        $rows = @(Get-ADSBLapsCoverage)
        $rows | Should -HaveCount 1
        $rows[0].ObjectName | Should -Be 'Missing expiry'
        $rows[0].Detail | Should -Match '^Neither LAPS expiration attribute was visible'
        Should -Invoke -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -Exactly -Times 0 -ParameterFilter { $Properties }
    }

    It 'checks three ACL target types and applies exclusions only to the full trustee, target and right match' {
        $script:acl = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $other = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1160')
        $allowed = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $denied = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1161')
        foreach ($right in 'WriteDacl', 'WriteOwner', 'GenericWrite', 'ReadProperty') {
            $script:acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($other, $right, 'Allow'))
        }
        $script:acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($allowed, 'GenericAll', 'Allow'))
        $script:acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($denied, 'GenericAll', 'Deny'))
        $extendedRights = InModuleScope ADSecurityBaseline { $script:ADSBExtendedRight.Keys }
        foreach ($guid in $extendedRights) {
            $script:acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($other, 'ExtendedRight', 'Allow', [guid]$guid))
        }
        $script:allAcl = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $script:allAcl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($other, 'GenericAll', 'Allow'))
        $script:allAcl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($allowed, 'GenericAll', 'Allow'))
        $script:groupAcl = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $script:groupAcl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($allowed, 'WriteOwner', 'Allow'))
        Mock -CommandName Get-PSDrive -ModuleName ADSecurityBaseline -MockWith { [pscustomobject]@{ Name = 'AD' } }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { $script:groupAcl }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { $script:acl } -ParameterFilter { $LiteralPath -eq 'AD:\DC=contoso,DC=com' }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { $script:allAcl } -ParameterFilter { $LiteralPath -like 'AD:\CN=AdminSDHolder,*' }

        $exclusions = @(
            @{ Trustee = $allowed.Value; DistinguishedName = $script:domain.DistinguishedName; Right = 'GenericAll' }
            @{ Trustee = $allowed.Value; DistinguishedName = $script:privGroup.DistinguishedName; Right = 'WriteDacl' }
            @{ Trustee = $denied.Value; DistinguishedName = "CN=AdminSDHolder,CN=System,$($script:domain.DistinguishedName)"; Right = 'GenericAll' }
        )
        $rows = @(Get-ADSBDangerousAcl -Exclusion $exclusions -NoDefaultExclusion)
        $rows | Should -HaveCount 9
        foreach ($right in 'WriteDacl', 'WriteOwner', 'GenericWrite', 'DS-Replication-Get-Changes', 'DS-Replication-Get-Changes-All', 'User-Force-Change-Password') {
            @($rows | Where-Object DistinguishedName -eq $script:domain.DistinguishedName | Where-Object Detail -like "$right.*") | Should -HaveCount 1
        }
        @($rows | Where-Object Detail -like 'GenericAll.*').ObjectName | Should -Be @('AdminSDHolder', 'AdminSDHolder')
        ($rows | Where-Object ObjectName -eq $script:privGroup.Name).Detail | Should -Match '^WriteOwner\. Trustee S-1-5-32-544'
        ($rows | Where-Object Detail -like 'User-Force-Change-Password.*').Reference | Should -Match 'r-user-force-change-password$'
        Should -Invoke -CommandName Get-Acl -ModuleName ADSecurityBaseline -Exactly -Times 3
        Should -Invoke -CommandName Get-Acl -ModuleName ADSecurityBaseline -Exactly -Times 1 -ParameterFilter { $LiteralPath -eq "AD:\$($script:privGroup.DistinguishedName)" }
    }

    It 'skips the default trustees unless asked to report them' {
        $script:defaultAcl = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $sids = 'S-1-5-18', 'S-1-5-9', 'S-1-5-32-544', 'S-1-5-21-1-2-3-512', 'S-1-5-21-1-2-3-516', 'S-1-5-21-1-2-3-519'
        foreach ($sid in $sids) {
            $trustee = [System.Security.Principal.SecurityIdentifier]::new($sid)
            $script:defaultAcl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($trustee, 'GenericAll', 'Allow'))
        }
        $other = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1170')
        $script:defaultAcl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($other, 'WriteDacl', 'Allow'))
        Mock -CommandName Get-PSDrive -ModuleName ADSecurityBaseline -MockWith { [pscustomobject]@{ Name = 'AD' } }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { $script:defaultAcl }

        $rows = @(Get-ADSBDangerousAcl)
        $rows | Should -HaveCount 3
        $rows.Detail | Should -Match '^WriteDacl\. Trustee S-1-5-21-1-2-3-1170'
        @(Get-ADSBDangerousAcl -NoDefaultExclusion) | Should -HaveCount 21
    }

    It 'reports unreadable ACLs and inspects the remaining targets' {
        $script:allAcl = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $trustee = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $script:allAcl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($trustee, 'GenericAll', 'Allow'))
        Mock -CommandName Get-PSDrive -ModuleName ADSecurityBaseline -MockWith { [pscustomobject]@{ Name = 'AD' } }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { $script:allAcl }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { throw 'Access denied.' } -ParameterFilter { $LiteralPath -eq 'AD:\DC=contoso,DC=com' }

        $rows = @(Get-ADSBDangerousAcl -NoDefaultExclusion)
        $rows | Should -HaveCount 3
        $rows[0].Status | Should -Be 'Unreadable'
        $rows[0].DistinguishedName | Should -Be $script:domain.DistinguishedName
        $rows[0].Detail | Should -Match 'Access denied'
        $rows[1].Detail | Should -Match '^GenericAll'
        $rows[2].Detail | Should -Match '^GenericAll'
    }
}

Describe 'GPO security settings' {
    BeforeAll {
        $script:configured = Get-Content -LiteralPath "$PSScriptRoot/fixtures/gpo/configured.xml" -Raw
        $script:absent = Get-Content -LiteralPath "$PSScriptRoot/fixtures/gpo/absent.xml" -Raw
        $script:malformedValues = Get-Content -LiteralPath "$PSScriptRoot/fixtures/gpo/malformed-values.xml" -Raw
        $script:malformedReport = Get-Content -LiteralPath "$PSScriptRoot/fixtures/gpo/malformed.xml" -Raw
    }

    BeforeEach {
        Mock -CommandName Test-ADSBDependency -ModuleName ADSecurityBaseline -MockWith {}
    }

    It 'reports all nine settings by registry key across a multi-GPO report' {
        $script:gpoXml = '<GPOs>' + ($script:configured -replace '<\?xml[^?]+\?>') +
            ($script:absent -replace '<\?xml[^?]+\?>') + '</GPOs>'
        Mock -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -MockWith { $script:gpoXml }
        $rows = @(Get-ADSBGpoSetting -Domain 'contoso.com')
        $rows | Should -HaveCount 18
        $configuredRows = @($rows | Where-Object ObjectName -eq 'Computer security & review')
        $configuredRows.Status | Should -Be @('Compliant', 'Deviates', 'Deviates', 'Compliant', 'Configured', 'Configured', 'Configured', 'Compliant', 'Compliant')
        $configuredRows.Severity | Should -Be @('Information', 'Review', 'Review', 'Information', 'Information', 'Information', 'Information', 'Information', 'Information')
        $configuredRows.Detail | Should -Be @(
            'Domain controller: LDAP server signing requirements: Compliant (2).'
            'Domain controller: LDAP server channel binding token requirements: Deviates (0). Expected value: 2.'
            'Microsoft network server: Digitally sign communications (always): Deviates (0). Expected value: 1.'
            'Microsoft network client: Digitally sign communications (always): Compliant (true).'
            'Network security: Restrict NTLM: Incoming NTLM traffic: Configured (1).'
            'Network security: Restrict NTLM: Audit Incoming NTLM traffic: Configured (2).'
            'Network security: Restrict NTLM: Add server exceptions in this domain: Configured (example.com, contoso.com).'
            'Network security: Do not store LAN Manager hash value on next password change: Compliant (1).'
            'Network security: LAN Manager authentication level: Compliant (5).'
        )
        $absentRows = @($rows | Where-Object ObjectName -eq 'Account policy only')
        $absentRows.Status | Should -Be (@('Not configured') * 9)
        $absentRows.Severity | Should -Be (@('Information') * 9)
        $absentRows.Detail | Should -Be ($configuredRows.Detail -replace '(Configured|Compliant|Deviates) \(.+\)\.( Expected value: \d\.)?$', 'Not configured in the report.')
        Should -Invoke -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -Exactly -Times 1 -ParameterFilter { $All -and $ReportType -eq 'Xml' -and $Domain -eq 'contoso.com' }
    }

    It 'reports an error for each malformed value in a single GPO' {
        Mock -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -MockWith { $script:malformedValues }
        $rows = @(Get-ADSBGpoSetting)
        $rows | Should -HaveCount 9
        $rows.Status | Should -Be (@('Error') * 9)
        $rows.Severity | Should -Be (@('Error') * 9)
        @($rows | Where-Object Detail -like '*Expected a numeric setting value.*') | Should -HaveCount 6
        @($rows | Where-Object Detail -like '*Expected a Boolean setting value.*') | Should -HaveCount 2
        @($rows | Where-Object Detail -like '*Setting value unavailable.*') | Should -HaveCount 1
    }

    It 'returns an error row for malformed XML' {
        Mock -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -MockWith { $script:malformedReport }
        $row = Get-ADSBGpoSetting
        $row.Status | Should -Be 'Error'
        $row.Detail | Should -Match '^GPO report unavailable'
    }

    It 'returns an error row when the GPO report cannot be read' {
        Mock -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -MockWith { throw 'Access denied.' }
        $row = Get-ADSBGpoSetting
        $row.Status | Should -Be 'Error'
        $row.Detail | Should -Match 'Access denied'
    }

    It 'distinguishes a configured empty exceptions list from an explicitly undefined setting' {
        $script:gpoXml = $script:configured -replace '<q1:SettingStrings>.*</q1:SettingStrings>', '<q1:SettingStrings />' -replace
            '<q1:SettingNumber>0</q1:SettingNumber>\s*<q1:Display><q1:Name>Domain controller: LDAP server channel binding token requirements</q1:Name></q1:Display>',
            '<q1:Display><q1:DisplayString>Not defined</q1:DisplayString></q1:Display>'
        Mock -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -MockWith { $script:gpoXml }
        $rows = @(Get-ADSBGpoSetting)
        ($rows | Where-Object Detail -like '*Add server exceptions*').Detail | Should -Match 'Configured \(empty list\)'
        ($rows | Where-Object Detail -like '*channel binding token requirements*').Status | Should -Be 'Not configured'
    }
}

Describe 'Audit reporting' {
    BeforeEach {
        Mock -CommandName Get-ADSBLocalDomain -ModuleName ADSecurityBaseline -MockWith { $script:domain }
    }

    It 'runs only selected checks, writes CSV for empty checks and encodes every HTML cell' {
        Mock -CommandName Get-ADSBGpoSetting -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject][ordered]@{
                Check = 'GpoSetting'; Severity = 'Information'; ObjectName = '<script>alert("example")</script>'
                DistinguishedName = 'CN=Name & role,DC=contoso,DC=com'; Detail = '<b>detail</b>'
                Reference = 'https://example.com/?a=1&b=2'; Status = 'Configured'
            }
        }
        Mock -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Get-ADSBKerberosRisk -ModuleName ADSecurityBaseline -MockWith { throw 'Unexpected Kerberos check.' }
        $parent = Join-Path -Path $TestDrive -ChildPath 'audit'
        $rows = @(Invoke-ADSBAudit -Check GpoSetting,LapsCoverage,GpoSetting -OutputPath $parent)
        $output = (Get-ChildItem -LiteralPath $parent -Directory).FullName
        $rows | Should -HaveCount 1
        (Import-Csv -LiteralPath "$output/GpoSetting.csv").Detail | Should -Be '<b>detail</b>'
        (Get-Content -LiteralPath "$output/LapsCoverage.csv" -Raw).Trim() | Should -Be '"Check","Severity","ObjectName","DistinguishedName","Detail","Reference","Status"'
        Test-Path -LiteralPath "$output/KerberosRisk.csv" | Should -BeFalse
        $html = Get-Content -LiteralPath "$output/summary.html" -Raw
        $html | Should -Match '&lt;script&gt;alert\(&quot;example&quot;\)&lt;/script&gt;'
        $html | Should -Match 'Name &amp; role'
        $html | Should -Match '&lt;b&gt;detail&lt;/b&gt;'
        $html | Should -Match 'a=1&amp;b=2'
        $html | Should -Not -Match '<script>|<b>detail</b>'
        Should -Invoke -CommandName Get-ADSBGpoSetting -ModuleName ADSecurityBaseline -Exactly -Times 1
    }

    It 'escapes every formula prefix in CSV cells and preserves ordinary values and returned rows' {
        Mock -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject][ordered]@{
                Check = '=text'; Severity = '+text'; ObjectName = '-text'; DistinguishedName = '@text'
                Detail = "`ttext"; Reference = "`rtext"; Status = -17
            }
            [pscustomobject][ordered]@{
                Check = 'ordinary'; Severity = ''; ObjectName = ' ops'; DistinguishedName = 'CN=name,DC=contoso,DC=com'
                Detail = 'x=y'; Reference = "'already quoted"; Status = $false
            }
        }
        $output = Join-Path -Path $TestDrive -ChildPath 'csv'
        $rows = @(Invoke-ADSBAudit -Check LapsCoverage -OutputPath $output -UseOutputPath)
        $csv = @(Import-Csv -LiteralPath "$output/LapsCoverage.csv")
        $csv | Should -HaveCount 2
        $csv[0].Check | Should -Be "'=text"
        $csv[0].Severity | Should -Be "'+text"
        $csv[0].ObjectName | Should -Be "'-text"
        $csv[0].DistinguishedName | Should -Be "'@text"
        $csv[0].Detail | Should -Be "'`ttext"
        $csv[0].Reference | Should -Be "'`rtext"
        $csv[0].Status | Should -Be '-17'
        $csv[1].PSObject.Properties.Value | Should -Be @('ordinary', '', ' ops', 'CN=name,DC=contoso,DC=com', 'x=y', "'already quoted", 'False')
        $rows[0].PSObject.Properties.Value | Should -Be @('=text', '+text', '-text', '@text', "`ttext", "`rtext", -17)
        $rows[0].Status.GetType() | Should -Be ([int])
    }

    It 'creates a fresh timestamped directory under the same parent for each invocation' {
        Mock -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -MockWith {}
        $parent = Join-Path -Path $TestDrive -ChildPath 'repeated'
        Invoke-ADSBAudit -Check LapsCoverage -OutputPath $parent
        $first = Get-ChildItem -LiteralPath $parent -Directory
        $marker = Join-Path -Path $first.FullName -ChildPath 'marker.txt'
        Set-Content -LiteralPath $marker -Value 'first run'
        Invoke-ADSBAudit -Check LapsCoverage -OutputPath $parent
        $runs = @(Get-ChildItem -LiteralPath $parent -Directory)
        $runs | Should -HaveCount 2
        foreach ($run in $runs) {
            $run.Name | Should -Match '^contoso\.com-\d{8}-\d{6}(-\d+)?$'
            Test-Path -LiteralPath (Join-Path -Path $run.FullName -ChildPath 'run.json') | Should -BeTrue
        }
        Get-Content -LiteralPath $marker | Should -Be 'first run'
    }

    It 'rejects a non-empty exact output directory before running checks' {
        Mock -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -MockWith {}
        $output = Join-Path -Path $TestDrive -ChildPath 'occupied'
        $null = New-Item -Path $output -ItemType Directory
        $existing = Join-Path -Path $output -ChildPath 'run.json'
        Set-Content -LiteralPath $existing -Value 'first run'
        { Invoke-ADSBAudit -Check LapsCoverage -OutputPath $output -UseOutputPath } | Should -Throw '*run directory is not empty*'
        Get-Content -LiteralPath $existing | Should -Be 'first run'
        Should -Invoke -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -Exactly -Times 0
    }

    It 'records UTC timestamps, module version, check status, messages and row counts and continues after failures' {
        Mock -CommandName Get-ADSBKerberosRisk -ModuleName ADSecurityBaseline -MockWith { throw '<unavailable>' }
        Mock -CommandName Get-ADSBGpoSetting -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ Check = 'GpoSetting'; Severity = 'Error'; Status = 'Error'; Detail = 'Access denied.' }
        }
        Mock -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ Check = 'LapsCoverage'; Severity = 'Review'; ObjectName = 'Example computer' }
        }
        Mock -CommandName Get-ADSBAccountHygiene -ModuleName ADSecurityBaseline -MockWith {}
        $output = Join-Path -Path $TestDrive -ChildPath 'metadata'
        $before = [datetimeoffset]::UtcNow
        $rows = @(Invoke-ADSBAudit -Check KerberosRisk,GpoSetting,LapsCoverage,AccountHygiene -OutputPath $output -UseOutputPath)
        $after = [datetimeoffset]::UtcNow
        $metadata = Get-Content -LiteralPath "$output/run.json" -Raw | ConvertFrom-Json

        $rows | Should -HaveCount 2
        $metadata.Domain | Should -Be 'contoso.com'
        $metadata.ModuleVersion | Should -Be ([string](Get-Module -Name ADSecurityBaseline).Version)
        $start = [datetimeoffset]$metadata.StartedUtc
        $end = [datetimeoffset]$metadata.EndedUtc
        $start.Offset | Should -Be ([timespan]::Zero)
        $end.Offset | Should -Be ([timespan]::Zero)
        ($before -le $start -and $start -le $end -and $end -le $after) | Should -BeTrue
        $metadata.Checks.KerberosRisk.Status | Should -Be 'Error'
        $metadata.Checks.KerberosRisk.Message | Should -Be '<unavailable>'
        $metadata.Checks.KerberosRisk.RowCount | Should -Be 0
        $metadata.Checks.GpoSetting.Status | Should -Be 'Error'
        $metadata.Checks.GpoSetting.Message | Should -Be 'Access denied.'
        $metadata.Checks.GpoSetting.RowCount | Should -Be 1
        $metadata.Checks.LapsCoverage.Status | Should -Be 'Completed'
        $metadata.Checks.LapsCoverage.RowCount | Should -Be 1
        $metadata.Checks.AccountHygiene.Status | Should -Be 'Completed'
        $metadata.Checks.AccountHygiene.RowCount | Should -Be 0
        $metadata.Checks.Delegation.Status | Should -Be 'Skipped'
        $metadata.Checks.Delegation.RowCount | Should -Be 0
        @(Get-ChildItem -LiteralPath $output -Filter '*.csv') | Should -HaveCount 4
        Get-Content -LiteralPath "$output/summary.html" -Raw | Should -Match '&lt;unavailable&gt;'
    }

    It 'passes exclusions and the default-exclusion switch to the ACL check' {
        Mock -CommandName Get-ADSBDangerousAcl -ModuleName ADSecurityBaseline -MockWith {}
        $exclusion = @{ Trustee = 'S-1-5-21-1-2-3-1100'; DistinguishedName = 'DC=contoso,DC=com'; Right = 'WriteDacl' }
        $null = Invoke-ADSBAudit -Check DangerousAcl -OutputPath (Join-Path -Path $TestDrive -ChildPath 'acl') -UseOutputPath -Exclusion $exclusion -NoDefaultExclusion
        Should -Invoke -CommandName Get-ADSBDangerousAcl -ModuleName ADSecurityBaseline -Exactly -Times 1 -ParameterFilter {
            $NoDefaultExclusion -and $Exclusion.Count -eq 1 -and $Exclusion[0].Right -eq 'WriteDacl'
        }
    }

    It 'rejects non-filesystem output before reading directory data' {
        Mock -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -MockWith {}
        { Invoke-ADSBAudit -Check LapsCoverage -OutputPath 'Variable:\reports' } | Should -Throw '*filesystem directory*'
        Should -Invoke -CommandName Get-ADSBLocalDomain -ModuleName ADSecurityBaseline -Exactly -Times 0
        Should -Invoke -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -Exactly -Times 0
    }
}
