BeforeAll {
    . "$PSScriptRoot/Stubs.ps1"
    Import-Module -Name "$PSScriptRoot/../src/ADSecurityBaseline/ADSecurityBaseline.psd1" -Force
    $script:domain = [pscustomobject]@{
        Name = 'contoso'; DNSRoot = 'contoso.com'; Forest = 'contoso.com'
        DistinguishedName = 'DC=contoso,DC=com'; DomainSID = 'S-1-5-21-1-2-3'; PDCEmulator = 'contoso.com'
    }
    $script:privGroup = [pscustomobject]@{ Name = 'Renamed admin group'; DistinguishedName = 'CN=Renamed admin group,DC=contoso,DC=com' }
    $script:protectedGroup = [pscustomobject]@{ Name = 'Renamed protected group'; DistinguishedName = 'CN=Renamed protected group,DC=contoso,DC=com' }
    $script:gpoXml = Get-Content -LiteralPath "$PSScriptRoot/fixtures/gpo.xml" -Raw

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
        Mock -CommandName Get-Module -ModuleName ADSecurityBaseline -MockWith {} -ParameterFilter { $ListAvailable -and $Name -eq 'ActiveDirectory' }
        { Get-ADSBLapsCoverage } | Should -Throw '*ActiveDirectory RSAT module is required*'
    }

    It 'reports the missing GroupPolicy module before querying GPOs' {
        Mock -CommandName Get-Module -ModuleName ADSecurityBaseline -MockWith {} -ParameterFilter { $ListAvailable -and $Name -eq 'GroupPolicy' }
        { Get-ADSBGpoSetting } | Should -Throw '*GroupPolicy RSAT module is required*'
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
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith { $script:review; $script:protected; $script:disabled } -ParameterFilter { $Identity -eq $script:privGroup.DistinguishedName }
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith { $script:protected } -ParameterFilter { $Identity -eq $script:protectedGroup.DistinguishedName }
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:review; $script:protected; $script:disabled } -ParameterFilter { $Filter -eq '*' }
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:stale; $script:review } -ParameterFilter { $LDAPFilter -eq '(adminCount=*)' }

        $rows = @(Get-ADSBPrivilegedGroupMember)
        $rows | Should -HaveCount 5
        @($rows | Where-Object Severity -eq 'Information') | Should -HaveCount 3
        ($rows | Where-Object Severity -eq 'Review').ObjectName | Should -Be @('Operator', 'Former operator')
        ($rows | Where-Object Severity -eq 'Review').Reference | Should -Match '^https://learn\.microsoft\.com/'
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

    It 'reports Kerberos flags and stored weak bits, marks inferences, and reports krbtgt age' {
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
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith { $script:weak; $script:unset; Get-TestAccount -Name 'No SPN' -Rid 1124 } -ParameterFilter { $Filter -eq '*' }
        Mock -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -MockWith { $script:zero; $script:aes } -ParameterFilter { $Filter -eq '*' }
        Mock -CommandName Get-ADUser -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject]@{ Name = 'krbtgt'; DistinguishedName = 'CN=krbtgt,DC=contoso,DC=com'; pwdLastSet = [datetime]::UtcNow.AddDays(-31).AddHours(-1).ToFileTimeUtc() }
        } -ParameterFilter { $LDAPFilter -eq '(sAMAccountName=krbtgt)' }

        $rows = @(Get-ADSBKerberosRisk)
        $rows | Should -HaveCount 7
        @($rows | Where-Object Detail -like 'Inference:*') | Should -HaveCount 2
        @($rows | Where-Object Detail -like '*unset or zero*') | Should -HaveCount 2
        ($rows | Where-Object Severity -eq 'High').Detail | Should -Match 'DONT_REQUIRE_PREAUTH'
        ($rows | Where-Object Detail -like '*stored mask*').Detail | Should -Match 'DES_CBC_CRC, DES_CBC_MD5, RC4'
        ($rows | Where-Object ObjectName -eq 'krbtgt').Detail | Should -Match '31 days'
        @($rows | Where-Object ObjectName -in @('No SPN', 'AES')) | Should -BeNullOrEmpty
    }

    It 'reports unknown krbtgt age when the lookup has no readable value' {
        $row = Get-ADSBKerberosRisk
        $row.Severity | Should -Be 'Review'
        $row.Detail | Should -Match 'age unavailable'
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
        Mock -CommandName Get-ADGroupMember -ModuleName ADSecurityBaseline -MockWith { $script:operator; $script:sensitive }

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
        $rows[0].Detail | Should -Match '^Inference:'
        Should -Invoke -CommandName Get-ADComputer -ModuleName ADSecurityBaseline -Exactly -Times 0 -ParameterFilter { $Properties }
    }

    It 'checks three ACL target types and reports matching allows for unlisted SIDs' {
        $script:acl = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $other = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1160')
        $allowed = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $denied = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1161')
        foreach ($right in 'WriteDacl', 'WriteOwner', 'GenericWrite', 'ReadProperty') {
            $script:acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($other, $right, 'Allow'))
        }
        $script:acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($allowed, 'GenericAll', 'Allow'))
        $script:acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($denied, 'GenericAll', 'Deny'))
        foreach ($guid in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '00299570-246d-11d0-a768-00aa006e0529') {
            $script:acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($other, 'ExtendedRight', 'Allow', [guid]$guid))
        }
        $script:allAcl = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $script:allAcl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($other, 'GenericAll', 'Allow'))
        Mock -CommandName Get-PSDrive -ModuleName ADSecurityBaseline -MockWith { [pscustomobject]@{ Name = 'AD' } }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { [System.DirectoryServices.ActiveDirectorySecurity]::new() }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { $script:acl } -ParameterFilter { $LiteralPath -eq 'AD:\DC=contoso,DC=com' }
        Mock -CommandName Get-Acl -ModuleName ADSecurityBaseline -MockWith { $script:allAcl } -ParameterFilter { $LiteralPath -like 'AD:\CN=AdminSDHolder,*' }

        $rows = @(Get-ADSBDangerousAcl)
        $rows | Should -HaveCount 7
        foreach ($right in 'WriteDacl', 'WriteOwner', 'GenericWrite', 'GenericAll', 'DS-Replication-Get-Changes', 'DS-Replication-Get-Changes-All', 'User-Force-Change-Password') {
            @($rows | Where-Object Detail -like "$right.*") | Should -HaveCount 1
        }
        ($rows | Where-Object Detail -like 'User-Force-Change-Password.*').Reference | Should -Match 'r-user-force-change-password$'
        Should -Invoke -CommandName Get-Acl -ModuleName ADSecurityBaseline -Exactly -Times 3
        Should -Invoke -CommandName Get-Acl -ModuleName ADSecurityBaseline -Exactly -Times 1 -ParameterFilter { $LiteralPath -eq "AD:\$($script:privGroup.DistinguishedName)" }
    }

    It 'parses namespaced GPO XML, matches exact computer policy names and reports missing settings per GPO' {
        Mock -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -MockWith { $script:gpoXml }
        $rows = @(Get-ADSBGpoSetting)
        $rows | Should -HaveCount 18
        $first = $rows | Where-Object ObjectName -eq 'Computer security & review'
        ($first | Where-Object Detail -like '*signing requirements:*').Detail | Should -Match 'Configured \(2\)'
        ($first | Where-Object Detail -like '*channel binding token requirements:*').Detail | Should -Match 'Configured \(0\)'
        ($first | Where-Object Detail -like '*network server:*').Detail | Should -Match 'Configured \(false\)'
        ($first | Where-Object Detail -like '*network client:*').Detail | Should -Match 'Not configured'
        ($first | Where-Object Detail -like '*Incoming NTLM traffic:*' | Where-Object Detail -NotLike '*Audit Incoming*').Detail | Should -Match 'Not configured'
        ($first | Where-Object Detail -like '*Add server exceptions*').Detail | Should -Match 'example\.com, contoso\.com'
        ($first | Where-Object Detail -like '*hash value*').Detail | Should -Match 'Not configured'
        ($first | Where-Object Detail -like '*authentication level*').Detail | Should -Match 'Setting value unavailable'
        @($rows | Where-Object ObjectName -eq 'Empty computer policy' | Where-Object Detail -like '*Not configured*') | Should -HaveCount 9
        Should -Invoke -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -Exactly -Times 1 -ParameterFilter { $All -and $ReportType -eq 'Xml' }
    }

    It 'rejects malformed GPO XML' {
        Mock -CommandName Get-GPOReport -ModuleName ADSecurityBaseline -MockWith { '<GPOs>' }
        { Get-ADSBGpoSetting } | Should -Throw
    }
}

Describe 'Audit reporting' {
    It 'runs only selected checks, writes CSV for empty checks and encodes every HTML cell' {
        Mock -CommandName Get-ADSBGpoSetting -ModuleName ADSecurityBaseline -MockWith {
            [pscustomobject][ordered]@{
                Check = 'GpoSetting'; Severity = 'Information'; ObjectName = '<script>alert("example")</script>'
                DistinguishedName = 'CN=Name & role,DC=contoso,DC=com'; Detail = '<b>detail</b>'
                Reference = 'https://example.com/?a=1&b=2'
            }
        }
        Mock -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -MockWith {}
        Mock -CommandName Get-ADSBKerberosRisk -ModuleName ADSecurityBaseline -MockWith { throw 'Unexpected Kerberos check.' }
        $output = Join-Path -Path $TestDrive -ChildPath 'audit'
        $rows = @(Invoke-ADSBAudit -Check GpoSetting,LapsCoverage,GpoSetting -OutputPath $output)
        $rows | Should -HaveCount 1
        (Import-Csv -LiteralPath "$output/GpoSetting.csv").Detail | Should -Be '<b>detail</b>'
        (Get-Content -LiteralPath "$output/LapsCoverage.csv" -Raw).Trim() | Should -Be '"Check","Severity","ObjectName","DistinguishedName","Detail","Reference"'
        Test-Path -LiteralPath "$output/KerberosRisk.csv" | Should -BeFalse
        $html = Get-Content -LiteralPath "$output/summary.html" -Raw
        $html | Should -Match '&lt;script&gt;alert\(&quot;example&quot;\)&lt;/script&gt;'
        $html | Should -Match 'Name &amp; role'
        $html | Should -Match '&lt;b&gt;detail&lt;/b&gt;'
        $html | Should -Match 'a=1&amp;b=2'
        $html | Should -Not -Match '<script>|<b>detail</b>'
        Should -Invoke -CommandName Get-ADSBGpoSetting -ModuleName ADSecurityBaseline -Exactly -Times 1
    }

    It 'rejects non-filesystem output before reading directory data' {
        Mock -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -MockWith {}
        { Invoke-ADSBAudit -Check LapsCoverage -OutputPath 'Variable:\reports' } | Should -Throw '*filesystem directory*'
        Should -Invoke -CommandName Get-ADSBLapsCoverage -ModuleName ADSecurityBaseline -Exactly -Times 0
    }
}
