@{
    RootModule           = 'ADSecurityBaseline.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = 'bfd96062-59e8-47d6-ac41-59e673774f00'
    Author               = 'Abdul Hameed Mohammad'
    Copyright            = 'Copyright (c) 2026 Abdul Hameed Mohammad'
    Description          = 'Read-only security checks for on-premises Active Directory.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
        'Get-ADSBPrivilegedGroupMember'
        'Get-ADSBKerberosRisk'
        'Get-ADSBDelegation'
        'Get-ADSBAccountHygiene'
        'Get-ADSBDangerousAcl'
        'Get-ADSBLapsCoverage'
        'Get-ADSBGpoSetting'
        'Invoke-ADSBAudit'
    )
    AliasesToExport      = @()
    CmdletsToExport      = @()
    VariablesToExport    = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('ActiveDirectory', 'Security', 'Audit', 'GroupPolicy', 'Kerberos')
            LicenseUri = 'https://github.com/mohdabdulhameed542/ad-security-baseline/blob/main/LICENSE'
            ProjectUri = 'https://github.com/mohdabdulhameed542/ad-security-baseline'
        }
    }
}
