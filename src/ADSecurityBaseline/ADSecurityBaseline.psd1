@{
    RootModule        = 'ADSecurityBaseline.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = '00000000-0000-0000-0000-000000000000'
    Description       = 'Read-only security checks for on-premises Active Directory.'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport = @(
        'Get-ADSBPrivilegedGroupMember'
        'Get-ADSBKerberosRisk'
        'Get-ADSBDelegation'
        'Get-ADSBAccountHygiene'
        'Get-ADSBDangerousAcl'
        'Get-ADSBLapsCoverage'
        'Get-ADSBGpoSetting'
        'Invoke-ADSBAudit'
    )
    AliasesToExport   = @()
    CmdletsToExport   = @()
    VariablesToExport = @()
}
