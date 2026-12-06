function Get-ADSBLapsCoverage {
    [CmdletBinding()]
    param()

    $domain = Get-ADSBLocalDomain
    $withExpiry = @{}
    $filter = '(|(msLAPS-PasswordExpirationTime=*)(ms-Mcs-AdmPwdExpirationTime=*))'
    foreach ($computer in Get-ADComputer -LDAPFilter $filter -Server $domain.PDCEmulator -ErrorAction Stop) {
        $withExpiry[[string]$computer.SID] = $true
    }
    foreach ($computer in Get-ADComputer -Filter '*' -Server $domain.PDCEmulator -ErrorAction Stop) {
        if (-not $withExpiry.ContainsKey([string]$computer.SID)) {
            $detail = 'Neither LAPS expiration attribute was visible on this computer. Check whether LAPS backs up its password to Active Directory and whether the audit account can read the expiration attributes.'
            Get-ADSBResult -Check LapsCoverage -Severity Review -ObjectName $computer.Name -DistinguishedName $computer.DistinguishedName -Detail $detail -Reference $script:ADSBReference.Laps
        }
    }
}
