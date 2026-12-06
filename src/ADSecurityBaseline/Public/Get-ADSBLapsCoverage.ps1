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
            $detail = 'Inference: neither Windows LAPS nor legacy LAPS expiry was visible. Review LAPS coverage for this computer.'
            Get-ADSBResult -Check LapsCoverage -Severity Review -ObjectName $computer.Name -DistinguishedName $computer.DistinguishedName -Detail $detail -Reference $script:ADSBReference.Laps
        }
    }
}
