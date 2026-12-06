function Get-ADSBDelegation {
    [CmdletBinding()]
    param()

    $domain = Get-ADSBLocalDomain
    $root = Get-ADSBRootDomain -Domain $domain
    $groups = @(Get-ADSBPrivilegedGroup -Domain $domain -RootDomain $root)
    $privileged = Get-ADSBMemberSidSet -Membership @(Get-ADSBMembership -Group $groups)
    $dcNames = @{}
    foreach ($controller in Get-ADDomainController -Filter '*' -Server $domain.PDCEmulator -ErrorAction Stop) {
        if ($controller.Name) {
            $dcNames[$controller.Name] = $true
        }
    }

    $properties = 'userAccountControl', 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    foreach ($account in Get-ADSBAccount -Domain $domain -Properties $properties) {
        $uac = $account.userAccountControl
        $name = $account.Name
        $dn = $account.DistinguishedName
        $isDc = $account.ObjectClass -eq 'computer' -and (($uac -band 0x2000) -or $dcNames.ContainsKey($name))

        if (($uac -band 0x80000) -and -not $isDc) {
            Get-ADSBResult -Check Delegation -Severity High -ObjectName $name -DistinguishedName $dn -Detail 'Unconstrained delegation is enabled (TRUSTED_FOR_DELEGATION).' -Reference $script:ADSBReference.Uac
        }
        $targets = $account.'msDS-AllowedToDelegateTo'
        if (($uac -band 0x1000000) -and $targets) {
            $detail = 'Constrained delegation with protocol transition has configured targets: {0}.' -f ($targets -join ', ')
            Get-ADSBResult -Check Delegation -Severity Review -ObjectName $name -DistinguishedName $dn -Detail $detail -Reference $script:ADSBReference.Constrained
        }
        if ($account.'msDS-AllowedToActOnBehalfOfOtherIdentity') {
            $detail = 'Resource-based constrained delegation security descriptor is present.'
            Get-ADSBResult -Check Delegation -Severity Review -ObjectName $name -DistinguishedName $dn -Detail $detail -Reference $script:ADSBReference.ResourceBased
        }
        if ($account.ObjectClass -ne 'computer' -and $null -ne $uac -and -not ($uac -band 0x100000) -and $privileged.ContainsKey([string]$account.SID)) {
            Get-ADSBResult -Check Delegation -Severity Review -ObjectName $name -DistinguishedName $dn -Detail 'Privileged account does not have NOT_DELEGATED set.' -Reference $script:ADSBReference.Uac
        }
    }
}
