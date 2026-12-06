function Get-ADSBAccountHygiene {
    [CmdletBinding()]
    param(
        [ValidateScript({ $_ -gt [timespan]::Zero })]
        [timespan]$InactiveTimeSpan = [timespan]::FromDays(90)
    )

    $domain = Get-ADSBLocalDomain
    $root = Get-ADSBRootDomain -Domain $domain
    $groups = @(Get-ADSBPrivilegedGroup -Domain $domain -RootDomain $root)
    $privileged = Get-ADSBMemberSidSet -Membership @(Get-ADSBMembership -Group $groups)

    foreach ($account in Get-ADSBAccount -Domain $domain -Properties userAccountControl) {
        $uac = $account.userAccountControl
        if ($uac -band 0x20) {
            Get-ADSBResult -Check AccountHygiene -Severity Review -ObjectName $account.Name -DistinguishedName $account.DistinguishedName -Detail 'Password is not required (PASSWD_NOTREQD).' -Reference $script:ADSBReference.Uac
        }
        if (($uac -band 0x10000) -and $privileged.ContainsKey([string]$account.SID)) {
            Get-ADSBResult -Check AccountHygiene -Severity Review -ObjectName $account.Name -DistinguishedName $account.DistinguishedName -Detail 'Privileged account password does not expire (DONT_EXPIRE_PASSWD).' -Reference $script:ADSBReference.Uac
        }
    }

    foreach ($account in Search-ADAccount -AccountInactive -TimeSpan $InactiveTimeSpan -Server $domain.PDCEmulator -ErrorAction Stop) {
        $detail = 'Account returned by the inactivity search with a time span of {0}.' -f $InactiveTimeSpan
        Get-ADSBResult -Check AccountHygiene -Severity Review -ObjectName $account.Name -DistinguishedName $account.DistinguishedName -Detail $detail -Reference $script:ADSBReference.Inactive
    }

    $head = Get-ADObject -Identity $domain.DistinguishedName -Properties ms-DS-MachineAccountQuota -Server $domain.PDCEmulator -ErrorAction Stop
    $quota = $head.'ms-DS-MachineAccountQuota'
    if ($quota -gt 0) {
        Get-ADSBResult -Check AccountHygiene -Severity Review -ObjectName $domain.DNSRoot -DistinguishedName $head.DistinguishedName -Detail "ms-DS-MachineAccountQuota is $quota." -Reference $script:ADSBReference.MachineQuota
    }
}
