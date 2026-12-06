function Get-ADSBKerberosRisk {
    [CmdletBinding()]
    param()

    $domain = Get-ADSBLocalDomain
    $properties = 'userAccountControl', 'servicePrincipalName', 'msDS-SupportedEncryptionTypes'
    foreach ($account in Get-ADSBAccount -Domain $domain -Properties $properties) {
        $name = $account.Name
        $dn = $account.DistinguishedName
        $hasSpn = [bool]$account.servicePrincipalName
        if ($hasSpn -and $account.ObjectClass -eq 'user') {
            Get-ADSBResult -Check KerberosRisk -Severity Review -ObjectName $name -DistinguishedName $dn -Detail 'Kerberos service tickets can be issued for this user account. Review its password strength and ticket encryption for Kerberoasting exposure.' -Reference $script:ADSBReference.KerberosRc4
        }
        if ($account.userAccountControl -band 0x400000) {
            Get-ADSBResult -Check KerberosRisk -Severity High -ObjectName $name -DistinguishedName $dn -Detail 'Kerberos pre-authentication is disabled (DONT_REQUIRE_PREAUTH).' -Reference $script:ADSBReference.Uac
        }

        if ($account.ObjectClass -eq 'user' -and ($account.userAccountControl -band 0x200000)) {
            # Reported separately from the msDS-SupportedEncryptionTypes check below, so an account can appear in both.
            $detail = 'The account is restricted to DES Kerberos keys (USE_DES_KEY_ONLY), which current Windows versions disable by default. This is separate from the msDS-SupportedEncryptionTypes check.'
            Get-ADSBResult -Check KerberosRisk -Severity High -ObjectName $name -DistinguishedName $dn -Detail $detail -Reference $script:ADSBReference.KerberosRc4
        }

        $types = [int]$account.'msDS-SupportedEncryptionTypes'
        if ($types -band 0x7) {
            $weakTypes = @(
                if ($types -band 0x1) { 'DES_CBC_CRC' }
                if ($types -band 0x2) { 'DES_CBC_MD5' }
                if ($types -band 0x4) { 'RC4' }
            )
            $severity = 'Information'
            $detail = 'msDS-SupportedEncryptionTypes includes {0} next to AES (stored mask 0x{1:X}).' -f ($weakTypes -join ', '), $types
            if (($types -band 0x18) -eq 0) {
                $severity = 'High'
                $detail = 'msDS-SupportedEncryptionTypes offers only {0} (stored mask 0x{1:X}).' -f ($weakTypes -join ', '), $types
            }
            Get-ADSBResult -Check KerberosRisk -Severity $severity -ObjectName $name -DistinguishedName $dn -Detail $detail -Reference $script:ADSBReference.KerberosRc4
        }
        elseif ($hasSpn -and $types -eq 0) {
            $detail = 'SPN-bearing account has an unset or zero msDS-SupportedEncryptionTypes value. Review the KDC fallback configuration.'
            Get-ADSBResult -Check KerberosRisk -Severity Review -ObjectName $name -DistinguishedName $dn -Detail $detail -Reference $script:ADSBReference.KerberosRc4
        }
    }

    # RID 502 finds the KDC service account even if it has been renamed.
    $krbtgt = $null
    try {
        $krbtgt = Get-ADUser -Identity "$($domain.DomainSID)-502" -Properties pwdLastSet -Server $domain.PDCEmulator -ErrorAction Stop
    }
    catch {
        $lookupError = $_.Exception.Message
    }
    if ($krbtgt -and $krbtgt.pwdLastSet -gt 0) {
        $lastSet = [datetime]::FromFileTimeUtc($krbtgt.pwdLastSet)
        $age = [math]::Floor(([datetime]::UtcNow - $lastSet).TotalDays)
        $detail = 'Password age: {0} days. Last set: {1:u}.' -f $age, $lastSet
        Get-ADSBResult -Check KerberosRisk -Severity Information -ObjectName $krbtgt.Name -DistinguishedName $krbtgt.DistinguishedName -Detail $detail -Reference $script:ADSBReference.Krbtgt
    }
    else {
        $kdcName = if ($krbtgt -and $krbtgt.Name) { $krbtgt.Name } else { 'krbtgt' }
        $detail = 'Password age unavailable from the krbtgt lookup.'
        if ($lookupError) { $detail = 'Password age unavailable: the krbtgt lookup failed ({0}).' -f $lookupError }
        Get-ADSBResult -Check KerberosRisk -Severity Review -ObjectName $kdcName -DistinguishedName $krbtgt.DistinguishedName -Detail $detail -Reference $script:ADSBReference.Krbtgt
    }
}
