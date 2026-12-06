function Get-ADSBDangerousAcl {
    [CmdletBinding()]
    param(
        [ValidateScript({ $_.Trustee -and $_.DistinguishedName -and $_.Right })]
        [object[]]$Exclusion,

        [switch]$NoDefaultExclusion
    )

    $domain = Get-ADSBLocalDomain
    $root = Get-ADSBRootDomain -Domain $domain
    if (-not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) {
        throw 'The ActiveDirectory AD: drive is unavailable. Run this check from a domain-joined Windows workstation with the RSAT AD provider loaded.'
    }

    $targets = @(
        [pscustomobject]@{ Name = $domain.DNSRoot; DistinguishedName = $domain.DistinguishedName }
        [pscustomobject]@{ Name = 'AdminSDHolder'; DistinguishedName = "CN=AdminSDHolder,CN=System,$($domain.DistinguishedName)" }
        Get-ADSBPrivilegedGroup -Domain $domain -RootDomain $root
    )

    # Default trustees of the domain root, AdminSDHolder and the privileged groups: SYSTEM, Enterprise Domain
    # Controllers, BUILTIN\Administrators, Domain Admins, Domain Controllers and Enterprise Admins.
    $defaultTrustee = @{}
    if (-not $NoDefaultExclusion) {
        $defaultSids = @(
            'S-1-5-18'
            'S-1-5-9'
            'S-1-5-32-544'
            "$($domain.DomainSID)-512"
            "$($domain.DomainSID)-516"
            "$($root.DomainSID)-519"
        )
        foreach ($sid in $defaultSids) {
            $defaultTrustee[$sid] = $true
        }
    }

    foreach ($target in $targets) {
        # The AD: provider path is documented at https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932(v=ws.10)
        try {
            $acl = Get-Acl -LiteralPath ('AD:\{0}' -f $target.DistinguishedName) -ErrorAction Stop
            $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
        }
        catch {
            $detail = "ACL unavailable for $($target.DistinguishedName). $($_.Exception.Message)"
            Get-ADSBResult -Check DangerousAcl -Severity Error -Status Unreadable -ObjectName $target.Name -DistinguishedName $target.DistinguishedName -Detail $detail -Reference $script:ADSBReference.DirectoryRights
            continue
        }
        foreach ($ace in $rules) {
            $trustee = $ace.IdentityReference.Value
            if ($ace.AccessControlType -ne 'Allow' -or $defaultTrustee.ContainsKey($trustee)) {
                continue
            }

            $rights = $ace.ActiveDirectoryRights
            $context = 'Trustee {0}, object type {1}, inherited object type {2}, inheritance {3}, inherited {4}.' -f $trustee, $ace.ObjectType, $ace.InheritedObjectType, $ace.InheritanceType, $ace.IsInherited
            $genericAll = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
            $matchesByRight = [ordered]@{}
            if (($rights -band $genericAll) -eq $genericAll) {
                $matchesByRight['GenericAll'] = $script:ADSBReference.DirectoryRights
            }
            else {
                foreach ($right in 'WriteDacl', 'WriteOwner', 'GenericWrite') {
                    $mask = [System.DirectoryServices.ActiveDirectoryRights]$right
                    if (($rights -band $mask) -eq $mask) {
                        $matchesByRight[$right] = $script:ADSBReference.DirectoryRights
                    }
                }
            }

            if ($rights -band [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) {
                $extended = $script:ADSBExtendedRight[[string]$ace.ObjectType]
                if ($extended) {
                    $matchesByRight[$extended.Name] = $extended.Reference
                }
                elseif ($ace.ObjectType -eq [guid]::Empty -and ($rights -band $genericAll) -ne $genericAll) {
                    $matchesByRight['Unscoped extended-right grant'] = $script:ADSBReference.DirectoryRights
                }
            }
            foreach ($right in $matchesByRight.Keys) {
                $excluded = $Exclusion | Where-Object {
                    $_.Trustee -eq $trustee -and
                    $_.DistinguishedName -eq $target.DistinguishedName -and
                    $_.Right -eq $right
                }
                if (-not $excluded) {
                    Get-ADSBResult -Check DangerousAcl -Severity High -ObjectName $target.Name -DistinguishedName $target.DistinguishedName -Detail "$right. $context" -Reference $matchesByRight[$right]
                }
            }
        }
    }
}
