function Get-ADSBDangerousAcl {
    [CmdletBinding()]
    param()

    $domain = Get-ADSBLocalDomain
    $root = Get-ADSBRootDomain -Domain $domain
    if (-not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) {
        throw 'The ActiveDirectory AD: drive is unavailable. Run this check from a domain-joined Windows workstation with the RSAT AD provider loaded in this session.'
    }

    # Well-known account and group SIDs: https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids
    $allowed = @(
        'S-1-5-32-544'
        "$($domain.DomainSID)-500"
        "$($domain.DomainSID)-512"
        "$($domain.DomainSID)-516"
        "$($root.DomainSID)-519"
    )
    $targets = @(
        [pscustomobject]@{ Name = $domain.DNSRoot; DistinguishedName = $domain.DistinguishedName }
        [pscustomobject]@{ Name = 'AdminSDHolder'; DistinguishedName = "CN=AdminSDHolder,CN=System,$($domain.DistinguishedName)" }
        Get-ADSBPrivilegedGroup -Domain $domain -RootDomain $root
    )

    foreach ($target in $targets) {
        # The AD: provider path is documented at https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd378932(v=ws.10)
        $acl = Get-Acl -LiteralPath ('AD:\{0}' -f $target.DistinguishedName) -ErrorAction Stop
        foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            $trustee = $ace.IdentityReference.Value
            if ($ace.AccessControlType -ne 'Allow' -or $trustee -in $allowed) {
                continue
            }

            $rights = $ace.ActiveDirectoryRights
            $context = 'Trustee {0}, object type {1}, inherited object type {2}, inheritance {3}, inherited {4}.' -f $trustee, $ace.ObjectType, $ace.InheritedObjectType, $ace.InheritanceType, $ace.IsInherited
            $genericAll = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
            if (($rights -band $genericAll) -eq $genericAll) {
                Get-ADSBResult -Check DangerousAcl -Severity High -ObjectName $target.Name -DistinguishedName $target.DistinguishedName -Detail "GenericAll. $context" -Reference $script:ADSBReference.DirectoryRights
            }
            else {
                foreach ($right in 'WriteDacl', 'WriteOwner', 'GenericWrite') {
                    $mask = [System.DirectoryServices.ActiveDirectoryRights]$right
                    if (($rights -band $mask) -eq $mask) {
                        Get-ADSBResult -Check DangerousAcl -Severity High -ObjectName $target.Name -DistinguishedName $target.DistinguishedName -Detail "$right. $context" -Reference $script:ADSBReference.DirectoryRights
                    }
                }
            }

            if ($rights -band [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) {
                $extended = $script:ADSBExtendedRight[[string]$ace.ObjectType]
                if ($extended) {
                    Get-ADSBResult -Check DangerousAcl -Severity High -ObjectName $target.Name -DistinguishedName $target.DistinguishedName -Detail "$($extended.Name). $context" -Reference $extended.Reference
                }
                elseif ($ace.ObjectType -eq [guid]::Empty -and ($rights -band $genericAll) -ne $genericAll) {
                    Get-ADSBResult -Check DangerousAcl -Severity High -ObjectName $target.Name -DistinguishedName $target.DistinguishedName -Detail "Unscoped extended-right grant. $context" -Reference $script:ADSBReference.DirectoryRights
                }
            }
        }
    }
}
