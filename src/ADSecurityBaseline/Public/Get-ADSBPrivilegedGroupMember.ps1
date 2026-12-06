function Get-ADSBPrivilegedGroupMember {
    [CmdletBinding()]
    param()

    $domain = Get-ADSBLocalDomain
    $root = Get-ADSBRootDomain -Domain $domain
    $groups = @(Get-ADSBPrivilegedGroup -Domain $domain -RootDomain $root)
    $memberships = @(Get-ADSBMembership -Group $groups)
    $privileged = Get-ADSBMemberSidSet -Membership $memberships

    foreach ($entry in $memberships) {
        $detail = 'Recursive member of {0} ({1}).' -f $entry.Group.Name, $entry.Group.Domain
        Get-ADSBResult -Check PrivilegedGroupMember -Severity Information -ObjectName $entry.Member.Name -DistinguishedName $entry.Member.DistinguishedName -Detail $detail -Reference $script:ADSBReference.GroupMember
    }

    $protectedGroups = @(Get-ADSBGroup -Domain $domain -Sid "$($domain.DomainSID)-525")
    $protected = Get-ADSBMemberSidSet -Membership @(Get-ADSBMembership -Group $protectedGroups)
    foreach ($account in Get-ADSBAccount -Domain $domain -Properties userAccountControl) {
        $sid = [string]$account.SID
        $uac = $account.userAccountControl
        if ($account.ObjectClass -ne 'computer' -and $privileged.ContainsKey($sid) -and $null -ne $uac -and -not ($uac -band 0x2) -and -not $protected.ContainsKey($sid)) {
            $detail = 'Enabled privileged account outside Protected Users. Review eligibility before changing membership.'
            Get-ADSBResult -Check PrivilegedGroupMember -Severity Review -ObjectName $account.Name -DistinguishedName $account.DistinguishedName -Detail $detail -Reference $script:ADSBReference.ProtectedUsers
        }
    }

    foreach ($account in Get-ADUser -LDAPFilter '(adminCount=*)' -Properties adminCount -Server $domain.PDCEmulator -ErrorAction Stop) {
        if ($account.adminCount -and -not $privileged.ContainsKey([string]$account.SID)) {
            $detail = 'adminCount is set. The account is absent from the audited recursive privileged group memberships.'
            Get-ADSBResult -Check PrivilegedGroupMember -Severity Review -ObjectName $account.Name -DistinguishedName $account.DistinguishedName -Detail $detail -Reference $script:ADSBReference.AdminCount
        }
    }
}
