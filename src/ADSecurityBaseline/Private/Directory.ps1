function Test-ADSBDependency {
    param(
        [string]$ModuleName,
        [string]$CommandName
    )

    try {
        # Looking up an exact module-qualified command triggers module autoloading.
        $null = Get-Command -Name "$ModuleName\$CommandName" -ErrorAction Stop
    }
    catch {
        if (-not (Get-Module -ListAvailable -Name $ModuleName)) {
            throw "The $ModuleName RSAT module is required. Install the RSAT feature for $ModuleName and rerun the check. $($_.Exception.Message)"
        }
        throw "The $ModuleName RSAT module could not load in this PowerShell session. $($_.Exception.Message)"
    }
}

function Get-ADSBLocalDomain {
    Test-ADSBDependency -ModuleName ActiveDirectory -CommandName Get-ADDomain
    Get-ADDomain -Current LocalComputer -ErrorAction Stop
}

function Get-ADSBRootDomain {
    param([object]$Domain)

    $forest = Get-ADForest -Identity $Domain.Forest -ErrorAction Stop
    if ($forest.RootDomain -eq $Domain.DNSRoot) {
        return $Domain
    }
    Get-ADDomain -Identity $forest.RootDomain -ErrorAction Stop
}

function ConvertTo-ADSBFilterSid {
    param([string]$Sid)

    $identifier = [System.Security.Principal.SecurityIdentifier]::new($Sid)
    $bytes = [byte[]]::new($identifier.BinaryLength)
    $identifier.GetBinaryForm($bytes, 0)
    $escaped = foreach ($byte in $bytes) {
        '\{0:x2}' -f $byte
    }
    $escaped -join ''
}

function Get-ADSBGroup {
    param(
        [object]$Domain,
        [string[]]$Sid
    )

    if (-not $Sid) {
        return
    }
    $clauses = foreach ($identifier in $Sid) {
        '(objectSid={0})' -f (ConvertTo-ADSBFilterSid -Sid $identifier)
    }
    $filter = '(&(objectClass=group)(|{0}))' -f ($clauses -join '')
    foreach ($group in Get-ADObject -LDAPFilter $filter -SearchBase $Domain.DistinguishedName -Server $Domain.PDCEmulator -ErrorAction Stop) {
        [pscustomobject]@{ Name = $group.Name; DistinguishedName = $group.DistinguishedName; Server = $Domain.PDCEmulator; Domain = $Domain.DNSRoot }
    }
}

function Get-ADSBPrivilegedGroup {
    param(
        [object]$Domain,
        [object]$RootDomain
    )

    # Well-known group SIDs: https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids
    $localSids = @(
        'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549'
        'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-552'
        foreach ($rid in 512, 516, 520, 521, 526) {
            '{0}-{1}' -f $Domain.DomainSID, $rid
        }
    )
    $forestSids = foreach ($rid in 518, 519, 527) {
        '{0}-{1}' -f $RootDomain.DomainSID, $rid
    }

    if ($Domain.DomainSID -eq $RootDomain.DomainSID) {
        $localSids += $forestSids
    }
    else {
        Get-ADSBGroup -Domain $RootDomain -Sid $forestSids
    }
    Get-ADSBGroup -Domain $Domain -Sid $localSids
}

function Get-ADSBMembership {
    param([object[]]$Group)

    foreach ($entry in $Group) {
        foreach ($member in Get-ADGroupMember -Identity $entry.DistinguishedName -Recursive -Server $entry.Server -ErrorAction Stop) {
            [pscustomobject]@{ Group = $entry; Member = $member }
        }
    }
}

function Get-ADSBMemberSidSet {
    param([object[]]$Membership)

    $sids = @{}
    foreach ($entry in $Membership) {
        $sid = [string]$entry.Member.SID
        if ($sid) {
            $sids[$sid] = $true
        }
    }
    $sids
}

function Get-ADSBAccount {
    param(
        [object]$Domain,
        [string[]]$Properties
    )

    Get-ADUser -Filter '*' -Properties $Properties -Server $Domain.PDCEmulator -ErrorAction Stop
    Get-ADComputer -Filter '*' -Properties $Properties -Server $Domain.PDCEmulator -ErrorAction Stop
}
