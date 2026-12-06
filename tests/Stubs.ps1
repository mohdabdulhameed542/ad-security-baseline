function global:Get-ADDomain {
    [CmdletBinding()]
    param([string]$Current, [string]$Identity)
    throw "Unmocked Get-ADDomain ($($PSBoundParameters.Keys -join ', '))."
}

function global:Get-ADForest {
    [CmdletBinding()]
    param([string]$Identity)
    throw "Unmocked Get-ADForest ($($PSBoundParameters.Keys -join ', '))."
}

function global:Get-ADObject {
    [CmdletBinding()]
    param([string]$Identity, [string]$LDAPFilter, [string]$SearchBase, [string[]]$Properties, [string]$Server)
    throw "Unmocked Get-ADObject ($($PSBoundParameters.Keys -join ', '))."
}

function global:Get-ADGroupMember {
    [CmdletBinding()]
    param([string]$Identity, [switch]$Recursive, [string]$Server)
    throw "Unmocked Get-ADGroupMember ($($PSBoundParameters.Keys -join ', '))."
}

function global:Get-ADUser {
    [CmdletBinding()]
    param([string]$Filter, [string]$LDAPFilter, [string]$Identity, [string[]]$Properties, [string]$Server)
    throw "Unmocked Get-ADUser ($($PSBoundParameters.Keys -join ', '))."
}

function global:Get-ADComputer {
    [CmdletBinding()]
    param([string]$Filter, [string]$LDAPFilter, [string[]]$Properties, [string]$Server)
    throw "Unmocked Get-ADComputer ($($PSBoundParameters.Keys -join ', '))."
}

function global:Get-ADDomainController {
    [CmdletBinding()]
    param([string]$Filter, [string]$Server)
    throw "Unmocked Get-ADDomainController ($($PSBoundParameters.Keys -join ', '))."
}

function global:Search-ADAccount {
    [CmdletBinding()]
    param([switch]$AccountInactive, [timespan]$TimeSpan, [string]$Server)
    throw "Unmocked Search-ADAccount ($($PSBoundParameters.Keys -join ', '))."
}

function global:Get-GPOReport {
    [CmdletBinding()]
    param([switch]$All, [string]$Domain, [string]$ReportType)
    throw "Unmocked Get-GPOReport ($($PSBoundParameters.Keys -join ', '))."
}
