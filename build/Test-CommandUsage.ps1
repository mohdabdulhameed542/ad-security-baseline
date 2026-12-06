[CmdletBinding()]
param([switch]$RequireRsat)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$source = Join-Path -Path $root -ChildPath 'src/ADSecurityBaseline'
$module = Import-Module -Name "$source/ADSecurityBaseline.psd1" -Force -PassThru
$rsatCommands = @{
    'Get-ADDomain'           = 'ActiveDirectory'
    'Get-ADForest'           = 'ActiveDirectory'
    'Get-ADObject'           = 'ActiveDirectory'
    'Get-ADGroupMember'      = 'ActiveDirectory'
    'Get-ADUser'             = 'ActiveDirectory'
    'Get-ADComputer'         = 'ActiveDirectory'
    'Get-ADDomainController' = 'ActiveDirectory'
    'Search-ADAccount'       = 'ActiveDirectory'
    'Get-GPOReport'          = 'GroupPolicy'
}
$available = @{}
foreach ($name in 'ActiveDirectory', 'GroupPolicy') {
    # GroupPolicy does not declare Core compatibility, so PowerShell 7 lists it only with -SkipEditionCheck.
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $available[$name] = [bool](Get-Module -ListAvailable -SkipEditionCheck -Name $name)
        if ($available[$name]) {
            Import-Module -Name $name -SkipEditionCheck -ErrorAction Stop
        }
    }
    else {
        $available[$name] = [bool](Get-Module -ListAvailable -Name $name)
        if ($available[$name]) {
            Import-Module -Name $name -ErrorAction Stop
        }
    }
}

$unverified = @{}
$metadata = @{}
$errors = [System.Collections.Generic.List[string]]::new()
foreach ($file in Get-ChildItem -LiteralPath $source -Recurse -File) {
    if ($file.Extension -notin '.ps1', '.psm1', '.psd1') {
        continue
    }
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
    foreach ($parseError in $parseErrors) {
        $errors.Add(('{0}:{1}: {2}' -f $file.Name, $parseError.Extent.StartLineNumber, $parseError.Message))
    }
    $commands = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($command in $commands) {
        $location = '{0}:{1}' -f $file.Name, $command.Extent.StartLineNumber
        $name = $command.GetCommandName()
        if ($command.InvocationOperator -eq 'Dot' -and $command.CommandElements.Count -eq 1) {
            $target = $command.CommandElements[0].Value
            if ($target -match '^\$PSScriptRoot/((?:Private|Public)/[\w-]+\.ps1)$' -and
                (Test-Path -LiteralPath "$source/$($Matches[1])" -PathType Leaf)) {
                continue
            }
        }
        if (-not $name) {
            $errors.Add("$location - Cannot resolve a dynamic command.")
            continue
        }
        if ($command.CommandElements.Where({ $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.Splatted }).Count) {
            $errors.Add("$location - Cannot verify splatted parameters for $name.")
            continue
        }
        $rsat = $rsatCommands[$name]
        if ($rsat -and -not $available[$rsat]) {
            $unverified[$name] = $rsat
            continue
        }
        if (-not $metadata.ContainsKey($name)) {
            $lookup = $name
            if ($rsat) {
                $lookup = "$rsat\$name"
            }
            try {
                $metadata[$name] = & $module { param($LookupName) (Get-Command -Name $LookupName -ErrorAction Stop).Parameters } $lookup
            }
            catch {
                $errors.Add("$location - Cannot resolve $lookup. $($_.Exception.Message)")
                continue
            }
        }
        $parameters = $metadata[$name]
        foreach ($argument in $command.CommandElements) {
            if ($argument -isnot [System.Management.Automation.Language.CommandParameterAst]) {
                continue
            }
            $parameterName = $argument.ParameterName
            if (-not $parameters -or (-not $parameters.ContainsKey($parameterName) -and $parameterName -notin @($parameters.Values.Aliases))) {
                $errors.Add("$location - $name has no named parameter -$parameterName.")
            }
        }
    }
}

foreach ($name in ($unverified.Keys | Sort-Object)) {
    $message = "unverified-local: $name ($($unverified[$name]) unavailable)"
    Write-Output $message
    if ($RequireRsat) {
        $errors.Add($message)
    }
}
if ($errors.Count) {
    throw ($errors -join [Environment]::NewLine)
}
Write-Output 'Command usage check passed.'
