[CmdletBinding()]
param([switch]$RequireRsat)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$pester = Get-Module -ListAvailable -Name Pester |
    Where-Object { $_.Version.Major -ge 5 } |
    Sort-Object -Property Version -Descending |
    Select-Object -First 1
if (-not $pester) {
    throw 'Pester 5 or later is required. Install it as described in CONTRIBUTING.md.'
}
Import-Module -Name $pester.Path -Force
Import-Module -Name PSScriptAnalyzer

$analysis = @(Invoke-ScriptAnalyzer -Path $root -Recurse -Settings "$root/PSScriptAnalyzerSettings.psd1")
if ($analysis.Count -gt 0) {
    $analysis | Format-Table -Property ScriptName, Line, RuleName, Message -Wrap | Out-Host
    throw "PSScriptAnalyzer reported $($analysis.Count) findings."
}
Write-Output 'PSScriptAnalyzer reported zero findings.'

& "$PSScriptRoot/Test-CommandUsage.ps1" -RequireRsat:$RequireRsat

$configuration = New-PesterConfiguration
$configuration.Run.Path = "$root/tests"
$configuration.Run.PassThru = $true
$configuration.Output.Verbosity = 'Detailed'
if ($configuration.PSObject.Properties['TestRegistry']) {
    $configuration.TestRegistry.Enabled = $false
}
$result = Invoke-Pester -Configuration $configuration
if ($result.Result -ne 'Passed') {
    throw "Pester result: $($result.Result)."
}
