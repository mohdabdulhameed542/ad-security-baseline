$script:ADSBAuditChecks = @('PrivilegedGroupMember', 'KerberosRisk', 'Delegation', 'AccountHygiene', 'DangerousAcl', 'LapsCoverage', 'GpoSetting')

function Invoke-ADSBAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$OutputPath,

        [ValidateSet('PrivilegedGroupMember', 'KerberosRisk', 'Delegation', 'AccountHygiene', 'DangerousAcl', 'LapsCoverage', 'GpoSetting')]
        [string[]]$Check = $script:ADSBAuditChecks,

        [ValidateScript({ $_ -gt [timespan]::Zero })]
        [timespan]$InactiveTimeSpan = [timespan]::FromDays(90),

        [ValidateScript({ $_.Trustee -and $_.DistinguishedName -and $_.Right })]
        [object[]]$Exclusion,

        [switch]$NoDefaultExclusion,

        [switch]$UseOutputPath
    )

    $provider = $null
    $drive = $null
    $directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem') {
        throw 'OutputPath must be a filesystem directory.'
    }

    $started = [datetime]::UtcNow
    $domain = (Get-ADSBLocalDomain).DNSRoot
    if ($domain -notmatch '\A[a-z0-9][a-z0-9.-]*\z') {
        throw 'The local domain does not have a usable DNS name.'
    }

    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        $null = New-Item -Path $directory -ItemType Directory -Force -ErrorAction Stop
    }
    if (-not $UseOutputPath) {
        $stamp = $started.ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
        $runDirectory = [System.IO.Path]::Combine($directory, "$domain-$stamp")
        $directory = $runDirectory
        $suffix = 1
        while ($true) {
            try {
                $null = New-Item -Path $directory -ItemType Directory -ErrorAction Stop
                break
            }
            catch {
                if (-not (Test-Path -LiteralPath $directory)) {
                    throw
                }
                $directory = "$runDirectory-$suffix"
                $suffix++
            }
        }
    }
    $item = Get-Item -LiteralPath $directory -Force -ErrorAction Stop
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "The run directory is a reparse point: $directory"
    }
    if (Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop | Select-Object -First 1) {
        throw "The run directory is not empty: $directory"
    }

    $runPath = [System.IO.Path]::Combine($directory, 'run.json')
    $null = New-Item -Path $runPath -ItemType File -ErrorAction Stop
    $htmlPath = [System.IO.Path]::Combine($directory, 'summary.html')
    $byCheck = [ordered]@{}
    $checks = [ordered]@{}
    foreach ($name in $script:ADSBAuditChecks) {
        $checks[$name] = [ordered]@{ Status = 'Skipped'; RowCount = 0 }
    }
    foreach ($name in $Check) {
        if ($byCheck.Contains($name)) {
            continue
        }
        Write-Verbose "Running $name."
        $rows = @()
        $status = [ordered]@{ Status = 'Completed'; RowCount = 0 }
        try {
            $rows = @(switch ($name) {
                'PrivilegedGroupMember' { Get-ADSBPrivilegedGroupMember -ErrorAction Stop }
                'KerberosRisk'          { Get-ADSBKerberosRisk -ErrorAction Stop }
                'Delegation'            { Get-ADSBDelegation -ErrorAction Stop }
                'AccountHygiene'        { Get-ADSBAccountHygiene -InactiveTimeSpan $InactiveTimeSpan -ErrorAction Stop }
                'DangerousAcl' {
                    if ($Exclusion) {
                        Get-ADSBDangerousAcl -Exclusion $Exclusion -NoDefaultExclusion:$NoDefaultExclusion -ErrorAction Stop
                    }
                    else {
                        Get-ADSBDangerousAcl -NoDefaultExclusion:$NoDefaultExclusion -ErrorAction Stop
                    }
                }
                'LapsCoverage'          { Get-ADSBLapsCoverage -ErrorAction Stop }
                'GpoSetting'            { Get-ADSBGpoSetting -Domain $domain -ErrorAction Stop }
            })
            $rowErrors = @($rows | Where-Object { $_.Severity -eq 'Error' })
            if ($rowErrors.Count) {
                $status.Status = 'Error'
                $status.Message = $rowErrors.Detail -join "`n"
            }
        }
        catch {
            $status.Status = 'Error'
            $status.Message = $_.Exception.Message
        }
        $status.RowCount = $rows.Count
        $checks[$name] = $status
        $byCheck[$name] = $rows
    }

    foreach ($entry in $byCheck.GetEnumerator()) {
        $path = [System.IO.Path]::Combine($directory, "$($entry.Key).csv")
        if ($entry.Value.Count -gt 0) {
            $csvRows = foreach ($row in $entry.Value) {
                ConvertTo-ADSBCsvRow -Row $row
            }
            $csvRows | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 -NoClobber -ErrorAction Stop
        }
        else {
            $header = '"' + ($script:ADSBResultColumns -join '","') + '"'
            $header | Out-File -LiteralPath $path -Encoding UTF8 -NoClobber -ErrorAction Stop
        }
    }

    $html = @(
        '<!doctype html>'
        '<html lang="en"><head><meta charset="utf-8"><title>AD security audit</title>'
        '<style>body{font:1rem system-ui;margin:2rem}table{border-collapse:collapse}th,td{border:1px solid #999;padding:.4rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}</style></head>'
        '<body><h1>AD security audit</h1>'
        foreach ($entry in $byCheck.GetEnumerator()) {
            '<h2>{0}</h2>' -f [System.Net.WebUtility]::HtmlEncode($entry.Key)
            $status = $checks[$entry.Key]
            '<p>{0}. {1} rows.</p>' -f $status.Status, $status.RowCount
            if ($status.Message) {
                '<p>{0}</p>' -f [System.Net.WebUtility]::HtmlEncode($status.Message)
            }
            '<table><thead>'
            ConvertTo-ADSBHtmlRow -Values $script:ADSBResultColumns -Header
            '</thead><tbody>'
            foreach ($row in $entry.Value) {
                $values = foreach ($column in $script:ADSBResultColumns) {
                    $row.$column
                }
                ConvertTo-ADSBHtmlRow -Values $values
            }
            '</tbody></table>'
        }
        '</body></html>'
    )
    $html | Out-File -LiteralPath $htmlPath -Encoding UTF8 -NoClobber -ErrorAction Stop

    $run = [ordered]@{
        Domain        = $domain
        StartedUtc    = $started.ToString('o')
        EndedUtc      = [datetime]::UtcNow.ToString('o')
        ModuleVersion = [string]$MyInvocation.MyCommand.Module.Version
        Checks        = $checks
    }
    $json = ConvertTo-Json -InputObject $run -Depth 4
    Set-Content -LiteralPath $runPath -Value $json -Encoding UTF8 -ErrorAction Stop

    foreach ($rows in $byCheck.Values) {
        $rows
    }
}
