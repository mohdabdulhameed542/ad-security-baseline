function Invoke-ADSBAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$OutputPath,

        [ValidateSet('PrivilegedGroupMember', 'KerberosRisk', 'Delegation', 'AccountHygiene', 'DangerousAcl', 'LapsCoverage', 'GpoSetting')]
        [string[]]$Check = @('PrivilegedGroupMember', 'KerberosRisk', 'Delegation', 'AccountHygiene', 'DangerousAcl', 'LapsCoverage', 'GpoSetting'),

        [ValidateScript({ $_ -gt [timespan]::Zero })]
        [timespan]$InactiveTimeSpan = [timespan]::FromDays(90)
    )

    $provider = $null
    $drive = $null
    $directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem') {
        throw 'OutputPath must be a filesystem directory.'
    }

    $byCheck = [ordered]@{}
    foreach ($name in $Check) {
        if ($byCheck.Contains($name)) {
            continue
        }
        Write-Verbose "Running $name."
        $rows = @(switch ($name) {
            'PrivilegedGroupMember' { Get-ADSBPrivilegedGroupMember }
            'KerberosRisk'          { Get-ADSBKerberosRisk }
            'Delegation'            { Get-ADSBDelegation }
            'AccountHygiene'        { Get-ADSBAccountHygiene -InactiveTimeSpan $InactiveTimeSpan }
            'DangerousAcl'          { Get-ADSBDangerousAcl }
            'LapsCoverage'          { Get-ADSBLapsCoverage }
            'GpoSetting'            { Get-ADSBGpoSetting }
        })
        $byCheck[$name] = $rows
    }

    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        $null = New-Item -Path $directory -ItemType Directory -ErrorAction Stop
    }
    $htmlPath = [System.IO.Path]::Combine($directory, 'summary.html')
    $paths = @{}
    foreach ($entry in $byCheck.GetEnumerator()) {
        $paths[$entry.Key] = [System.IO.Path]::Combine($directory, "$($entry.Key).csv")
    }
    foreach ($path in @($htmlPath) + @($paths.Values)) {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint))) {
            throw "The report path is a directory or a reparse point: $path"
        }
    }

    foreach ($entry in $byCheck.GetEnumerator()) {
        $path = $paths[$entry.Key]
        if ($entry.Value.Count -gt 0) {
            $entry.Value | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        }
        else {
            $header = '"' + ($script:ADSBResultColumns -join '","') + '"'
            Set-Content -LiteralPath $path -Value $header -Encoding UTF8 -ErrorAction Stop
        }
    }

    $html = @(
        '<!doctype html>'
        '<html lang="en"><head><meta charset="utf-8"><title>AD security audit</title>'
        '<style>body{font:1rem system-ui;margin:2rem}table{border-collapse:collapse}th,td{border:1px solid #999;padding:.4rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}</style></head>'
        '<body><h1>AD security audit</h1>'
        foreach ($entry in $byCheck.GetEnumerator()) {
            '<h2>{0}</h2>' -f [System.Net.WebUtility]::HtmlEncode($entry.Key)
            '<p>{0} rows</p>' -f $entry.Value.Count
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
    Set-Content -LiteralPath $htmlPath -Value $html -Encoding UTF8 -ErrorAction Stop

    foreach ($rows in $byCheck.Values) {
        $rows
    }
}
