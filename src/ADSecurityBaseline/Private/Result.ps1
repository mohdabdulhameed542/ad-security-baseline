$script:ADSBResultColumns = @('Check', 'Severity', 'ObjectName', 'DistinguishedName', 'Detail', 'Reference')

function Get-ADSBResult {
    param(
        [string]$Check,
        [string]$Severity,
        [string]$ObjectName,
        [string]$DistinguishedName,
        [string]$Detail,
        [string]$Reference
    )

    [pscustomobject][ordered]@{
        Check             = $Check
        Severity          = $Severity
        ObjectName        = $ObjectName
        DistinguishedName = $DistinguishedName
        Detail            = $Detail
        Reference         = $Reference
    }
}

function ConvertTo-ADSBHtmlRow {
    param(
        [object[]]$Values,
        [switch]$Header
    )

    $tag = 'td'
    if ($Header) {
        $tag = 'th'
    }
    $cells = foreach ($value in $Values) {
        '<{0}>{1}</{0}>' -f $tag, [System.Net.WebUtility]::HtmlEncode([string]$value)
    }
    '<tr>' + ($cells -join '') + '</tr>'
}
