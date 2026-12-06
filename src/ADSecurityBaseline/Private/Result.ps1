$script:ADSBResultColumns = @('Check', 'Severity', 'ObjectName', 'DistinguishedName', 'Detail', 'Reference', 'Status')

function Get-ADSBResult {
    param(
        [string]$Check,
        [string]$Severity,
        [string]$ObjectName,
        [string]$DistinguishedName,
        [string]$Detail,
        [string]$Reference,
        [string]$Status
    )

    [pscustomobject][ordered]@{
        Check             = $Check
        Severity          = $Severity
        ObjectName        = $ObjectName
        DistinguishedName = $DistinguishedName
        Detail            = $Detail
        Reference         = $Reference
        Status            = $Status
    }
}

function ConvertTo-ADSBCsvRow {
    param([object]$Row)

    $cells = [ordered]@{}
    foreach ($property in $Row.PSObject.Properties) {
        $value = $property.Value
        if ($value -is [string] -and $value -match "^[=+@\-`t`r]") {
            $value = "'" + $value
        }
        $cells[$property.Name] = $value
    }
    [pscustomobject]$cells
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
