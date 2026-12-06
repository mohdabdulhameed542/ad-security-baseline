function Get-ADSBGpoSetting {
    [CmdletBinding()]
    param()

    Test-ADSBDependency -ModuleName GroupPolicy -CommandName Get-GPOReport
    $report = (Get-GPOReport -All -ReportType Xml -ErrorAction Stop) -join "`n"
    if ([string]::IsNullOrWhiteSpace($report)) {
        throw 'Get-GPOReport returned no XML.'
    }
    $document = ConvertTo-ADSBGpoXml -Report $report
    $gpos = $document.SelectNodes("//*[local-name()='GPO']")

    if ($gpos.Count -eq 0) {
        foreach ($policy in $script:ADSBPolicy.Keys) {
            $detail = "$($policy): Not configured in the report (no GPO entries)."
            Get-ADSBResult -Check GpoSetting -Severity Information -Detail $detail -Reference $script:ADSBPolicy[$policy]
        }
    }

    foreach ($gpo in $gpos) {
        $gpoName = $gpo.SelectSingleNode("./*[local-name()='Name']").InnerText
        $labels = $gpo.SelectNodes("./*[local-name()='Computer']//*[not(*) and (local-name()='Name' or local-name()='DisplayName' or local-name()='PolicyName')]")
        foreach ($policy in $script:ADSBPolicy.Keys) {
            $matchingLabels = @(foreach ($label in $labels) {
                if ($label.InnerText -ceq $policy) {
                    $label
                }
            })
            if ($matchingLabels.Count -eq 0) {
                Get-ADSBResult -Check GpoSetting -Severity Information -ObjectName $gpoName -Detail "$($policy): Not configured in the report." -Reference $script:ADSBPolicy[$policy]
                continue
            }
            foreach ($label in $matchingLabels) {
                $value = Get-ADSBGpoPolicyValue -Label $label
                $status = "Configured ($value)."
                if ($value -in 'Not defined', 'Not configured') {
                    $status = 'Not configured in the report.'
                }
                elseif (-not $value) {
                    $status = 'Named in the report. Setting value unavailable.'
                }
                Get-ADSBResult -Check GpoSetting -Severity Information -ObjectName $gpoName -Detail "$($policy): $status" -Reference $script:ADSBPolicy[$policy]
            }
        }
    }
}
