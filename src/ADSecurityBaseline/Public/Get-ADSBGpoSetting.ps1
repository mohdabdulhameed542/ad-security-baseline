function Get-ADSBGpoSetting {
    [CmdletBinding()]
    param([string]$Domain)

    try {
        Test-ADSBDependency -ModuleName GroupPolicy -CommandName Get-GPOReport
        $report = if ($Domain) {
            (Get-GPOReport -All -Domain $Domain -ReportType Xml -ErrorAction Stop) -join "`n"
        }
        else {
            (Get-GPOReport -All -ReportType Xml -ErrorAction Stop) -join "`n"
        }
        if ([string]::IsNullOrWhiteSpace($report)) {
            throw 'Get-GPOReport returned no XML.'
        }
        $document = ConvertTo-ADSBGpoXml -Report $report
        $namespaces = [System.Xml.XmlNamespaceManager]::new($document.NameTable)
        $gpoNamespace = 'http://www.microsoft.com/GroupPolicy/Settings'
        $namespaces.AddNamespace('g', $gpoNamespace)
        $namespaces.AddNamespace('sec', "$gpoNamespace/Security")
        $namespaces.AddNamespace('reg', "$gpoNamespace/Registry")
        $namespaces.AddNamespace('xsi', 'http://www.w3.org/2001/XMLSchema-instance')
        if (-not $document.SelectSingleNode('/g:GPO | /GPOs | /g:GPOs', $namespaces)) {
            throw 'The XML root is not a GPO or GPOs report.'
        }
        $gpos = $document.SelectNodes('/g:GPO | /GPOs/g:GPO | /g:GPOs/g:GPO', $namespaces)
    }
    catch {
        Get-ADSBResult -Check GpoSetting -Severity Error -Status Error -Detail "GPO report unavailable. $($_.Exception.Message)" -Reference $script:ADSBReference.GpoReport
        return
    }

    if ($gpos.Count -eq 0) {
        foreach ($policy in $script:ADSBPolicy.Keys) {
            Get-ADSBResult -Check GpoSetting -Severity Information -Status 'Not configured' -Detail "${policy}: Not configured in the report (no GPO entries)." -Reference $script:ADSBPolicy[$policy].Reference
        }
    }

    foreach ($gpo in $gpos) {
        $gpoName = $gpo.SelectSingleNode('g:Name', $namespaces).InnerText
        if ([string]::IsNullOrWhiteSpace($gpoName)) {
            Get-ADSBResult -Check GpoSetting -Severity Error -Status Error -Detail 'A GPO report entry has no name.' -Reference $script:ADSBReference.GpoReport
            continue
        }
        $records = @(Get-ADSBGpoPolicyNode -Gpo $gpo -Namespaces $namespaces)
        foreach ($policy in $script:ADSBPolicy.Keys) {
            $mapping = $script:ADSBPolicy[$policy]
            $key = "MACHINE\System\CurrentControlSet\$($mapping.Key)"
            $matchingRecords = @($records | Where-Object Key -eq $key)
            if ($matchingRecords.Count -eq 0) {
                Get-ADSBResult -Check GpoSetting -Severity Information -Status 'Not configured' -ObjectName $gpoName -Detail "${policy}: Not configured in the report." -Reference $mapping.Reference
                continue
            }
            foreach ($record in $matchingRecords) {
                try {
                    $value = Get-ADSBGpoPolicyValue -Record $record -Type $mapping.Type -Namespaces $namespaces
                    $severity = 'Information'
                    $status = 'Configured'
                    $detail = "${policy}: Configured ($value)."
                    if ($value -in 'Not defined', 'Not configured') {
                        $status = 'Not configured'
                        $detail = "${policy}: Not configured in the report."
                    }
                    elseif ($mapping.Expected) {
                        $comparable = $value
                        if ($mapping.Type -eq 'Boolean') {
                            $comparable = $value -replace '^true$', '1' -replace '^false$', '0'
                        }
                        if ($comparable -eq $mapping.Expected) {
                            $status = 'Compliant'
                            $detail = "${policy}: Compliant ($value)."
                        }
                        else {
                            $status = 'Deviates'
                            $severity = 'Review'
                            $detail = "${policy}: Deviates ($value). Expected value: $($mapping.Expected)."
                        }
                    }
                    Get-ADSBResult -Check GpoSetting -Severity $severity -Status $status -ObjectName $gpoName -Detail $detail -Reference $mapping.Reference
                }
                catch {
                    Get-ADSBResult -Check GpoSetting -Severity Error -Status Error -ObjectName $gpoName -Detail "${policy}: $($_.Exception.Message)" -Reference $mapping.Reference
                }
            }
        }
    }
}
