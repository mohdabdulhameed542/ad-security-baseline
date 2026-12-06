Describe 'Read-only source boundary' {
    It 'allows only audit commands and confines file writes to the report function' {
        $source = Join-Path -Path $PSScriptRoot -ChildPath '../src'
        $writes = @{
            'Export-Csv' = 'LiteralPath $path'
            'Set-Content' = 'LiteralPath $runPath'
            'Out-File' = 'LiteralPath $(path|htmlPath)'
            'New-Item' = 'Path $(directory|runPath)'
        }
        $violations = foreach ($file in Get-ChildItem -LiteralPath $source -Recurse -File) {
            if ($file.Extension -notin '.ps1', '.psm1', '.psd1') {
                continue
            }
            $tokens = $null
            $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
            $parseErrors | ForEach-Object { $_.Message }
            foreach ($command in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = $command.GetCommandName()
                if ($command.InvocationOperator -eq 'Dot' -and $command.CommandElements[0].Value -match '^\$PSScriptRoot/(?:Private|Public)/[\w-]+\.ps1$') {
                    continue
                }
                if ($name -match '^(Get|Search|Test|Export|ConvertTo)-' -or $name -in 'Invoke-ADSBAudit', 'Write-Verbose', 'Where-Object', 'Select-Object', 'Out-File', 'Set-Content', 'New-Item') {
                    if ($writes.ContainsKey($name)) {
                        $pattern = '-' + ($writes[$name] -replace '\$', '\$') + '\b'
                        if ($file.Name -ne 'Invoke-ADSBAudit.ps1' -or $command.Extent.Text -notmatch $pattern) {
                            '{0}:{1}: file write outside the report output boundary' -f $file.Name, $command.Extent.StartLineNumber
                        }
                    }
                    continue
                }
                '{0}:{1}: {2}' -f $file.Name, $command.Extent.StartLineNumber, $command.Extent.Text
            }
        }
        $violations | Should -BeNullOrEmpty
    }
}
