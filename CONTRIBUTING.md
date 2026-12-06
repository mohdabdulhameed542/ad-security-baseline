# Contributing

Install Pester 5 and PSScriptAnalyzer on Windows, then run the same checks used in CI.

```powershell
Install-Module -Name Pester -MinimumVersion 5.0.0 -Scope CurrentUser -AllowClobber
Install-Module -Name PSScriptAnalyzer -Scope CurrentUser
./build/Invoke-Checks.ps1
```

Use `-RequireRsat` to require local metadata for both RSAT modules. The tests use stubs and fixtures in both modes.

Keep pull requests focused and compatible with Windows PowerShell 5.1 and PowerShell 7.4 or later on Windows. Include a fixture for changes that affect parsing or detection, and cite the relevant URL from `docs/sources.md` for product claims. Keep directory operations read-only.
