# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a security problem.

Include what you found, how to reproduce it, and the impact you expect. You should get an acknowledgement within seven days.

## Scope

In scope: the PowerShell module under `src/`, the scripts under `build/` and the CI workflow. Examples are a way to make an audit write outside the chosen output directory, change directory objects, or leak data from CSV, HTML or JSON output.

Out of scope: weaknesses in Active Directory, Group Policy or the RSAT modules themselves. Report those to Microsoft.

## Supported versions

Only the latest release on the default branch receives fixes.
