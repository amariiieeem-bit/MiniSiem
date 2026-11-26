<#
.SYNOPSIS
    Enables the Windows audit policies Mini-SIEM relies on.

.DESCRIPTION
    Without these, Windows does not write the events the agent collects.
    Uses audit subcategory GUIDs so it works on any Windows display language.
    Run from an elevated PowerShell:  .\scripts\enable-auditing.ps1
#>
$ErrorActionPreference = "Stop"

$policies = [ordered]@{
    "Logon (4624, 4625)"                    = "{0CCE9215-69AE-11D9-BED3-505054503030}"
    "Account Lockout (4625 locked)"         = "{0CCE9217-69AE-11D9-BED3-505054503030}"
    "User Account Management (4720, 4726, 4740)" = "{0CCE9235-69AE-11D9-BED3-505054503030}"
    "Security Group Management (4728, 4732, 4756)" = "{0CCE9237-69AE-11D9-BED3-505054503030}"
}

foreach ($name in $policies.Keys) {
    & auditpol.exe /set /subcategory:"$($policies[$name])" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $name (run as administrator)" }
    Write-Host "Enabled: $name"
}
Write-Host "Event 1102 (audit log cleared) is always logged by Windows."
