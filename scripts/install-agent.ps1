<#
.SYNOPSIS
    Installs the Mini-SIEM agent as a Windows scheduled task that starts at boot.

.DESCRIPTION
    Registers the task "MiniSIEM Agent", running as SYSTEM (needed to read the
    Security log) at every startup, restarted automatically if it stops.
    Run from an elevated PowerShell:  .\scripts\install-agent.ps1
    Remove it with:                   .\scripts\uninstall-agent.ps1

.PARAMETER Server
    Mini-SIEM server URL. Defaults to MINISIEM_SERVER_URL from .env.

.PARAMETER Python
    Path to python.exe. Defaults to the python found on PATH.
#>
[CmdletBinding()]
param(
    [string]$Server,
    [string]$Python,
    [string]$TaskName = "MiniSIEM Agent"
)
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell (Run as administrator)."
}

$projectRoot = Split-Path -Parent $PSScriptRoot
if (-not $Python) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) { throw "python.exe not found on PATH; pass -Python C:\path\to\python.exe" }
    $Python = $cmd.Source
}
if ($Python -like "*WindowsApps*") {
    throw "The Microsoft Store python alias cannot run as SYSTEM. Pass -Python with a real install path."
}

$arguments = "-m minisiem agent"
if ($Server) { $arguments += " --server `"$Server`"" }

# The agent reads MINISIEM_API_KEY / MINISIEM_SERVER_URL from the project's .env file
if (-not (Test-Path (Join-Path $projectRoot ".env"))) {
    Write-Warning "No .env file in ${projectRoot}: the agent will run without an API key."
}

$action = New-ScheduledTaskAction -Execute $Python -Argument $arguments -WorkingDirectory $projectRoot
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero)
$taskPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Principal $taskPrincipal -Description "Ships Windows security events to Mini-SIEM" -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "Installed and started '$TaskName'"
Write-Host "  Python : $Python"
Write-Host "  Folder : $projectRoot"
Write-Host "Check it with: Get-ScheduledTask -TaskName '$TaskName' | Get-ScheduledTaskInfo"
