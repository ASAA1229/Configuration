<#
.SYNOPSIS  Removes the ASAA Configuration Agent. Requires an elevated administrator prompt (non-admins cannot remove it).
.PARAMETER RemoveData  Also delete agent state/queue/logs in ProgramData and the device key. The device record stays on the server until an admin removes it.
#>
param([switch]$RemoveData)
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated administrator prompt' }
$svc = 'CfgAgent'
if (Get-Service $svc -ErrorAction SilentlyContinue) {
    sc.exe stop $svc | Out-Null; Start-Sleep 3
    sc.exe delete $svc | Out-Null
}
$installDir = Join-Path $env:ProgramFiles 'ASAA\ConfigurationAgent'
if (Test-Path $installDir) { Remove-Item $installDir -Recurse -Force }
if ($RemoveData) {
    $data = Join-Path $env:ProgramData 'ASAA\Configuration\Agent'
    if (Test-Path $data) { Remove-Item $data -Recurse -Force }
    certutil.exe -csp 'Microsoft Software Key Storage Provider' -delkey 'ASAA-Configuration-DeviceKey' | Out-Null
    certutil.exe -csp 'Microsoft Platform Crypto Provider' -delkey 'ASAA-Configuration-DeviceKey' 2>$null | Out-Null
}
Write-Host 'ASAA Configuration Agent removed.'
