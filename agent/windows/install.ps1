<#
.SYNOPSIS
  Installs the ASAA Configuration Agent service and enrolls the device. Requires an elevated administrator prompt.
.PARAMETER Server        https URL of the Configuration platform (http only for loopback with -AllowLoopbackHttp).
.PARAMETER Token         One-time enrollment token issued by an administrator (or use -TokenFile).
.PARAMETER SourceDir     Directory containing CfgAgent.exe (default: this script's directory).
.PARAMETER PinSha256     Optional SPKI SHA-256 certificate pin for the server.
.PARAMETER AllowUnsigned DEV ONLY: accept an unsigned/untrusted CfgAgent.exe.
.NOTES
  The device is enrolled as "pending approval" and stays untrusted until an administrator approves it in the platform.
  Employee credentials can never enroll a device.
#>
param(
    [Parameter(Mandatory)][string]$Server,
    [string]$Token, [string]$TokenFile,
    [string]$SourceDir = $PSScriptRoot,
    [string]$PinSha256,
    [switch]$AllowLoopbackHttp, [switch]$AllowUnsigned, [switch]$SkipEnroll
)
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated administrator prompt' }

$svc = 'CfgAgent'
$installDir = Join-Path $env:ProgramFiles 'ASAA\ConfigurationAgent'
$src = Join-Path $SourceDir 'CfgAgent.exe'
if (-not (Test-Path $src)) { throw "CfgAgent.exe not found in $SourceDir" }
if (-not $SkipEnroll -and -not $Token -and -not $TokenFile) { throw 'provide -Token or -TokenFile (admin-issued one-time enrollment token)' }

$sig = Get-AuthenticodeSignature $src
if ($sig.Status -ne 'Valid') {
    if (-not $AllowUnsigned) { throw "CfgAgent.exe signature is '$($sig.Status)'. Refusing to install (use -AllowUnsigned for DEV ONLY)." }
    Write-Warning 'DEV ONLY: installing a binary without a valid trusted signature.'
}

# stop an existing service before replacing files
if (Get-Service $svc -ErrorAction SilentlyContinue) { sc.exe stop $svc | Out-Null; Start-Sleep 3 }

# files + ACLs: SYSTEM and Administrators full control, Users read/execute only, no inheritance
New-Item -ItemType Directory -Force $installDir | Out-Null
Copy-Item $src (Join-Path $installDir 'CfgAgent.exe') -Force
foreach ($f in 'install.ps1', 'uninstall.ps1') { if (Test-Path (Join-Path $SourceDir $f)) { Copy-Item (Join-Path $SourceDir $f) $installDir -Force } }
icacls.exe $installDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'failed to set install directory ACL' }

# integrity manifest checked by the service (tamper detection)
$files = [ordered]@{}
Get-ChildItem $installDir -File | Where-Object Name -ne 'integrity.json' | ForEach-Object { $files[$_.Name] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower() }
@{ files = $files } | ConvertTo-Json | Set-Content (Join-Path $installDir 'integrity.json') -Encoding UTF8

# Event Log source
if (-not [System.Diagnostics.EventLog]::SourceExists('ASAA Configuration Agent')) { New-EventLog -LogName Application -Source 'ASAA Configuration Agent' }

# service: LocalSystem, delayed automatic start, restart on failure, hardened DACL (non-admins cannot stop/reconfigure)
$bin = '"' + $installDir + '\CfgAgent.exe" run'
if (-not (Get-Service $svc -ErrorAction SilentlyContinue)) {
    sc.exe create $svc binPath= $bin start= delayed-auto obj= LocalSystem DisplayName= 'ASAA Configuration Agent' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sc create failed' }
} else {
    sc.exe config $svc binPath= $bin start= delayed-auto obj= LocalSystem | Out-Null
}
sc.exe description $svc 'ASAA Configuration endpoint agent: policy sync, compliance checks, application control.' | Out-Null
sc.exe failure $svc reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
sc.exe failureflag $svc 1 | Out-Null
$sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
sc.exe sdset $svc $sddl | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sdset failed' }

# enroll (admin-issued one-time token; device remains pending until an admin approves it)
if (-not $SkipEnroll) {
    $a = @('enroll', '--server', $Server)
    if ($TokenFile) { $a += @('--token-file', $TokenFile) } else { $a += @('--token', $Token) }
    if ($PinSha256) { $a += @('--pin-sha256', $PinSha256) }
    if ($AllowLoopbackHttp) { $a += '--allow-loopback-http' }
    & (Join-Path $installDir 'CfgAgent.exe') @a
    if ($LASTEXITCODE -ne 0) { throw 'enrollment failed' }
}
sc.exe start $svc | Out-Null
Write-Host 'ASAA Configuration Agent installed and started.'
