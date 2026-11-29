<#
.SYNOPSIS
  Builds the ASAA Configuration Windows agent: self-contained, win-x64, single-file; optionally signs it.
.DESCRIPTION
  Output: .\out\package\{CfgAgent.exe, install.ps1, uninstall.ps1}
  Signing (optional): set CFG_SIGN_THUMBPRINT to the thumbprint of a code-signing certificate in Cert:\CurrentUser\My.
  Optional RFC 3161 timestamp server: set CFG_TIMESTAMP_URL (no timestamp is requested if it is not set).
  No certificate or key is ever stored in this repository. Use dev-cert.ps1 for a DEV ONLY certificate.
#>
param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$out = Join-Path $root 'out'
$pkg = Join-Path $out 'package'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force $pkg | Out-Null

if (-not $SkipTests) {
    dotnet run -c Release --project (Join-Path $root 'tests\CfgAgent.Tests\CfgAgent.Tests.csproj')
    if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
}

dotnet publish (Join-Path $root 'src\CfgAgent\CfgAgent.csproj') -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o (Join-Path $out 'publish')
if ($LASTEXITCODE -ne 0) { throw 'publish failed' }

Copy-Item (Join-Path $out 'publish\CfgAgent.exe') $pkg
Copy-Item (Join-Path $root 'install.ps1'), (Join-Path $root 'uninstall.ps1') $pkg

if ($env:CFG_SIGN_THUMBPRINT) {
    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $env:CFG_SIGN_THUMBPRINT -and $_.HasPrivateKey }
    if (-not $cert) { throw "code-signing certificate $($env:CFG_SIGN_THUMBPRINT) not found in Cert:\CurrentUser\My" }
    $sign = @{ Certificate = $cert; HashAlgorithm = 'SHA256' }
    if ($env:CFG_TIMESTAMP_URL) { $sign.TimestampServer = $env:CFG_TIMESTAMP_URL }
    Get-ChildItem $pkg -File | ForEach-Object {
        $r = Set-AuthenticodeSignature -FilePath $_.FullName @sign
        Write-Host "signed $($_.Name): $($r.Status)"
        if ($r.Status -eq 'HashMismatch' -or $r.Status -eq 'NotSigned') { throw "signing $($_.Name) failed: $($r.StatusMessage)" }
    }
} else {
    Write-Warning 'CFG_SIGN_THUMBPRINT not set: package is UNSIGNED (acceptable for local development only).'
}
Get-ChildItem $pkg | Select-Object Name, Length
