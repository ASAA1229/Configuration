<#
.SYNOPSIS
  Builds the ASAA Configuration Windows agent: self-contained, win-x64, single-file; optionally signs it.
.DESCRIPTION
  Output: .\out\package\{CfgAgent.exe, install.ps1, uninstall.ps1}
  Signing (optional): set CFG_SIGN_THUMBPRINT to the thumbprint of a code-signing certificate in Cert:\CurrentUser\My.
  Optional RFC 3161 timestamp server: set CFG_TIMESTAMP_URL (no timestamp is requested if it is not set).
  No certificate or key is ever stored in this repository. Use dev-cert.ps1 for a DEV ONLY certificate.
#>
param(
    [switch]$SkipTests,
    # -Zip: also produce out\CfgAgent-<version>.zip (+ SHA256SUMS). An MSI needs WiX, which is not installed (NOT_YET_AVAILABLE); the ZIP is the installer.
    [switch]$Zip,
    # -TestSign: sign with a TEMPORARY / TEST DATA self-signed certificate created here and removed again afterwards.
    # Proves the signing pipeline only. It is not trusted by any machine and must never be distributed or used in production.
    [switch]$TestSign
)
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

$testCert = $null
if ($TestSign -and -not $env:CFG_SIGN_THUMBPRINT) {
    Write-Warning 'TEMPORARY / TEST DATA self-signed certificate: signing pipeline test only, never distribute these files.'
    $testCert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=ASAA Configuration Agent TEMPORARY TEST DATA (do not trust)' `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(2) -CertStoreLocation Cert:\CurrentUser\My
    $env:CFG_SIGN_THUMBPRINT = $testCert.Thumbprint
}
try {
if ($env:CFG_SIGN_THUMBPRINT) {
    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $env:CFG_SIGN_THUMBPRINT -and $_.HasPrivateKey }
    if (-not $cert) { throw "code-signing certificate $($env:CFG_SIGN_THUMBPRINT) not found in Cert:\CurrentUser\My" }
    $sign = @{ Certificate = $cert; HashAlgorithm = 'SHA256' }
    if ($env:CFG_TIMESTAMP_URL) { $sign.TimestampServer = $env:CFG_TIMESTAMP_URL }
    Get-ChildItem $pkg -File | ForEach-Object {
        $r = Set-AuthenticodeSignature -FilePath $_.FullName @sign
        Write-Host "signed $($_.Name): $($r.Status)"
        # A self-signed test certificate is reported UnknownError/NotTrusted by design (no trusted root); that still proves a signature is present.
        if ($r.Status -eq 'HashMismatch' -or $r.Status -eq 'NotSigned') { throw "signing $($_.Name) failed: $($r.StatusMessage)" }
    }
    if ($testCert) { 'TEMPORARY / TEST DATA: signed with a throwaway self-signed certificate (not trusted).' | Set-Content (Join-Path $pkg 'SIGNED-WITH-TEST-CERT.txt') }
} else {
    Write-Warning 'CFG_SIGN_THUMBPRINT not set: package is UNSIGNED (acceptable for local development only).'
}
} finally {
    if ($testCert) { Remove-Item "Cert:\CurrentUser\My\$($testCert.Thumbprint)" -Force -ErrorAction SilentlyContinue; Remove-Item Env:\CFG_SIGN_THUMBPRINT -ErrorAction SilentlyContinue }
}
if ($Zip) {
    $ver = (& (Join-Path $pkg 'CfgAgent.exe') version 2>$null)
    if (-not $ver) { $ver = '0.0.0' }
    $zipPath = Join-Path $out "CfgAgent-$ver.zip"
    Compress-Archive -Path (Join-Path $pkg '*') -DestinationPath $zipPath -Force
    $hash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $(Split-Path $zipPath -Leaf)" | Set-Content (Join-Path $out 'SHA256SUMS') -Encoding ascii
    Write-Host "installer ZIP: $zipPath ($hash)"
}
Get-ChildItem $pkg | Select-Object Name, Length
