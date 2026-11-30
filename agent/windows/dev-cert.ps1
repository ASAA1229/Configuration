<#
.SYNOPSIS
  *** DEVELOPMENT ONLY *** Creates a SELF-SIGNED code-signing certificate for local testing of build.ps1 / install.ps1.
.DESCRIPTION
  NEVER use this certificate for production, never distribute binaries signed with it, never export or commit it.
  A production code-signing certificate (from a trusted CA or the organisation's PKI) is an owner decision.
  The certificate is created in Cert:\CurrentUser\My only (not trusted machine-wide; no system security setting is changed).
  Usage:  .\dev-cert.ps1   then   $env:CFG_SIGN_THUMBPRINT = '<printed thumbprint>' ; .\build.ps1
#>
$ErrorActionPreference = 'Stop'
Write-Warning '*** DEV ONLY self-signed certificate: not for production use ***'
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=ASAA Configuration Agent DEV ONLY (do not trust)' `
    -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable `
    -NotAfter (Get-Date).AddMonths(6) -CertStoreLocation Cert:\CurrentUser\My
Write-Host "Thumbprint: $($cert.Thumbprint)"
Write-Host "Use: `$env:CFG_SIGN_THUMBPRINT = '$($cert.Thumbprint)'"
