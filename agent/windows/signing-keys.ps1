<#
.SYNOPSIS
  Production code-signing key management for the ASAA Configuration agent (CFG-O05). No key, certificate or password is ever
  stored in this repository. The production certificate itself is an OWNER ACTION (purchase or issue from the organisation's PKI).
.DESCRIPTION
  Commands (-Command):
    NewRequest   Generate the private key (non-exportable, in the Windows certificate store) and a certificate signing request
                 (.csr) to send to the certificate authority. The key never leaves the machine's store.
                 -Store CurrentUser (default, a build workstation) or LocalMachine (a dedicated build server).
    Accept       Install the certificate the CA issued (.cer/.crt, DER or PEM) so it pairs with the pending key.
    List         Show code-signing certificates in the store with thumbprint, subject, expiry and days left; flags < 60 days.
    Verify       Check signed output (a folder or the release ZIP): every .exe/.ps1 must carry a Valid Authenticode signature from the
                 expected thumbprint (-ExpectedThumbprint), and SHA256SUMS (when present next to the ZIP) must match.
                 A TEMPORARY / TEST DATA self-signed certificate is reported UnknownError/NotTrusted; -AllowTestCert accepts that
                 status only when the signer thumbprint is the expected one (pipeline test, never for a release).
    RotatePlan   Print the rotation checklist for this certificate (see below). Changes nothing.

  Where the key lives (choose one, set in the environment of the build, never in a file in the repo):
    1. Windows certificate store reference (recommended): CFG_SIGN_THUMBPRINT = thumbprint, CFG_SIGN_STORE = CurrentUser|LocalMachine
       (default CurrentUser). The private key stays non-exportable in the store (or in a TPM / smart card / HSM-backed provider).
    2. PFX file outside the repository: CFG_SIGN_PFX_PATH = absolute path, CFG_SIGN_PFX_PASSWORD = password (a CI secret). build.ps1
       refuses a PFX path inside the repository and never writes the password anywhere. Prefer option 1.
    Optional for both: CFG_TIMESTAMP_URL = RFC 3161 timestamp server (so signatures stay valid after the certificate expires).
  CI: agent-windows-ci.yml signs only when the secrets exist (AGENT_SIGNING_CERT_BASE64 + AGENT_SIGNING_CERT_PASSWORD as repository secrets);
      without them the build is UNSIGNED and says so. No certificate is committed.

  Rotation procedure (certificate renewal, expiry or suspected key compromise):
    1. Plan 60+ days before expiry (List flags it). On suspected compromise do steps 2-6 immediately and tell the owner.
    2. NewRequest -> new key pair and CSR; the OLD certificate stays installed and usable.
    3. Owner submits the CSR to the CA; Accept installs the new certificate (new thumbprint).
    4. Build and sign a new release with the NEW thumbprint (set CFG_SIGN_THUMBPRINT); Verify -ExpectedThumbprint <new>.
    5. Publish the new agent through the normal staged rollout (agent releases: ring, then percentage). Agents verify the signed
       update manifest (server Ed25519 key) and the package hash; Authenticode of the new build is checked by install.ps1.
    6. Retire the old certificate: after every device runs a build signed with the new one, remove the old certificate from the store
       (compromise: also ask the CA to revoke it). Keep the thumbprint and dates in the release record, not the key.
  Server (Ed25519) manifest/policy signing key: separate from this certificate. Generate with `node deploy/ops/gen-keys.mjs` (--rotate
  keeps the old pair aside). KNOWN LIMIT: the agent pins ONE server public key at enrollment, so rotating that key currently requires
  re-enrolling devices (no key roll-over yet). Treat it as a long-lived key and protect it (file ACL, SIGNING_KEY_PATH outside the repo).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('NewRequest', 'Accept', 'List', 'Verify', 'RotatePlan')][string]$Command,
    [ValidateSet('CurrentUser', 'LocalMachine')][string]$Store = 'CurrentUser',
    [string]$Subject = 'CN=ASAA Configuration Agent, O=ASAA',
    [string]$OutFile,
    [string]$CertificateFile,
    [string]$Path,
    [string]$ExpectedThumbprint,
    [switch]$AllowTestCert
)
$ErrorActionPreference = 'Stop'

function Test-InRepo([string]$p) {
    $repo = (& git -C $PSScriptRoot rev-parse --show-toplevel 2>$null)
    if (-not $repo) { return $false }
    $full = [IO.Path]::GetFullPath($p)
    return $full.StartsWith([IO.Path]::GetFullPath($repo), [StringComparison]::OrdinalIgnoreCase)
}

switch ($Command) {
    'NewRequest' {
        if (-not $OutFile) { throw '-OutFile <path to write the .csr> is required' }
        if (Test-InRepo $OutFile) { throw 'Write the request outside the repository.' }
        $inf = [IO.Path]::GetTempFileName()
        $machine = if ($Store -eq 'LocalMachine') { 'TRUE' } else { 'FALSE' }
        @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "$Subject"
KeyLength = 3072
KeyAlgorithm = RSA
HashAlgorithm = SHA256
Exportable = FALSE
MachineKeySet = $machine
KeyUsage = 0x80
RequestType = PKCS10
[EnhancedKeyUsageExtension]
OID = 1.3.6.1.5.5.7.3.3
"@ | Set-Content $inf -Encoding ascii
        try { & certreq.exe -new -q $inf $OutFile | Out-Null; if ($LASTEXITCODE -ne 0) { throw 'certreq failed' } }
        finally { Remove-Item $inf -Force -ErrorAction SilentlyContinue }
        Write-Host "Request written: $OutFile. Send it to the certificate authority. The private key stays non-exportable in the $Store store."
    }
    'Accept' {
        if (-not $CertificateFile) { throw '-CertificateFile <issued .cer/.crt> is required' }
        & certreq.exe -accept -q $(if ($Store -eq 'LocalMachine') { '-machine' } else { '-user' }) $CertificateFile
        if ($LASTEXITCODE -ne 0) { throw 'certreq -accept failed (the certificate must match a pending request on this machine)' }
        Write-Host 'Certificate installed. Run: signing-keys.ps1 -Command List'
    }
    'List' {
        Get-ChildItem "Cert:\$Store\My" | Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.3' } | ForEach-Object {
            $left = [int]($_.NotAfter - (Get-Date)).TotalDays
            [pscustomobject]@{ Thumbprint = $_.Thumbprint; Subject = $_.Subject; NotAfter = $_.NotAfter.ToString('yyyy-MM-dd'); DaysLeft = $left; HasPrivateKey = $_.HasPrivateKey; Warning = $(if ($left -lt 60) { 'ROTATE SOON' } else { '' }) }
        } | Format-Table -AutoSize
    }
    'Verify' {
        if (-not $Path) { throw '-Path <folder or .zip> is required' }
        $work = $Path; $tmp = $null
        if ($Path -like '*.zip') {
            $sums = Join-Path (Split-Path $Path -Parent) 'SHA256SUMS'
            if (Test-Path $sums) {
                $line = Get-Content $sums | Where-Object { $_ -match [regex]::Escape((Split-Path $Path -Leaf)) } | Select-Object -First 1
                $want = ($line -split '\s+')[0]
                $got = (Get-FileHash $Path -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($want -ne $got) { throw "SHA256SUMS mismatch for $Path" }
                Write-Host "SHA256SUMS ok ($got)"
            } else { Write-Warning 'No SHA256SUMS next to the ZIP; only signatures are checked.' }
            $tmp = Join-Path ([IO.Path]::GetTempPath()) ("cfg-verify-" + [guid]::NewGuid().ToString('N'))
            Expand-Archive $Path $tmp; $work = $tmp
        }
        $bad = 0
        try {
            Get-ChildItem $work -Recurse -File | Where-Object { $_.Extension -in '.exe', '.ps1' } | ForEach-Object {
                $s = Get-AuthenticodeSignature $_.FullName
                $thumb = $s.SignerCertificate.Thumbprint
                $statusOk = ($s.Status -eq 'Valid') -or ($AllowTestCert -and $s.Status -in 'UnknownError', 'NotTrusted')
                $thumbOk = (-not $ExpectedThumbprint) -or ($thumb -eq $ExpectedThumbprint)
                $ok = $statusOk -and $thumbOk -and $thumb
                Write-Host ("{0,-14} {1,-14} {2}" -f $_.Name, $s.Status, $(if ($ok) { 'OK' } else { 'FAIL' }))
                if (-not $ok) { $bad++ }
            }
        } finally { if ($tmp) { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue } }
        if ($bad) { throw "$bad file(s) failed signature verification" }
        Write-Host 'All signatures verified.'
    }
    'RotatePlan' {
        (Get-Help $PSCommandPath).Description.Text | Write-Host
    }
}
