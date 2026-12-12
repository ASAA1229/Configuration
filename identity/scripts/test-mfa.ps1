#requires -Version 7.0
# OPTIONAL live MFA test (CFG-03, CFG-23). Starts a THROWAWAY Keycloak (the pinned image from identity/docker-compose.yml)
# on 127.0.0.1:8281 with this repo's realm imported, runs platform/test/identity/live-mfa.test.mjs against it, and removes
# the container afterwards. It never touches the normal identity server, its data or identity/.env.
#
# Gated: it does nothing unless the environment variable CONFIG_LIVE_MFA=1 is set. Docker Desktop must be running.
# The throwaway bootstrap admin password is generated in memory, passed to the container and to the test through
# environment variables (never on a command line, never printed or stored).
#
# Usage (from identity\scripts):
#   $env:CONFIG_LIVE_MFA = '1'; pwsh -File .\test-mfa.ps1

[CmdletBinding()]
param([int]$Port = 8281, [int]$TimeoutSec = 900)

. (Join-Path $PSScriptRoot 'common.ps1')

if ($env:CONFIG_LIVE_MFA -ne '1') {
    Write-Host 'Skipped: set CONFIG_LIVE_MFA=1 to run the live MFA test (it starts a throwaway Keycloak container).'
    exit 0
}

$compose = Get-Content -LiteralPath $script:ComposeFile -Raw
$image = [regex]::Match($compose, '(?m)^\s*image:\s*(\S+@sha256:[0-9a-f]{64})\s*$').Groups[1].Value
if (-not $image) { throw 'Could not find the pinned Keycloak image (with digest) in identity/docker-compose.yml.' }

$name = 'asaa-keycloak-mfa-test'
$base = "http://127.0.0.1:$Port"
$env:KC_TEST_ADMIN_USER = 'mfa-test-admin'
$env:KC_TEST_ADMIN_PASSWORD = New-StrongPassword -Length 32
$env:KC_BOOTSTRAP_ADMIN_USERNAME = $env:KC_TEST_ADMIN_USER
$env:KC_BOOTSTRAP_ADMIN_PASSWORD = $env:KC_TEST_ADMIN_PASSWORD
$env:KC_TEST_BASE = $base
$repoRoot = Split-Path -Parent $script:IdentityDir
$realmDir = Split-Path -Parent $script:RealmFile

$exit = 1
try {
    & docker rm -f $name 2>$null | Out-Null
    & docker run -d --name $name -p "127.0.0.1:${Port}:8080" `
        -e KC_BOOTSTRAP_ADMIN_USERNAME -e KC_BOOTSTRAP_ADMIN_PASSWORD `
        -e "KC_HOSTNAME=$base" -e KC_HOSTNAME_STRICT=false -e KC_HTTP_ENABLED=true -e KC_FEATURES=recovery-codes `
        -v "${realmDir}:/opt/keycloak/data/import:ro" `
        $image start-dev --import-realm | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'docker run failed. Is Docker Desktop running?' }

    Write-Host "Waiting up to $TimeoutSec s for the throwaway Keycloak on $base ..."
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $ready = $false
    while ((Get-Date) -lt $deadline -and -not $ready) {
        try { $null = Invoke-RestMethod -Uri "$base/realms/$script:Realm/.well-known/openid-configuration" -TimeoutSec 5; $ready = $true } catch { Start-Sleep -Seconds 4 }
    }
    if (-not $ready) { & docker logs --tail 40 $name; throw 'Keycloak did not become ready.' }

    Push-Location $repoRoot
    try {
        & node --test platform/test/identity/live-mfa.test.mjs
        $exit = $LASTEXITCODE
    } finally { Pop-Location }
} finally {
    & docker rm -f $name 2>$null | Out-Null
    foreach ($v in 'KC_TEST_ADMIN_PASSWORD', 'KC_BOOTSTRAP_ADMIN_PASSWORD') { Remove-Item "Env:$v" -ErrorAction SilentlyContinue }
}
exit $exit
