#requires -Version 7.0
# Provisioning and day-2 control for the local Configuration platform (CFG-24). Never prints secrets and never reads
# identity/.env itself (the identity scripts do, as before).
#
#   -Action Backend    data folders, local signing key (never overwritten), deploy/local/.env from env.template
#                      (names and non-secret defaults), database migration (platform/server/cli-db.mjs)
#   -Action Keycloak   start Keycloak, apply the realm (apply-realm.ps1), harden the master realm (harden-master.ps1,
#                      needs -KeycloakAdminUsername). Interactive: admin password and authenticator code are typed.
#   -Action Web        point the web apps' config.json issuer at the local Keycloak (platform/web/{admin,portal}/config.json)
#   -Action Agent      build (tests + publish + signing when CFG_SIGN_THUMBPRINT is set) and print the install command
#   -Action Up | Stop | Status   run or stop the compose stack (Keycloak + backend)
#   -Action All        Backend, Keycloak, Web, then Up
# -DryRun prints what would happen without changing anything.
#
# Usage (from deploy):  pwsh -File .\provision.ps1 -Action All -KeycloakAdminUsername <name>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Backend', 'Keycloak', 'Web', 'Agent', 'Up', 'Stop', 'Status', 'All')][string]$Action,
    [string]$KeycloakAdminUsername,
    [string]$Issuer = 'http://127.0.0.1:8280/realms/asaa',
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$local = Join-Path $PSScriptRoot 'local'
$compose = Join-Path $local 'compose.yml'
$idScripts = Join-Path $root 'identity\scripts'

function Step([string]$Text) { Write-Host "==> $Text" }
function Run([scriptblock]$Block, [string]$Describe) {
    if ($DryRun) { Write-Host "DRY  $Describe"; return }
    & $Block
}

function Invoke-Backend {
    Step 'Backend: data folders, signing key, env file'
    foreach ($d in 'data\db', 'data\artifacts', 'data\keys', 'logs') { Run { New-Item -ItemType Directory -Force -Path (Join-Path $local $d) | Out-Null } "create deploy/local/$d" }
    Run { & node (Join-Path $PSScriptRoot 'ops\gen-keys.mjs') } 'generate Ed25519 signing key (kept if present)'
    $envFile = Join-Path $local '.env'
    if (Test-Path -LiteralPath $envFile) { Write-Host 'OK   deploy/local/.env exists (left unchanged)' }
    else { Run { Copy-Item (Join-Path $local 'env.template') $envFile } 'create deploy/local/.env from env.template'; Write-Host 'OK   deploy/local/.env created from the template (names and non-secret defaults)' }
    Run { $env:DATA_DIR = Join-Path $local 'data'; try { & node (Join-Path $root 'platform\server\cli-db.mjs') migrate } finally { Remove-Item Env:\DATA_DIR -ErrorAction SilentlyContinue } } 'database migrate (platform/server/cli-db.mjs migrate, data in deploy/local/data)'
}

function Invoke-Keycloak {
    Step 'Keycloak: start, apply realm, harden master'
    Run { & (Join-Path $idScripts 'start.ps1') -Wait } 'identity/scripts/start.ps1 -Wait'
    Run { & (Join-Path $idScripts 'apply-realm.ps1') } 'identity/scripts/apply-realm.ps1 (prompts for admin login)'
    if ($KeycloakAdminUsername) { Run { & (Join-Path $idScripts 'harden-master.ps1') -AdminUsername $KeycloakAdminUsername } 'identity/scripts/harden-master.ps1' }
    else { Write-Host 'NOTE harden-master skipped: pass -KeycloakAdminUsername <name> (first install) to create the named, MFA-enrolled admin.' }
}

function Invoke-Web {
    Step "Web: issuer -> $Issuer"
    foreach ($app in 'admin', 'portal') {
        $cfg = Join-Path $root "platform\web\$app\config.json"
        if (-not (Test-Path $cfg)) { Write-Host "NOTE $cfg not present yet"; continue }
        $json = Get-Content -LiteralPath $cfg -Raw | ConvertFrom-Json
        $name = @('issuer', 'oidcIssuer', 'authority') | Where-Object { $json.PSObject.Properties.Name -contains $_ } | Select-Object -First 1
        if (-not $name) { Write-Host "NOTE $app config.json has no issuer key; set it by hand"; continue }
        if ($json.$name -eq $Issuer) { Write-Host "OK   $app already uses $Issuer"; continue }
        Run { $json.$name = $Issuer; $json | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $cfg -Encoding utf8 } "set $app issuer"
        Write-Host "OK   $app issuer set"
    }
}

function Invoke-Agent {
    Step 'Agent: build (tests, publish, sign if CFG_SIGN_THUMBPRINT is set)'
    Run { & (Join-Path $root 'agent\windows\build.ps1') } 'agent/windows/build.ps1'
    Write-Host 'Install on an endpoint from an elevated prompt (package is agent\windows\out\package):'
    Write-Host '  .\install.ps1 -Server http://127.0.0.1:8090 -AllowLoopbackHttp   (token via -TokenFile; see agent/windows/install.ps1)'
}

switch ($Action) {
    'Backend' { Invoke-Backend }
    'Keycloak' { Invoke-Keycloak }
    'Web' { Invoke-Web }
    'Agent' { Invoke-Agent }
    'Up' { Run { & docker compose -f $compose up -d --build } 'docker compose up -d --build' }
    'Stop' { Run { & docker compose -f $compose stop } 'docker compose stop' }
    'Status' { & docker compose -f $compose ps; & node (Join-Path $PSScriptRoot 'ops\monitor.mjs') --once }
    'All' {
        Invoke-Backend; Invoke-Web
        Step 'Start the stack'
        Run { & docker compose -f $compose up -d --build } 'docker compose up -d --build'
        Invoke-Keycloak
    }
}
