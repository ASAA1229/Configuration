#requires -Version 7.0
# Rollback of the backend to a previously built version (CFG-24).
#   Before an update:  pwsh deploy\rollback.ps1 -Save            tags the running backend image as config-server-local:<VERSION>
#   To roll back:      pwsh deploy\rollback.ps1 -ToVersion 0.1.0 [-RestoreBackup <backup-folder>]
# Rolling back retags the saved image as the compose image and restarts only the backend. -RestoreBackup also restores the
# database and artifacts from a backup (typed confirmation in restore.mjs) while the backend is stopped.
# Realm rollback is separate and owner-approved: node checks/config-cli.mjs history rollback identity/realm/asaa-realm.json <commit> --approval-id <id> --reason <text>
[CmdletBinding()]
param([switch]$Save, [string]$ToVersion, [string]$RestoreBackup)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $PSScriptRoot 'local\compose.yml'
$live = 'config-local-config-server:latest'
$version = (Get-Content (Join-Path $PSScriptRoot 'release\VERSION') -Raw).Trim()
if ($Save) { docker tag $live "config-server-local:$version"; Write-Host "OK   saved current backend image as config-server-local:$version"; return }
if (-not $ToVersion) { throw 'Use -Save before an update, or -ToVersion <x.y.z> to roll back.' }
if ($ToVersion -notmatch '^\d+\.\d+\.\d+$') { throw 'ToVersion must look like 1.2.3' }
docker image inspect "config-server-local:$ToVersion" *> $null
if ($LASTEXITCODE -ne 0) { throw "No saved image config-server-local:$ToVersion. Rebuild that tag from git (git checkout vX; deploy/provision.ps1 -Action Up) instead." }
docker compose -f $compose stop config-server
if ($RestoreBackup) { & node (Join-Path $PSScriptRoot 'ops\restore.mjs') $RestoreBackup --force; if ($LASTEXITCODE -ne 0) { throw 'restore refused; backend left stopped' } }
docker tag "config-server-local:$ToVersion" $live
docker compose -f $compose up -d --no-build config-server
& node (Join-Path $PSScriptRoot 'ops\monitor.mjs') --once
