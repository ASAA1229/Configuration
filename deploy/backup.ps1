#requires -Version 7.0
# Full backup (CFG-24): platform database and artifacts (consistent snapshot, verified by manifest), then the Keycloak
# data (identity/scripts/backup-data.ps1, which briefly stops Keycloak) and optionally the realm export
# (export-realm.ps1, interactive). Backups are local and git-ignored.
# Restore: node deploy/ops/restore.mjs <backup-folder> --force   (server stopped), Keycloak: backup-data.ps1 -Restore -Archive <zip>
# Drill: node deploy/ops/restore-test.mjs [--real]
[CmdletBinding()]
param([switch]$SkipKeycloak, [switch]$ExportRealm)
$ErrorActionPreference = 'Stop'
& node (Join-Path $PSScriptRoot 'ops\backup.mjs')
if ($LASTEXITCODE -ne 0) { throw 'platform backup failed' }
if (-not $SkipKeycloak) { & (Join-Path (Split-Path -Parent $PSScriptRoot) 'identity\scripts\backup-data.ps1') }
if ($ExportRealm) { & (Join-Path (Split-Path -Parent $PSScriptRoot) 'identity\scripts\export-realm.ps1') }
