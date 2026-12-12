#requires -Version 7.0
# Applies this repository's realm definition to a running server (idempotent).
#
# What it reconciles (create or overwrite, only for objects defined in identity/realm/asaa-realm.json):
#   - realm roles, including their descriptions
#   - groups, with exactly the realm roles listed in the repo (extra realm roles on those groups are removed)
#   - clients, with the full definition from the repo (objects not in the repo are left alone)
#   - the realm version marker attribute asaa.realmVersion
#
#   - MFA, brute-force, session and event settings: OTP policy (TOTP, SHA1, 6 digits, 30 s, look-around 1)
#   - required actions (CONFIGURE_TOTP, CONFIGURE_RECOVERY_AUTHN_CODES) and the custom authentication flows (asaa-browser tree)
#   - the service-account role mapping of config-breakglass-check (manage-users, view-users, query-users only)
#
# What it does NOT reconcile (review and apply manually or by re-import): identity providers, client scopes, users
# and fine-grained admin permissions. status.ps1 -Admin reports live-vs-repo drift of the version marker.
#
# Production URLs (optional): -AdminProductionUrl / -PortalProductionUrl (or CONFIG_ADMIN_PROD_URL /
# CONFIG_PORTAL_PROD_URL in identity/.env) add an https origin to the config-admin / config-portal clients: redirect
# URI <url>/admin/* or <url>/portal/*, web origin and post-logout redirect. Loopback http is always kept.
#
# Secrets: the admin password and one-time code are typed at prompts. Client secrets are never written by this script.
# Usage (from identity\scripts), after start.ps1 and harden-master.ps1:
#   pwsh -File .\apply-realm.ps1

[CmdletBinding()]
param(
    [string]$AdminProductionUrl,
    [string]$PortalProductionUrl
)

. (Join-Path $PSScriptRoot 'common.ps1')

$repo = Get-Content -LiteralPath $script:RealmFile -Raw | ConvertFrom-Json
$repoVersion = $repo.attributes.'asaa.realmVersion'
if (-not $repoVersion) { throw 'The repo realm file has no asaa.realmVersion attribute.' }

function Resolve-ProductionUrl([string]$Value, [string]$EnvKey) {
    if (-not $Value) { $Value = Get-IdentityEnvValue -Key $EnvKey }
    if (-not $Value) { return $null }
    $Value = $Value.TrimEnd('/')
    if ($Value -notmatch '^https://[A-Za-z0-9.-]+(:\d{1,5})?$') { throw "$EnvKey must be an https origin without a path or wildcard, for example https://config.example.org" }
    return $Value
}
$prodUrls = @{
    'config-admin'  = Resolve-ProductionUrl $AdminProductionUrl 'CONFIG_ADMIN_PROD_URL'
    'config-portal' = Resolve-ProductionUrl $PortalProductionUrl 'CONFIG_PORTAL_PROD_URL'
}

$admin = Read-AdminCredential -DefaultUsername 'admin'
$token = Get-AdminToken -Credential $admin
$admin = $null
$base = "/admin/realms/$script:Realm"
$changes = 0

# Realm roles
$repoRoleNames = @($repo.roles.realm | ForEach-Object { $_.name })
foreach ($role in $repo.roles.realm) {
    $rep = @{ name = $role.name; description = $role.description; composite = [bool]$role.composite; clientRole = $false }
    try {
        Invoke-KcApi -Token $token -Method GET -Path "$base/roles/$($role.name)" | Out-Null
        Invoke-KcApi -Token $token -Method PUT -Path "$base/roles/$($role.name)" -Body $rep | Out-Null
    } catch {
        Invoke-KcApi -Token $token -Method POST -Path "$base/roles" -Body $rep | Out-Null
        $changes++
    }
}
Write-Host "OK   realm roles reconciled ($($repoRoleNames.Count))"

# Groups and their realm role mappings
foreach ($group in $repo.groups) {
    $live = @(Invoke-KcApi -Token $token -Method GET -Path "$base/groups?search=$($group.name)&exact=true")
    if ($live.Count -eq 0) {
        Invoke-KcApi -Token $token -Method POST -Path "$base/groups" -Body @{ name = $group.name; attributes = $group.attributes } | Out-Null
        $live = @(Invoke-KcApi -Token $token -Method GET -Path "$base/groups?search=$($group.name)&exact=true")
        $changes++
    } else {
        Invoke-KcApi -Token $token -Method PUT -Path "$base/groups/$($live[0].id)" -Body @{ name = $group.name; attributes = $group.attributes } | Out-Null
    }
    $gid = $live[0].id
    $wanted = @($group.realmRoles)
    $current = @(Invoke-KcApi -Token $token -Method GET -Path "$base/groups/$gid/role-mappings/realm")
    $extra = @($current | Where-Object { $_.name -notin $wanted })
    if ($extra.Count -gt 0) {
        Invoke-KcApi -Token $token -Method DELETE -Path "$base/groups/$gid/role-mappings/realm" -Body $extra | Out-Null
        $changes++
    }
    $missing = @($wanted | Where-Object { $_ -notin @($current | ForEach-Object { $_.name }) })
    if ($missing.Count -gt 0) {
        $reps = @($missing | ForEach-Object { Invoke-KcApi -Token $token -Method GET -Path "$base/roles/$_" })
        Invoke-KcApi -Token $token -Method POST -Path "$base/groups/$gid/role-mappings/realm" -Body $reps | Out-Null
        $changes++
    }
}
Write-Host "OK   groups reconciled ($($repo.groups.Count))"

# Clients (full definition from the repo; secrets are kept by Keycloak and never written here)
foreach ($client in $repo.clients) {
    $rep = $client | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $prod = $prodUrls[$client.clientId]
    if ($prod) {
        $path = $client.clientId -replace '^config-', ''
        $rep.redirectUris = @($rep.redirectUris) + "$prod/$path/*"
        $rep.webOrigins = @($rep.webOrigins) + $prod
        $rep.attributes.'post.logout.redirect.uris' = @($rep.attributes.'post.logout.redirect.uris', "$prod/$path/*") -join '##'
    }
    $live = @(Invoke-KcApi -Token $token -Method GET -Path "$base/clients?clientId=$($client.clientId)")
    if ($live.Count -eq 0) {
        Invoke-KcApi -Token $token -Method POST -Path "$base/clients" -Body $rep | Out-Null
        $changes++
    } else {
        Invoke-KcApi -Token $token -Method PUT -Path "$base/clients/$($live[0].id)" -Body $rep | Out-Null
        $changes++
    }
}
Write-Host "OK   clients reconciled ($($repo.clients.Count))"

# Realm settings: OTP policy, brute force, sessions (merge into the live realm, keep everything else)
$realm = Invoke-KcApi -Token $token -Method GET -Path $base
foreach ($name in @(
    'otpPolicyType', 'otpPolicyAlgorithm', 'otpPolicyDigits', 'otpPolicyPeriod', 'otpPolicyInitialCounter', 'otpPolicyLookAheadWindow', 'otpPolicyCodeReusable', 'otpSupportedApplications',
    'bruteForceProtected', 'permanentLockout', 'failureFactor', 'waitIncrementSeconds', 'maxFailureWaitSeconds', 'minimumQuickLoginWaitSeconds', 'quickLoginCheckMilliSeconds', 'maxDeltaTimeSeconds',
    'ssoSessionIdleTimeout', 'ssoSessionMaxLifespan', 'offlineSessionIdleTimeout', 'offlineSessionMaxLifespanEnabled', 'offlineSessionMaxLifespan', 'accessTokenLifespan', 'revokeRefreshToken', 'refreshTokenMaxReuse',
    'eventsEnabled', 'eventsExpiration', 'eventsListeners', 'enabledEventTypes', 'adminEventsEnabled', 'adminEventsDetailsEnabled')) {
    if ($repo.PSObject.Properties.Name -contains $name) { $realm | Add-Member -NotePropertyName $name -NotePropertyValue $repo.$name -Force }
}
Invoke-KcApi -Token $token -Method PUT -Path $base -Body $realm | Out-Null
Write-Host 'OK   realm MFA, brute-force, session and event settings reconciled'

# Required actions
foreach ($ra in $repo.requiredActions) {
    $existing = $null
    try { $existing = Invoke-KcApi -Token $token -Method GET -Path "$base/authentication/required-actions/$($ra.alias)" } catch { }
    if (-not $existing) {
        Invoke-KcApi -Token $token -Method POST -Path "$base/authentication/register-required-action" -Body @{ providerId = $ra.providerId; name = $ra.name } | Out-Null
        $changes++
    }
    Invoke-KcApi -Token $token -Method PUT -Path "$base/authentication/required-actions/$($ra.alias)" -Body @{ alias = $ra.alias; name = $ra.name; providerId = $ra.providerId; enabled = $ra.enabled; defaultAction = $ra.defaultAction; priority = $ra.priority; config = @{} } | Out-Null
}
Write-Host "OK   required actions reconciled ($($repo.requiredActions.Count))"

# Authentication flows. The tree below asaa-browser is brought in line with the repo in place (no unbinding, so the
# browser flow never falls back to a weaker built-in flow): obsolete children are removed, missing ones are added
# in order, requirements and authenticator configs are set. The order of already-matching children is not changed.
# Optional fields (authenticatorFlow, authenticatorConfig, authenticationConfig, ...) are often absent from the realm
# file and from Keycloak replies; under StrictMode a plain property read of an absent field throws.
function Get-Optional($Object, [string]$Name) {
    $prop = $Object.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    return $null
}
# A realm-file execution that points at a sub-flow. Keycloak exports both "authenticatorFlow" and its legacy
# misspelling "autheticatorFlow"; some entries carry only the legacy key, and Keycloak accepts either.
function Test-SubFlow($Wanted) {
    return [bool]((Get-Optional $Wanted 'authenticatorFlow') -or (Get-Optional $Wanted 'autheticatorFlow'))
}
function Get-LiveKey($Child) {
    if (Get-Optional $Child 'authenticationFlow') { return "flow:$($Child.displayName)" }
    return "auth:$($Child.providerId)"
}
function Get-WantedKey($Wanted) {
    if (Test-SubFlow $Wanted) { return "flow:$($Wanted.flowAlias)" }
    return "auth:$($Wanted.authenticator)"
}
function Get-FlowChildren([string]$Alias) {
    return @(Invoke-KcApi -Token $token -Method GET -Path "$base/authentication/flows/$([uri]::EscapeDataString($Alias))/executions" | Where-Object { $_.level -eq 0 })
}
function Sync-Flow([string]$Alias) {
    $desired = @($repo.authenticationFlows | Where-Object { $_.alias -eq $Alias })[0]
    $wanted = @($desired.authenticationExecutions | Sort-Object { [int]$_.priority })
    $wantedKeys = @($wanted | ForEach-Object { Get-WantedKey $_ })
    $enc = [uri]::EscapeDataString($Alias)
    $keep = @{}
    foreach ($child in (Get-FlowChildren $Alias)) {
        $key = Get-LiveKey $child
        if ($key -notin $wantedKeys -or $keep.ContainsKey($key)) {
            Invoke-KcApi -Token $token -Method DELETE -Path "$base/authentication/executions/$($child.id)" | Out-Null
            $script:changes++
        } else { $keep[$key] = $true }
    }
    foreach ($w in $wanted) {
        $key = Get-WantedKey $w
        if ($keep.ContainsKey($key)) { continue }
        if (Test-SubFlow $w) {
            $sub = @($repo.authenticationFlows | Where-Object { $_.alias -eq $w.flowAlias })[0]
            Invoke-KcApi -Token $token -Method POST -Path "$base/authentication/flows/$enc/executions/flow" -Body @{ alias = $w.flowAlias; type = 'basic-flow'; provider = 'registration-page-form'; description = $sub.description } | Out-Null
        } else {
            Invoke-KcApi -Token $token -Method POST -Path "$base/authentication/flows/$enc/executions/execution" -Body @{ provider = $w.authenticator } | Out-Null
        }
        $script:changes++
    }
    foreach ($w in $wanted) {
        $key = Get-WantedKey $w
        $child = Get-FlowChildren $Alias | Where-Object { (Get-LiveKey $_) -eq $key } | Select-Object -First 1
        if (-not $child) { throw "Flow $Alias is missing child $key after sync." }
        if ($child.requirement -ne $w.requirement) {
            $child.requirement = $w.requirement
            Invoke-KcApi -Token $token -Method PUT -Path "$base/authentication/flows/$enc/executions" -Body $child | Out-Null
            $script:changes++
        }
        if (Get-Optional $w 'authenticatorConfig') {
            $cfg = @($repo.authenticatorConfig | Where-Object { $_.alias -eq $w.authenticatorConfig })[0]
            $body = @{ alias = $cfg.alias; config = $cfg.config }
            if (Get-Optional $child 'authenticationConfig') {
                $body['id'] = $child.authenticationConfig
                Invoke-KcApi -Token $token -Method PUT -Path "$base/authentication/config/$($child.authenticationConfig)" -Body $body | Out-Null
            } else {
                Invoke-KcApi -Token $token -Method POST -Path "$base/authentication/executions/$($child.id)/config" -Body $body | Out-Null
                $script:changes++
            }
        }
        if (Test-SubFlow $w) { Sync-Flow $w.flowAlias }
    }
}
$topFlow = $repo.authenticationFlows | Where-Object { $_.topLevel } | Select-Object -First 1
$liveFlows = @(Invoke-KcApi -Token $token -Method GET -Path "$base/authentication/flows")
if (-not ($liveFlows | Where-Object { $_.alias -eq $topFlow.alias })) {
    Invoke-KcApi -Token $token -Method POST -Path "$base/authentication/flows" -Body @{ alias = $topFlow.alias; description = $topFlow.description; providerId = 'basic-flow'; topLevel = $true; builtIn = $false } | Out-Null
    $changes++
}
Sync-Flow $topFlow.alias
$realm = Invoke-KcApi -Token $token -Method GET -Path $base
if ($realm.browserFlow -ne $repo.browserFlow) {
    $realm.browserFlow = $repo.browserFlow
    Invoke-KcApi -Token $token -Method PUT -Path $base -Body $realm | Out-Null
    $changes++
}
Write-Host "OK   authentication flows reconciled (browser flow: $($repo.browserFlow))"

# Service account of config-breakglass-check: only the listed realm-management roles
$bgUser = @($repo.users | Where-Object { $_.serviceAccountClientId -eq 'config-breakglass-check' })[0]
if ($bgUser) {
    $bgClient = @(Invoke-KcApi -Token $token -Method GET -Path "$base/clients?clientId=config-breakglass-check")[0]
    $sa = Invoke-KcApi -Token $token -Method GET -Path "$base/clients/$($bgClient.id)/service-account-user"
    $rm = @(Invoke-KcApi -Token $token -Method GET -Path "$base/clients?clientId=realm-management")[0]
    $reps = @($bgUser.clientRoles.'realm-management' | ForEach-Object { Invoke-KcApi -Token $token -Method GET -Path "$base/clients/$($rm.id)/roles/$_" })
    Invoke-KcApi -Token $token -Method POST -Path "$base/users/$($sa.id)/role-mappings/clients/$($rm.id)" -Body $reps | Out-Null
    Write-Host 'OK   config-breakglass-check service account roles reconciled'
}

# Realm version marker (merge, keep other attributes)
$realm = Invoke-KcApi -Token $token -Method GET -Path $base
if (-not $realm.attributes) { $realm | Add-Member -NotePropertyName attributes -NotePropertyValue @{} -Force }
$realm.attributes | Add-Member -NotePropertyName $script:RealmVersionAttribute -NotePropertyValue $repoVersion -Force
Invoke-KcApi -Token $token -Method PUT -Path $base -Body $realm | Out-Null
Write-Host "OK   realm version marker set to $repoVersion ($changes change(s) made)"
Write-Host 'NOTE identity providers, client scopes, users and fine-grained admin permissions are not reconciled by this script.'
$token = $null
