#requires -Version 7.0
# Emergency administrator access (break-glass), CFG-19. For use when no regular administrator can sign in.
#
# A single sealed account 'emergency-admin' exists only while an emergency is declared:
#   -Action Enable        create or enable it with a new strong random password shown ONCE on screen, in the config-admins
#                         group, expiring after -Hours (1 to 24, default 4). Needs a master-realm administrator login,
#                         a typed reason and the typed phrase CONFIRM EMERGENCY ACCESS.
#   -Action Disable       disable it now, end its sessions and replace its password with a random value nobody sees.
#   -Action Status        show enabled/expiry (no secrets).
#   -Action CheckExpiry   unattended: disable it when it is past its expiry, or when realm auditing has been turned off.
#                         Uses the client 'config-breakglass-check' (secret CONFIG_BREAKGLASS_CHECK_SECRET in identity/.env).
#   -Action RegisterCheck register a Windows scheduled task that runs CheckExpiry every 15 minutes (typed confirmation).
#
# It cannot bypass audit, by design:
#   * the account is a normal realm user: every login, MFA step and admin change is recorded by Keycloak events and admin events;
#   * Enable and Disable refuse to run if events or admin events are off, and write a hash-chained local audit line
#     (identity/audit/identity-actions.log) BEFORE changing anything, stopping if that write fails;
#   * the account still requires MFA (config-admin always): the first emergency login enrols an authenticator app;
#     any OTP credential from an earlier emergency is removed on Enable;
#   * CheckExpiry disables the account if auditing is found switched off (fail closed).
# The password is never written to a file, a log or the audit line. Seal it (print, envelope, safe) after the one display.
#
# Usage (from identity\scripts):
#   pwsh -File .\emergency-access.ps1 -Action Enable -Hours 4
#   pwsh -File .\emergency-access.ps1 -Action Disable
#   pwsh -File .\emergency-access.ps1 -Action RegisterCheck

[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Enable', 'Disable', 'Status', 'CheckExpiry', 'RegisterCheck')][string]$Action,
    [ValidateRange(1, 24)][int]$Hours = 4
)

. (Join-Path $PSScriptRoot 'common.ps1')

$accountName = 'emergency-admin'
$realmBase = "/admin/realms/$script:Realm"

function Get-AttributeValue($User, [string]$Name) {
    if ($User.attributes -and $User.attributes.PSObject.Properties.Name -contains $Name) { return @($User.attributes.$Name)[0] }
    return $null
}

function Disable-Account($Token, $User, [string]$Why) {
    $attrs = @{}
    if ($User.attributes) { foreach ($p in $User.attributes.PSObject.Properties) { $attrs[$p.Name] = $p.Value } }
    $attrs['breakglass.disabledAt'] = @((Get-Date).ToUniversalTime().ToString('o'))
    $attrs['breakglass.disabledReason'] = @($Why)
    $User.enabled = $false
    $User.attributes = $attrs
    Invoke-KcApi -Token $Token -Method PUT -Path "$realmBase/users/$($User.id)" -Body $User | Out-Null
    # Replace the sealed password with a value nobody has seen, so the envelope is useless after the emergency.
    $scrambled = New-StrongPassword -Length 40
    Invoke-KcApi -Token $Token -Method PUT -Path "$realmBase/users/$($User.id)/reset-password" -Body @{ type = 'password'; value = $scrambled; temporary = $false } | Out-Null
    $scrambled = $null
    Invoke-KcApi -Token $Token -Method POST -Path "$realmBase/users/$($User.id)/logout" | Out-Null
}

switch ($Action) {
    'Enable' {
        $reason = Read-Host 'Reason for emergency access (recorded in the audit trail)'
        Assert-SafeText -Value $reason -Field 'Reason' -MaxLength 200
        Confirm-Typed -Prompt "This opens a time-limited ($Hours h) administrator account with a one-time password." -Phrase 'CONFIRM EMERGENCY ACCESS'
        $admin = Read-AdminCredential -DefaultUsername 'admin'
        $token = Get-AdminToken -Credential $admin
        $admin = $null
        $password = $null
        try {
            Assert-RealmAuditing -Token $token
            $expires = (Get-Date).ToUniversalTime().AddHours($Hours).ToString('o')
            Write-AuditLine -Action 'breakglass.enable' -Target $accountName -Detail "hours=$Hours reason=$reason"
            $attrs = @{
                'breakglass.expiresAt' = @($expires); 'breakglass.reason' = @($reason)
                'breakglass.enabledAt' = @((Get-Date).ToUniversalTime().ToString('o'))
                'breakglass.enabledBy' = @("$env:USERNAME@$env:COMPUTERNAME")
            }
            $user = Find-KcUser -Token $token -Username $accountName
            if (-not $user) {
                Invoke-KcApi -Token $token -Method POST -Path "$realmBase/users" -Body @{
                    username = $accountName; email = "$accountName@invalid.example"; firstName = 'Emergency'; lastName = 'Administrator'
                    enabled = $true; emailVerified = $true; attributes = $attrs
                    requiredActions = @('CONFIGURE_TOTP')
                } | Out-Null
                $user = Find-KcUser -Token $token -Username $accountName
            } else {
                $merged = @{}
                if ($user.attributes) { foreach ($p in $user.attributes.PSObject.Properties) { $merged[$p.Name] = $p.Value } }
                foreach ($k in $attrs.Keys) { $merged[$k] = $attrs[$k] }
                $user.attributes = $merged
                $user.enabled = $true
                $user.requiredActions = @('CONFIGURE_TOTP')
                Invoke-KcApi -Token $token -Method PUT -Path "$realmBase/users/$($user.id)" -Body $user | Out-Null
            }
            # Fresh enrolment each emergency: drop old authenticators and recovery codes.
            foreach ($c in @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/users/$($user.id)/credentials" | Where-Object { $_.type -in @('otp', 'recovery-authn-codes') })) {
                Invoke-KcApi -Token $token -Method DELETE -Path "$realmBase/users/$($user.id)/credentials/$($c.id)" | Out-Null
            }
            Invoke-KcApi -Token $token -Method PUT -Path "$realmBase/users/$($user.id)/groups/$((Get-KcGroup -Token $token -Name 'config-admins').id)" | Out-Null
            $password = New-StrongPassword -Length 28
            Invoke-KcApi -Token $token -Method PUT -Path "$realmBase/users/$($user.id)/reset-password" -Body @{ type = 'password'; value = $password; temporary = $false } | Out-Null
            Write-AuditLine -Action 'breakglass.enable' -Target $accountName -Detail "expires=$expires" -Outcome 'done'
            Write-Host ''
            Write-Host "Emergency account '$accountName' is enabled until $expires (UTC)."
            Write-Host 'ONE-TIME PASSWORD (shown once, not stored anywhere). Seal it now:'
            Write-Host $password
            Write-Host 'The first login enrols an authenticator app (MFA is always required). Run -Action Disable as soon as you are done.'
            Write-Host 'Run -Action RegisterCheck once so an expired account is disabled automatically.'
        } catch {
            throw "Emergency access could not be enabled: $($_.Exception.Message)"
        } finally {
            $password = $null
            $token = $null
        }
    }
    'Disable' {
        $admin = Read-AdminCredential -DefaultUsername 'admin'
        $token = Get-AdminToken -Credential $admin
        $admin = $null
        try {
            Assert-RealmAuditing -Token $token
            $user = Find-KcUser -Token $token -Username $accountName
            if (-not $user) { Write-Host "No '$accountName' account exists. Nothing to do."; return }
            Write-AuditLine -Action 'breakglass.disable' -Target $accountName -Detail 'manual'
            Disable-Account -Token $token -User $user -Why 'manual'
            Write-AuditLine -Action 'breakglass.disable' -Target $accountName -Outcome 'done'
            Write-Host "OK   '$accountName' is disabled, signed out, and its password replaced."
        } finally { $token = $null }
    }
    'Status' {
        $admin = Read-AdminCredential -DefaultUsername 'admin'
        $token = Get-AdminToken -Credential $admin
        $admin = $null
        try {
            $user = Find-KcUser -Token $token -Username $accountName
            if (-not $user) { Write-Host "No '$accountName' account exists (sealed state)."; return }
            Write-Host "enabled:   $($user.enabled)"
            Write-Host "expiresAt: $(Get-AttributeValue $user 'breakglass.expiresAt')"
            Write-Host "reason:    $(Get-AttributeValue $user 'breakglass.reason')"
        } finally { $token = $null }
    }
    'CheckExpiry' {
        $secret = Get-IdentityEnvValue -Key 'CONFIG_BREAKGLASS_CHECK_SECRET'
        if (-not $secret) { Write-Host 'CONFIG_BREAKGLASS_CHECK_SECRET is not set in identity/.env (value never shown). Cannot check.'; exit 2 }
        $token = $null
        try {
            $token = Get-ClientToken -ClientId 'config-breakglass-check' -Secret $secret
            $secret = $null
            $user = Find-KcUser -Token $token -Username $accountName
            if (-not $user -or -not $user.enabled) { Write-Host 'OK   emergency account is not enabled.'; return }
            $expiresText = Get-AttributeValue $user 'breakglass.expiresAt'
            $expired = $true
            if ($expiresText) { $expired = ([datetime]::Parse($expiresText).ToUniversalTime() -le (Get-Date).ToUniversalTime()) }
            $realm = Invoke-KcApi -Token $token -Method GET -Path "$realmBase"
            $auditing = ($realm.eventsEnabled -and $realm.adminEventsEnabled)
        } catch {
            Write-Host "CheckExpiry could not complete: $($_.Exception.Message)"
            exit 2
        }
        if ($expired -or -not $auditing) {
            $why = if (-not $auditing) { 'auditing-disabled' } elseif (-not $expiresText) { 'no-expiry' } else { 'expired' }
            Write-AuditLine -Action 'breakglass.disable' -Target $accountName -Detail "automatic: $why"
            Disable-Account -Token $token -User $user -Why $why
            Write-AuditLine -Action 'breakglass.disable' -Target $accountName -Detail "automatic: $why" -Outcome 'done'
            Write-Host "DISABLED emergency account ($why)."
        } else {
            Write-Host "OK   emergency account is enabled until $expiresText."
        }
    }
    'RegisterCheck' {
        if (-not $IsWindows) { throw 'RegisterCheck uses the Windows task scheduler. On other systems schedule -Action CheckExpiry with cron or systemd.' }
        if (-not (Get-IdentityEnvValue -Key 'CONFIG_BREAKGLASS_CHECK_SECRET')) { throw 'Set CONFIG_BREAKGLASS_CHECK_SECRET in identity/.env first (client config-breakglass-check, Credentials tab in the admin console).' }
        Confirm-Typed -Prompt 'This registers a scheduled task that disables an expired emergency account every 15 minutes.' -Phrase 'CONFIRM SCHEDULE'
        $pwsh = (Get-Command pwsh).Source
        $arg = "-NoProfile -File `"$PSCommandPath`" -Action CheckExpiry"
        $taskAction = New-ScheduledTaskAction -Execute $pwsh -Argument $arg
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
        Register-ScheduledTask -TaskName 'Config-Emergency-Access-Expiry-Check' -Action $taskAction -Trigger $trigger -Description 'Disables the Configuration emergency-admin account after expiry (CFG-19).' -Force | Out-Null
        Write-AuditLine -Action 'breakglass.register-check' -Target 'scheduled-task' -Outcome 'done'
        Write-Host 'OK   scheduled task Config-Emergency-Access-Expiry-Check registered (every 15 minutes, runs as you).'
    }
}
