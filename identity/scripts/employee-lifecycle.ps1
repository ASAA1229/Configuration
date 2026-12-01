#requires -Version 7.0
# Employee lifecycle for the Configuration platform (CFG-02, CFG-03): create, activate, suspend, deactivate, set groups,
# log out sessions, show. Local realm 'asaa' on loopback only.
#
#   -Action Create      create the user (enabled, email verified), set the initial password (typed, never echoed),
#                       and require on first login: change password, enrol an authenticator app (QR), save recovery codes
#   -Action Activate    enable a suspended or deactivated user (lifecycle.status=active)
#   -Action Suspend     disable the user and end every session (temporary; groups are kept)
#   -Action Deactivate  disable the user, end every session, remove all group memberships (leaver). Typed confirmation.
#   -Action SetGroups   replace the user's membership of the config-* groups with -Groups (others are left alone)
#   -Action Logout      end every session of the user
#   -Action Show        print status, groups, required actions and credential types (never credential data)
#
# Groups for the platform: config-admins (admin, MFA always), config-helpdesk, config-employees.
# Every change writes a hash-chained audit line to identity/audit/identity-actions.log BEFORE the change and the
# script stops if it cannot be written. Keycloak admin events record the server-side trail.
#
# Usage (from identity\scripts):
#   pwsh -File .\employee-lifecycle.ps1 -Action Create -Username jdoe -Email jdoe@example.org -FirstName Jane -LastName Doe -Groups config-employees
#   pwsh -File .\employee-lifecycle.ps1 -Action Suspend -Username jdoe

[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Create', 'Activate', 'Suspend', 'Deactivate', 'SetGroups', 'Logout', 'Show')][string]$Action,
    [Parameter(Mandatory)][string]$Username,
    [string]$Email,
    [string]$FirstName,
    [string]$LastName,
    [string[]]$Groups = @('config-employees')
)

. (Join-Path $PSScriptRoot 'common.ps1')

$username = $Username.ToLowerInvariant()
if ($username -notmatch '^[a-z0-9._-]{3,64}$') { throw 'Username must be 3 to 64 of a-z 0-9 . _ -' }
$allowedGroups = @('config-admins', 'config-helpdesk', 'config-employees')
foreach ($g in $Groups) { if ($g -notin $allowedGroups) { throw "Group $g is not one of: $($allowedGroups -join ', ')" } }

$admin = Read-AdminCredential -DefaultUsername 'admin'
$token = Get-AdminToken -Credential $admin
$admin = $null
$realmBase = "/admin/realms/$script:Realm"

function Set-UserEnabled($Token, $User, [bool]$Enabled, [string]$Status) {
    $attrs = @{}
    if ($User.attributes) { foreach ($p in $User.attributes.PSObject.Properties) { $attrs[$p.Name] = $p.Value } }
    $attrs['lifecycle.status'] = @($Status)
    $attrs['lifecycle.changedAt'] = @((Get-Date).ToUniversalTime().ToString('o'))
    $User.enabled = $Enabled
    $User.attributes = $attrs
    Invoke-KcApi -Token $Token -Method PUT -Path "$realmBase/users/$($User.id)" -Body $User | Out-Null
}

try {
    Assert-RealmAuditing -Token $token
    $user = Find-KcUser -Token $token -Username $username

    switch ($Action) {
        'Create' {
            if ($user) { throw "User $username already exists. Use SetGroups, Activate or Show." }
            if (-not $Email) { throw 'Create needs -Email.' }
            Assert-SafeEmail -Value $Email
            if (-not $FirstName) { $FirstName = $username }
            if (-not $LastName) { $LastName = '-' }
            Assert-SafeText -Value $FirstName -Field 'FirstName' -MaxLength 64
            Assert-SafeText -Value $LastName -Field 'LastName' -MaxLength 64
            if ('config-admins' -in $Groups) { Confirm-Typed -Prompt "'$username' will be a platform ADMINISTRATOR (MFA always required)." -Phrase 'CONFIRM ADMIN' }
            $secure = Read-Host 'Initial password (12+ characters with upper, lower, digit and symbol; the user must change it)' -AsSecureString
            $plain = ConvertTo-PlainText -Secure $secure
            $secure = $null
            if ($plain.Length -lt 12) { $plain = $null; throw 'The password must be at least 12 characters (realm policy). Nothing was changed.' }
            Write-AuditLine -Action 'employee.create' -Target $username -Detail "groups=$($Groups -join ',')"
            $body = @{
                username = $username; email = $Email; firstName = $FirstName; lastName = $LastName
                enabled = $true; emailVerified = $true
                attributes = @{ 'lifecycle.status' = @('active'); 'lifecycle.changedAt' = @((Get-Date).ToUniversalTime().ToString('o')) }
                requiredActions = @('UPDATE_PASSWORD', 'CONFIGURE_TOTP', 'CONFIGURE_RECOVERY_AUTHN_CODES')
            }
            Invoke-KcApi -Token $token -Method POST -Path "$realmBase/users" -Body $body | Out-Null
            $user = Find-KcUser -Token $token -Username $username
            Invoke-KcApi -Token $token -Method PUT -Path "$realmBase/users/$($user.id)/reset-password" -Body @{ type = 'password'; value = $plain; temporary = $true } | Out-Null
            $plain = $null
            foreach ($g in $Groups) { Invoke-KcApi -Token $token -Method PUT -Path "$realmBase/users/$($user.id)/groups/$((Get-KcGroup -Token $token -Name $g).id)" | Out-Null }
            Write-AuditLine -Action 'employee.create' -Target $username -Outcome 'done'
            Write-Host "OK   created '$username' in $($Groups -join ', '). First login: change password, scan the QR code with an authenticator app, save the recovery codes."
        }
        'Activate' {
            if (-not $user) { throw "User $username was not found." }
            Write-AuditLine -Action 'employee.activate' -Target $username
            Set-UserEnabled -Token $token -User $user -Enabled $true -Status 'active'
            Write-AuditLine -Action 'employee.activate' -Target $username -Outcome 'done'
            Write-Host "OK   '$username' is enabled. Re-add groups with -Action SetGroups if they were removed by Deactivate."
        }
        'Suspend' {
            if (-not $user) { throw "User $username was not found." }
            Write-AuditLine -Action 'employee.suspend' -Target $username
            Set-UserEnabled -Token $token -User $user -Enabled $false -Status 'suspended'
            Invoke-KcApi -Token $token -Method POST -Path "$realmBase/users/$($user.id)/logout" | Out-Null
            Write-AuditLine -Action 'employee.suspend' -Target $username -Outcome 'done'
            Write-Host "OK   '$username' is suspended and signed out everywhere."
        }
        'Deactivate' {
            if (-not $user) { throw "User $username was not found." }
            Confirm-Typed -Prompt "Deactivating '$username' disables the account, ends all sessions and removes all group memberships." -Phrase 'CONFIRM DEACTIVATE'
            Write-AuditLine -Action 'employee.deactivate' -Target $username
            Set-UserEnabled -Token $token -User $user -Enabled $false -Status 'deactivated'
            Invoke-KcApi -Token $token -Method POST -Path "$realmBase/users/$($user.id)/logout" | Out-Null
            foreach ($m in @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/users/$($user.id)/groups")) {
                Invoke-KcApi -Token $token -Method DELETE -Path "$realmBase/users/$($user.id)/groups/$($m.id)" | Out-Null
            }
            Write-AuditLine -Action 'employee.deactivate' -Target $username -Outcome 'done'
            Write-Host "OK   '$username' is deactivated: disabled, signed out, no groups."
        }
        'SetGroups' {
            if (-not $user) { throw "User $username was not found." }
            if ('config-admins' -in $Groups) { Confirm-Typed -Prompt "'$username' will be a platform ADMINISTRATOR (MFA always required)." -Phrase 'CONFIRM ADMIN' }
            Write-AuditLine -Action 'employee.set-groups' -Target $username -Detail "groups=$($Groups -join ',')"
            $current = @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/users/$($user.id)/groups" | Where-Object { $_.name -in $allowedGroups })
            foreach ($m in $current) { if ($m.name -notin $Groups) { Invoke-KcApi -Token $token -Method DELETE -Path "$realmBase/users/$($user.id)/groups/$($m.id)" | Out-Null } }
            foreach ($g in $Groups) { Invoke-KcApi -Token $token -Method PUT -Path "$realmBase/users/$($user.id)/groups/$((Get-KcGroup -Token $token -Name $g).id)" | Out-Null }
            Invoke-KcApi -Token $token -Method POST -Path "$realmBase/users/$($user.id)/logout" | Out-Null
            Write-AuditLine -Action 'employee.set-groups' -Target $username -Outcome 'done'
            Write-Host "OK   '$username' is in: $($Groups -join ', '). Sessions ended so new roles apply at next login."
        }
        'Logout' {
            if (-not $user) { throw "User $username was not found." }
            Write-AuditLine -Action 'employee.logout' -Target $username
            Invoke-KcApi -Token $token -Method POST -Path "$realmBase/users/$($user.id)/logout" | Out-Null
            Write-AuditLine -Action 'employee.logout' -Target $username -Outcome 'done'
            Write-Host "OK   all sessions of '$username' ended."
        }
        'Show' {
            if (-not $user) { throw "User $username was not found." }
            $groupNames = @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/users/$($user.id)/groups" | ForEach-Object { $_.name })
            $types = @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/users/$($user.id)/credentials" | ForEach-Object { $_.type })
            $sessions = @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/users/$($user.id)/sessions").Count
            Write-Host "user:            $username"
            Write-Host "enabled:         $($user.enabled)"
            Write-Host "lifecycle:       $(@($user.attributes.'lifecycle.status')[0])"
            Write-Host "groups:          $($groupNames -join ', ')"
            Write-Host "required actions: $(@($user.requiredActions) -join ', ')"
            Write-Host "credential types: $($types -join ', ')"
            Write-Host "active sessions: $sessions"
        }
    }
} catch {
    throw "Employee lifecycle failed: $($_.Exception.Message)"
} finally {
    $plain = $null
    $token = $null
}
