#requires -Version 7.0
# Administrator "reset authenticator" (CFG-03): removes every one-time-password credential of a user (lost phone) and
# requires re-enrolment (CONFIGURE_TOTP, with QR code) at the next login. Recovery codes are also removed and re-issued
# at enrolment (recovery-authn-codes required action), and all sessions are ended.
#
# Typed confirmation is required (the user's name must be typed). An audit line is written to
# identity/audit/identity-actions.log before anything changes; the realm must have admin events enabled.
# Identity of the person asking should be verified out of band before running this (see the README procedure).
#
# Usage (from identity\scripts):  pwsh -File .\reset-authenticator.ps1 -Username jdoe

[CmdletBinding()]
param([Parameter(Mandatory)][string]$Username)

. (Join-Path $PSScriptRoot 'common.ps1')

$username = $Username.ToLowerInvariant()
if ($username -notmatch '^[a-z0-9._-]{3,64}$') { throw 'Username must be 3 to 64 of a-z 0-9 . _ -' }

$admin = Read-AdminCredential -DefaultUsername 'admin'
$token = Get-AdminToken -Credential $admin
$admin = $null
$realmBase = "/admin/realms/$script:Realm"

try {
    Assert-RealmAuditing -Token $token
    $user = Find-KcUser -Token $token -Username $username
    if (-not $user) { throw "User $username was not found." }
    Confirm-Typed -Prompt "This removes the authenticator app and recovery codes of '$username' and forces re-enrolment." -Phrase "RESET $username"
    Write-AuditLine -Action 'mfa.reset' -Target $username
    $creds = @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/users/$($user.id)/credentials" | Where-Object { $_.type -in @('otp', 'recovery-authn-codes') })
    foreach ($c in $creds) { Invoke-KcApi -Token $token -Method DELETE -Path "$realmBase/users/$($user.id)/credentials/$($c.id)" | Out-Null }
    $actions = @($user.requiredActions) + @('CONFIGURE_TOTP', 'CONFIGURE_RECOVERY_AUTHN_CODES') | Select-Object -Unique
    $user.requiredActions = @($actions)
    Invoke-KcApi -Token $token -Method PUT -Path "$realmBase/users/$($user.id)" -Body $user | Out-Null
    Invoke-KcApi -Token $token -Method POST -Path "$realmBase/users/$($user.id)/logout" | Out-Null
    Write-AuditLine -Action 'mfa.reset' -Target $username -Detail "removed=$($creds.Count)" -Outcome 'done'
    Write-Host "OK   removed $($creds.Count) credential(s) of '$username'. At next login the user enrols a new authenticator and saves new recovery codes."
} catch {
    throw "Reset failed: $($_.Exception.Message)"
} finally {
    $token = $null
}
