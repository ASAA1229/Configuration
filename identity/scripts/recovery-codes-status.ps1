#requires -Version 7.0
# Reports MFA enrolment for one user or for every user in the config-* groups: whether an authenticator app (otp) and
# recovery codes (recovery-authn-codes) are enrolled. Credential data and codes are never read or shown, only the
# credential types that exist. Read-only.
#
# Usage (from identity\scripts):
#   pwsh -File .\recovery-codes-status.ps1 -Username jdoe
#   pwsh -File .\recovery-codes-status.ps1            # all members of config-admins, config-helpdesk, config-employees

[CmdletBinding()]
param([string]$Username)

. (Join-Path $PSScriptRoot 'common.ps1')

$admin = Read-AdminCredential -DefaultUsername 'admin'
$token = Get-AdminToken -Credential $admin
$admin = $null
$realmBase = "/admin/realms/$script:Realm"

try {
    $users = @()
    if ($Username) {
        $u = Find-KcUser -Token $token -Username $Username.ToLowerInvariant()
        if (-not $u) { throw "User $Username was not found." }
        $users = @($u)
    } else {
        $seen = @{}
        foreach ($g in 'config-admins', 'config-helpdesk', 'config-employees') {
            $gid = (Get-KcGroup -Token $token -Name $g).id
            foreach ($m in @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/groups/$gid/members?max=500")) { $seen[$m.id] = $m }
        }
        $users = @($seen.Values | Sort-Object username)
    }
    $rows = foreach ($u in $users) {
        $types = @(Invoke-KcApi -Token $token -Method GET -Path "$realmBase/users/$($u.id)/credentials" | ForEach-Object { $_.type })
        [pscustomobject]@{
            User = $u.username; Enabled = $u.enabled
            AuthenticatorApp = ('otp' -in $types); RecoveryCodes = ('recovery-authn-codes' -in $types)
            PendingActions = (@($u.requiredActions) -join ',')
        }
    }
    $rows | Format-Table -AutoSize | Out-String | Write-Host
    $gaps = @($rows | Where-Object { $_.Enabled -and (-not $_.AuthenticatorApp -or -not $_.RecoveryCodes) }).Count
    Write-Host "$gaps enabled user(s) have not completed MFA enrolment (app and recovery codes)."
} catch {
    throw "Status failed: $($_.Exception.Message)"
} finally {
    $token = $null
}
