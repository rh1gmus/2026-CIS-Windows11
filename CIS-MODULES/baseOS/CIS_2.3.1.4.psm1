<#
.SYNOPSIS
    CIS 2.3.1.4 - Configure 'Accounts: Rename guest account'.

.DESCRIPTION
    Renames the built-in local Guest account (the local account whose SID ends in -501) to 'GDGUEST'.
    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\
             Security Options\Accounts: Rename guest account
    The account is found by its well-known RID (501), so the check still works if it was already renamed.
    The account's enabled/disabled state is not changed.

    Test-CIS_2_3_1_4 reports the current account name vs. the target without making changes.
    Set-CIS_2_3_1_4 logs the before name, short-circuits if already compliant, renames the account
    (honours -WhatIf / -Confirm), then re-reads and logs the after name with PASS/FAIL.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: There should be little impact, because the Guest account is disabled by default.
            Anything that refers to the account by its old name ('Guest') must be updated.
#>

$script:ControlId  = '2.3.1.4'
$script:Title      = "Configure 'Accounts: Rename guest account'"
$script:TargetName = 'GDGUEST'

function Get-CIS_2_3_1_4_Account {
    try {
        return Get-LocalUser -ErrorAction Stop |
            Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' } |
            Select-Object -First 1
    } catch {
        return $null
    }
}

function Test-CIS_2_3_1_4 {
    [CmdletBinding()]
    param()

    $acct    = Get-CIS_2_3_1_4_Account
    $current = if ($acct) { $acct.Name } else { $null }

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = 'Local Security Policy: NewGuestName'
        ValueName = 'Guest account name'
        Current   = $current
        Target    = $script:TargetName
        Compliant = ($null -ne $current -and $current -ceq $script:TargetName)
    }
}

function Set-CIS_2_3_1_4 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $target    = $script:TargetName

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $acct = Get-CIS_2_3_1_4_Account
    if (-not $acct) {
        $msg = "Control ID ${controlId}: ERROR - built-in Guest account (RID 501) not found. No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }
    $before = $acct.Name
    Write-Log "Control ID ${controlId}: BEFORE Guest account name = $before (Target: $target)"

    if ($before -ceq $target) {
        $msg = "Control ID ${controlId}: Already compliant (Guest account is named $before). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: Guest account name = $before | Target: $target"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("local account $before", "Rename to $target")) {
        $msg = "Control ID ${controlId}: WhatIf - would rename local account $before to $target."
        Write-Host $msg -ForegroundColor Cyan
        Write-Log $msg
        return
    }

    try {
        Rename-LocalUser -SID $acct.SID -NewName $target -ErrorAction Stop

        # --- Verify / After state ---
        $after = (Get-CIS_2_3_1_4_Account).Name
        if ($after -ceq $target) {
            $msg = "Control ID ${controlId}: AFTER Guest account name = $after. PASS"
            Write-Host $msg -ForegroundColor Green
        } else {
            $msg = "Control ID ${controlId}: AFTER Guest account name = $after. FAIL"
            Write-Host $msg -ForegroundColor Red
        }
        Write-Log $msg

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "Control ID ${controlId}: ERROR applying remediation: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_2_3_1_4, Set-CIS_2_3_1_4
