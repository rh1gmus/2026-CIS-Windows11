<#
.SYNOPSIS
    CIS 1.101 (Microsoft Edge) - Ensure 'Enable deleting browser and download history' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Edge\AllowDeletingBrowserHistory = 0 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\
             Enable deleting browser and download history
    (Provided by the MSEdge.admx/adml Group Policy template.)

    Test-CIS_E1_101 reports the current state without making changes.
    Set-CIS_E1_101 logs the before value, short-circuits if already compliant, applies the
    change (supports -WhatIf / -Confirm), then re-reads and logs the after value with PASS/FAIL.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Browser data deletion by users will be prohibited. This preserves browsing history that
            may contain a user's personal browsing history; ensure this complies with organizational policy.
#>

$script:ControlId   = 'E1.101'
$script:Title       = "Ensure 'Enable deleting browser and download history' is set to 'Disabled'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$script:ValueName   = 'AllowDeletingBrowserHistory'
$script:TargetValue = 0

function Get-CIS_E1_101_CurrentValue {
    try {
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        $val  = $item.GetValue($script:ValueName, $null)
        if ($null -eq $val) { return $null }
        return [pscustomobject]@{ Value = $val; Kind = $item.GetValueKind($script:ValueName) }
    } catch {
        return $null
    }
}

function Test-CIS_E1_101 {
    [CmdletBinding()]
    param()

    $cur     = Get-CIS_E1_101_CurrentValue
    $current = if ($null -eq $cur) { $null } else { $cur.Value }
    $compliant = ($null -ne $cur) -and ($cur.Kind -eq 'DWord') -and ($cur.Value -eq $script:TargetValue)

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = $script:TargetValue
        Compliant = $compliant
    }
}

function Set-CIS_E1_101 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId   = $script:ControlId
    $regPath     = $script:RegPath
    $valueName   = $script:ValueName
    $targetValue = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- BEFORE ---
    $before = Test-CIS_E1_101
    $beforeDisplay = if ($null -eq $before.Current) { '<not set>' } else { $before.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $targetValue)"

    if ($before.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return $before
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $targetValue"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"

    $target = "$regPath\$valueName"
    if (-not $PSCmdlet.ShouldProcess($target, "Set REG_DWORD value to $targetValue")) {
        $msg = "Control ID ${controlId}: WhatIf - would set $target from $beforeDisplay to $targetValue (REG_DWORD)."
        Write-Host $msg -ForegroundColor Cyan
        Write-Log $msg
        return $before
    }

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- AFTER / Verify ---
        $after = Test-CIS_E1_101
        $afterDisplay = if ($null -eq $after.Current) { '<not set>' } else { $after.Current }

        if ($after.Compliant) {
            $msg = "Control ID ${controlId}: AFTER $valueName = $afterDisplay (REG_DWORD). PASS"
            Write-Host $msg -ForegroundColor Green
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $afterDisplay. Verification FAILED"
            Write-Host $msg -ForegroundColor Red
        }
        Write-Log $msg

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
        return $after
    } catch {
        $msg = "Control ID ${controlId}: ERROR applying remediation: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_E1_101, Set-CIS_E1_101
