<#
.SYNOPSIS
    CIS 1.10.1 (Microsoft Edge) - Ensure 'Configure users ability to override feature flags' is set to
    'Enabled: Prevent users from overriding feature flags'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Edge\FeatureFlagOverridesControl = 0 (REG_DWORD).
        0 = Prevent users from overriding feature flags
        1 = Allow users to override feature flags using command line arguments only
    GP path: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Experimentation\
             Configure users ability to override feature flags
    Requires the MSEdge.admx/adml templates for the GP path to be visible.

    Test-CIS_E1_10_1 reports the current state without making changes.
    Set-CIS_E1_10_1 logs the before value, short-circuits if already compliant, applies the value
    (honouring -WhatIf / -Confirm), then re-reads and logs the after value with PASS/FAIL.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Experimental features cannot be turned on by overriding feature flags (for example with
            command line arguments). Only production-ready Edge features are used.
#>

$script:ControlId   = 'E1.10.1'
$script:Title       = "Ensure 'Configure users ability to override feature flags' is set to 'Enabled: Prevent users from overriding feature flags'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$script:ValueName   = 'FeatureFlagOverridesControl'
$script:TargetValue = 0

function Get-CIS_E1_10_1_CurrentValue {
    try {
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        return $item.GetValue($script:ValueName, $null)
    } catch {
        return $null
    }
}

function Test-CIS_E1_10_1 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_E1_10_1_CurrentValue

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = $script:TargetValue
        Compliant = ($null -ne $current -and [int]$current -eq $script:TargetValue)
    }
}

function Set-CIS_E1_10_1 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId   = $script:ControlId
    $regPath     = $script:RegPath
    $valueName   = $script:ValueName
    $targetValue = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state / short-circuit ---
    $state          = Test-CIS_E1_10_1
    $currentDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $currentDisplay (Target: $targetValue)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $currentDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $currentDisplay | Target: $targetValue"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $currentDisplay"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("$regPath\$valueName", "Set REG_DWORD value to $targetValue (was $currentDisplay)")) {
        $msg = "Control ID ${controlId}: WhatIf - would set $regPath\$valueName from $currentDisplay to $targetValue (REG_DWORD)."
        Write-Host $msg -ForegroundColor Cyan
        Write-Log $msg
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName, $null)
        $kind     = if ($null -ne $verified) { $item.GetValueKind($valueName) } else { '<none>' }

        if ($null -ne $verified -and [int]$verified -eq $targetValue -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified (REG_DWORD). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified ($kind). Verification FAILED"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_E1_10_1, Set-CIS_E1_10_1
