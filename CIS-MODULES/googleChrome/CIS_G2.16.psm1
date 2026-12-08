<#
.SYNOPSIS
    CIS 2.16 (Google Chrome) - Ensure 'Notify a user that a browser relaunch or device restart is
    recommended or required' is set to 'Enabled: Show a recurring prompt to the user indicating
    that a relaunch is required'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Google\Chrome\RelaunchNotification = 2 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Notify a user that a browser relaunch or device restart is recommended or required
    Values: 1 = Show a recurring prompt indicating a relaunch is recommended
            2 = Show a recurring prompt indicating a relaunch is required
    Ensures users restart Chrome promptly so pending updates are applied.
    Test-CIS_G2_16 reports state only. Set-CIS_G2_16 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: A recurring warning is shown to the user indicating that a browser relaunch will be
            forced once the notification period passes. The user's session is restored after relaunch.
#>

$script:ControlId   = 'G2.16'
$script:Title       = "Ensure 'Notify a user that a browser relaunch or device restart is recommended or required' is set to 'Enabled: Show a recurring prompt to the user indicating that a relaunch is required'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$script:ValueName   = 'RelaunchNotification'
$script:TargetValue = 2

function Get-CIS_G2_16_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_G2_16 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G2_16_CurrentValue
    $compliant = $false
    if ($null -ne $current) {
        try { $compliant = ([int]$current -eq $script:TargetValue) } catch { $compliant = $false }
    }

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

function Set-CIS_G2_16 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_16
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $target)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $target"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("$regPath\$valueName", "Set REG_DWORD value to $target (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath\$valueName from $beforeDisplay to $target (REG_DWORD)"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $target `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify / after state ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if ($verified -eq $target -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified (REG_DWORD). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified ($kind). Verification FAIL"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "Control ID ${controlId}: ERROR applying remediation: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_G2_16, Set-CIS_G2_16
