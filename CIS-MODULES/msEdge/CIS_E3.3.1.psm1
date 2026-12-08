<#
.SYNOPSIS
    CIS 3.3.1 (Microsoft Edge Update) - Ensure 'Auto-update check period override' is set to any value except '0'.

.DESCRIPTION
    Registry: HKLM\SOFTWARE\Policies\Microsoft\EdgeUpdate\AutoUpdateCheckPeriodMinutes (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Microsoft Edge Update\
             Preferences\Auto-update check period override
    Configures the minimum number of minutes between automatic update checks. A value of 0
    disables automatic update checks entirely.

    Compliance condition (scan Policy Value [1..4294967295]): the value must exist and be
    any non-zero value. Test-CIS_E3_3_1 treats any existing non-zero DWORD as compliant.

    Remediation default: Set-CIS_E3_3_1 writes 600 minutes (10 hours, matching Edge Update's
    built-in default check interval). Override with -Minutes (1..43200; 43200 = 30 days is the
    maximum accepted by the MSEdgeUpdate ADMX template).

    Test-CIS_E3_3_1 reports state only. Set-CIS_E3_3_1 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: If using a third-party for patching, an exception to this recommendation will be needed.
#>

$script:ControlId   = 'E3.3.1'
$script:Title       = "Ensure 'Auto-update check period override' is set to any value except '0'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate'
$script:ValueName   = 'AutoUpdateCheckPeriodMinutes'
$script:TargetValue = '[1..4294967295] (any value except 0)'
$script:DefaultSetValue = 600

function Get-CIS_E3_3_1_CurrentValue {
    try {
        $v = (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
        # REG_DWORD is read back as signed Int32; normalise to unsigned for display/comparison
        if ($v -is [int] -and $v -lt 0) { return [uint32]([int64]$v + 4294967296) }
        return $v
    } catch {
        return $null
    }
}

function Test-CIS_E3_3_1 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_E3_3_1_CurrentValue
    $compliant = $false
    if ($null -ne $current) {
        try { $compliant = ([int64]$current -ne 0) } catch { $compliant = $false }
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

function Set-CIS_E3_3_1 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateRange(1, 43200)]
        [int]$Minutes = $script:DefaultSetValue
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $Minutes

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_E3_3_1
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $($script:TargetValue); will set $target)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $($script:TargetValue) | Setting: $target"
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

Export-ModuleMember -Function Test-CIS_E3_3_1, Set-CIS_E3_3_1
