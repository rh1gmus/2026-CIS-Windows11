<#
.SYNOPSIS
    CIS 2.1.2 (Google Update) - Ensure 'Auto-update check period override' is set to any value except '0'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Google\Update\AutoUpdateCheckPeriodMinutes (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google\Google Update\
             Preferences\Auto-update check period override
    Configures the minimum number of minutes between automatic update checks. A value of 0
    disables automatic update checks entirely, which is non-compliant.
    Compliance condition (Test): value exists and is in the range [1..4294967295] (i.e. not 0).
    Remediation default (Set): 300 minutes (5 hours, the Google Update default check interval).
    Override with -Minutes (1..43200; 43200 = 30 days, the ADMX maximum).
    Test-CIS_G2_1_2 reports state only. Set-CIS_G2_1_2 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: If using a third-party for patching, an exception to this recommendation will be needed.
#>

$script:ControlId     = 'G2.1.2'
$script:Title         = "Ensure 'Auto-update check period override' is set to any value except '0'"
$script:RegPath       = 'HKLM:\SOFTWARE\Policies\Google\Update'
$script:ValueName     = 'AutoUpdateCheckPeriodMinutes'
$script:TargetDisplay = '[1..4294967295] (any value except 0)'
$script:DefaultValue  = 300

function Get-CIS_G2_1_2_CurrentValue {
    try {
        $raw = (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
        if ($null -eq $raw) { return $null }
        # REG_DWORD is surfaced as signed Int32; normalise to unsigned range.
        $num = [int64]$raw
        if ($num -lt 0) { $num += 4294967296 }
        return $num
    } catch {
        return $null
    }
}

function Test-CIS_G2_1_2 {
    [CmdletBinding()]
    param()

    $current   = Get-CIS_G2_1_2_CurrentValue
    $compliant = ($null -ne $current) -and ($current -ge 1) -and ($current -le 4294967295)

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = $script:TargetDisplay
        Compliant = $compliant
    }
}

function Set-CIS_G2_1_2 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateRange(1, 43200)]
        [int]$Minutes = $script:DefaultValue
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $Minutes

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_1_2
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $($script:TargetDisplay))"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $($script:TargetDisplay) (will set $target)"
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

        if ($verified -eq $target -and $kind -eq 'DWord' -and (Test-CIS_G2_1_2).Compliant) {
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

Export-ModuleMember -Function Test-CIS_G2_1_2, Set-CIS_G2_1_2
