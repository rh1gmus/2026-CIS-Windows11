<#
.SYNOPSIS
    CIS 1.2.2 (Google Chrome) - Ensure 'Safe Browsing Protection Level' is set to
    'Enabled: Safe Browsing is active in the standard mode.' or higher.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Google\Chrome\SafeBrowsingProtectionLevel = 1 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Safe Browsing settings\Safe Browsing Protection Level
    Values: 0 = No Protection, 1 = Standard Protection, 2 = Enhanced Protection.
    Compliant when the value is 1 or 2 (scan Policy Value: 1 || 2).
    Test-CIS_G1_2_2 reports state only. Set-CIS_G1_2_2 logs before/after values,
    short-circuits if already compliant (1 or 2), supports -WhatIf, and verifies after applying.
    Set-CIS_G1_2_2 applies Standard Protection (1) by default; use -Level 2 for Enhanced
    Protection (Google's recommendation; shares more browsing data with Google).

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: None - This is the default behavior (Standard Protection).
#>

$script:ControlId     = 'G1.2.2'
$script:Title         = "Ensure 'Safe Browsing Protection Level' is set to 'Enabled: Safe Browsing is active in the standard mode.' or higher"
$script:RegPath       = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$script:ValueName     = 'SafeBrowsingProtectionLevel'
$script:TargetValue   = 1
$script:AllowedValues = @(1, 2)

function Get-CIS_G1_2_2_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_G1_2_2 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G1_2_2_CurrentValue
    $compliant = $false
    if ($null -ne $current) {
        try { $compliant = $script:AllowedValues -contains [int]$current } catch { $compliant = $false }
    }

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = ($script:AllowedValues -join ' || ')
        Compliant = $compliant
    }
}

function Set-CIS_G1_2_2 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateSet(1, 2)]
        [int]$Level = $script:TargetValue
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $Level

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G1_2_2
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $($state.Target); apply value: $target)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $($state.Target) (applying $target)"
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

Export-ModuleMember -Function Test-CIS_G1_2_2, Set-CIS_G1_2_2
