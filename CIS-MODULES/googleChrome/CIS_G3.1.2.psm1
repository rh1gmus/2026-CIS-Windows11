<#
.SYNOPSIS
    CIS 3.1.2 (Google Chrome) - Ensure 'Default geolocation setting' is set to
    'Enabled: Do not allow any site to track the users' physical location'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Google\Chrome\DefaultGeolocationSetting = 2 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Content Settings\Default geolocation setting
    Values: 1 = Allow sites to track location, 2 = Do not allow any site to track location,
            3 = Ask whenever a site wants to track location.
    Test-CIS_G3_1_2 reports state only. Set-CIS_G3_1_2 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Sites can no longer request the user's physical location; location data
            (nearby Wi-Fi access points, cell towers, IP) is not sent to Google.
#>

$script:ControlId   = 'G3.1.2'
$script:Title       = "Ensure 'Default geolocation setting' is set to 'Enabled: Do not allow any site to track the users' physical location'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$script:ValueName   = 'DefaultGeolocationSetting'
$script:TargetValue = 2

function Get-CIS_G3_1_2_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_G3_1_2 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G3_1_2_CurrentValue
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

function Set-CIS_G3_1_2 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G3_1_2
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

Export-ModuleMember -Function Test-CIS_G3_1_2, Set-CIS_G3_1_2
