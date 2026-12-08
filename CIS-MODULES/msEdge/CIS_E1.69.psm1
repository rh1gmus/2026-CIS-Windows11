<#
.SYNOPSIS
    CIS 1.69 (Microsoft Edge) - Ensure 'Block tracking of users' web-browsing activity' is set to
    'Enabled: Balanced' or higher.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Edge\TrackingPrevention = 2 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\
             Block tracking of users' web-browsing activity
    Policy values: 0 = Off, 1 = Basic, 2 = Balanced, 3 = Strict.
    Compliant when the value is 2 (Balanced) or 3 (Strict). Set applies Balanced (2) by default;
    use -Strict to apply 3 instead.
    Test-CIS_E1_69 reports state only. Set-CIS_E1_69 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Content and ads will have minimal personalization, and some websites may not function properly.
#>

$script:ControlId      = 'E1.69'
$script:Title          = "Ensure 'Block tracking of users' web-browsing activity' is set to 'Enabled: Balanced' or higher"
$script:RegPath        = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$script:ValueName      = 'TrackingPrevention'
$script:TargetValue    = 2
$script:AllowedValues  = @(2, 3)

function Get-CIS_E1_69_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_E1_69 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_E1_69_CurrentValue
    $compliant = ($null -ne $current) -and ($script:AllowedValues -contains [int]$current)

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

function Set-CIS_E1_69 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Apply Strict (3) instead of the default Balanced (2).
        [switch]$Strict
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = if ($Strict) { 3 } else { $script:TargetValue }

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_E1_69
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $($state.Target))"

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

Export-ModuleMember -Function Test-CIS_E1_69, Set-CIS_E1_69
