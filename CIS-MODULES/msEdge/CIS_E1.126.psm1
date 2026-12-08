<#
.SYNOPSIS
    CIS 1.126 (Microsoft Edge) - Ensure 'Enhance the security state in Microsoft Edge' is set to 'Enabled: Balanced mode' or higher.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Edge\EnhanceSecurityMode = 1 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\
             Enhance the security state in Microsoft Edge
    Policy values: 0 = Standard mode, 1 = Balanced mode, 2 = Strict mode, 3 = Basic mode.
    Compliant values per benchmark: 1 (Balanced) or 2 (Strict). Default remediation sets 1 (Balanced);
    use -Mode Strict on Set-CIS_E1_126 to apply 2 instead.
    Enhanced security disables JIT JavaScript compilation and enables additional OS protections
    (Hardware-enforced Stack Protection, Arbitrary Code Guard) for unfamiliar sites.
    Test-CIS_E1_126 reports state only. Set-CIS_E1_126 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Users can no longer bypass protection for previously visited unfamiliar sites. Edge applies
            added security protections to infrequently visited/unknown sites; most sites work as expected.
#>

$script:ControlId        = 'E1.126'
$script:Title            = "Ensure 'Enhance the security state in Microsoft Edge' is set to 'Enabled: Balanced mode' or higher"
$script:RegPath          = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$script:ValueName        = 'EnhanceSecurityMode'
$script:TargetValue      = 1
$script:CompliantValues  = @(1, 2)

function Get-CIS_E1_126_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_E1_126 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_E1_126_CurrentValue
    $compliant = ($null -ne $current) -and ($script:CompliantValues -contains [int]$current)

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = '1 || 2'
        Compliant = $compliant
    }
}

function Set-CIS_E1_126 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateSet('Balanced', 'Strict')]
        [string]$Mode = 'Balanced'
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = if ($Mode -eq 'Strict') { 2 } else { $script:TargetValue }

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_E1_126
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: 1 || 2; applying $target = $Mode)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $target ($Mode mode)"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("$regPath\$valueName", "Set REG_DWORD value to $target ($Mode mode) (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath\$valueName from $beforeDisplay to $target (REG_DWORD, $Mode mode)"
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

Export-ModuleMember -Function Test-CIS_E1_126, Set-CIS_E1_126
