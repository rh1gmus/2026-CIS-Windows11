<#
.SYNOPSIS
    CIS 1.32.2 (Microsoft Edge) - Ensure 'Configure Microsoft Edge scareware blocker to block sites detected as potential tech scams' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Edge\ScarewareBlockerBlockingEnabled = 1 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\
             Scareware Blocker settings\Configure Microsoft Edge scareware blocker to block sites
             detected as potential tech scams
    Ensures sites detected by Scareware blocker as potential tech scams are actively blocked.
    Note: This policy has no effect if ScarewareBlockerProtectionEnabled is disabled.
    NOTE: The registry value name 'ScarewareBlockerBlockingEnabled' should be verified against
          the current MSEdge.admx before deployment.
    Test-CIS_E1_32_2 reports state only. Set-CIS_E1_32_2 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Sites detected as potential tech scams are blocked. Legitimate sites incorrectly
            identified can be excluded via the ScarewareBlockerAllowListDomains policy.
#>

$script:ControlId   = 'E1.32.2'
$script:Title       = "Ensure 'Configure Microsoft Edge scareware blocker to block sites detected as potential tech scams' is set to 'Enabled'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$script:ValueName   = 'ScarewareBlockerBlockingEnabled'
$script:TargetValue = 1

function Get-CIS_E1_32_2_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_E1_32_2 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_E1_32_2_CurrentValue
    $compliant = ($null -ne $current) -and ([int]$current -eq $script:TargetValue)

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

function Set-CIS_E1_32_2 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_E1_32_2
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

        Write-Host "Note: This policy has no effect if ScarewareBlockerProtectionEnabled is disabled." -ForegroundColor Yellow
        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "Control ID ${controlId}: ERROR applying remediation: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_E1_32_2, Set-CIS_E1_32_2
