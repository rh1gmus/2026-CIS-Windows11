<#
.SYNOPSIS
    CIS 2.6.1 (Google Chrome) - Ensure 'Enable saving passwords to the password manager' is Explicitly Configured.

.DESCRIPTION
    Configures HKLM\SOFTWARE\Policies\Google\Chrome\PasswordManagerEnabled (REG_DWORD) to an explicit
    value: 1 (Enabled - users may save passwords) or 0 (Disabled - saving passwords is blocked).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Password manager\Enable saving passwords to the password manager
    Scan Policy Value: 1 || 0 - either explicit value is compliant; only an unset value (NULL) fails.

    Test-CIS_G2_6_1 reports state only (compliant when the value is 0 or 1).
    Set-CIS_G2_6_1 requires the organization's choice via -Value (0 or 1). Because the desired state is
    organizationally dependent, it refuses (logs and returns) when -Value is not supplied rather than
    guessing. It logs before/after values, short-circuits if already compliant (unless the current value
    differs from the supplied -Value), supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Organizationally dependent. If Enabled (1), also review 'Disable synchronization of data
            with Google'. If another password manager is used, configure Disabled (0).
#>

$script:ControlId     = 'G2.6.1'
$script:Title         = "Ensure 'Enable saving passwords to the password manager' is Explicitly Configured"
$script:RegPath       = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$script:ValueName     = 'PasswordManagerEnabled'
$script:AllowedValues = @(0, 1)
$script:TargetDisplay = '1 || 0'

function Get-CIS_G2_6_1_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_G2_6_1 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G2_6_1_CurrentValue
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
        Target    = $script:TargetDisplay
        Compliant = $compliant
    }
}

function Set-CIS_G2_6_1 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Organization's choice: 1 = Enabled (allow saving passwords), 0 = Disabled.
        [ValidateSet(0, 1)]
        [Nullable[int]]$Value = $null
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_6_1
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    $targetDisplay = if ($null -eq $Value) { $script:TargetDisplay } else { $Value }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $targetDisplay)"

    if ($state.Compliant -and ($null -eq $Value -or [int]$state.Current -eq $Value)) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    if ($null -eq $Value) {
        $msg = "Control ID ${controlId}: Non-compliant ($valueName = $beforeDisplay). Organization-specific value required; supply -Value 1 (Enabled) or -Value 0 (Disabled). No changes made."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    $target = [int]$Value
    Write-Host "Current: $valueName = $beforeDisplay | Target: $target"
    Write-Log "Control ID ${controlId}: Change required. Current $valueName = $beforeDisplay, requested $target"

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

Export-ModuleMember -Function Test-CIS_G2_6_1, Set-CIS_G2_6_1
