<#
.SYNOPSIS
    CIS 18.6.8.5 - Ensure 'Enable remote mailslots' is set to 'Disabled'

.DESCRIPTION
    Disables the SMB client's use of remote mailslots over MUP, a legacy SMBv1-dependent
    IPC mechanism. Sets the policy-backed registry value:

        HKLM\SOFTWARE\Policies\Microsoft\Windows\Bowser
            EnableMailslots (REG_DWORD) = 0

    CIS-CAT OVAL check requires the value to exist and equal 0 ("At Least One Exists"),
    so an absent value is treated as non-compliant.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
    - A reboot is required for the setting to take effect.
    - GPO path (24H2+ ADMX): Computer Configuration\Policies\Administrative Templates\
      Network\Lanman Workstation\Enable remote mailslots
    - On domain-joined systems, a conflicting GPO may overwrite this at next refresh.
#>

function Invoke-Control18685 {
    param([bool]$Apply = $false)

    $controlId   = '18.6.8.5'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Bowser'
    $valueName   = 'EnableMailslots'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: Ensure 'Enable remote mailslots' is set to 'Disabled'"

    # --- Short-circuit if already compliant ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    }

    if ($current -eq $targetValue -and $currentKind -eq 'DWord') {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, DWord). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $stateText = if ($null -eq $current) { 'not present' } else { "$current ($currentKind)" }
    Write-Host "Current state: $valueName is $stateText"
    Write-Log  "Control ID ${controlId}: Current state - $valueName is $stateText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }

    Write-Log "User approved remediation for Control ID ${controlId}: Enable remote mailslots = Disabled"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # -Force on New-ItemProperty overwrites an existing value of the wrong type
        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---
        $verify     = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $targetValue -and $verifyKind -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: Set $valueName = $targetValue (DWord). Reboot required to take effect."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = $verify, $verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}