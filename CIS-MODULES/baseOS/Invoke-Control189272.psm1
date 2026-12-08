<#
.SYNOPSIS
    CIS 18.9.27.2 - Ensure 'Configures LSASS to run as a protected process' is set to 'Enabled: Enabled with UEFI Lock'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\System\RunAsPPL = 1 (REG_DWORD).
    (1 = Enabled with UEFI Lock, 2 = Enabled without UEFI Lock, 0 = Disabled.)
    GP path: Computer Configuration\Policies\Administrative Templates\System\Local Security Authority\
             Configures LSASS to run as a protected process
    Uses the 24H2+ ADMX registry location. Short-circuits if already compliant. Verifies the value after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: LSASS runs as a Protected Process Light after reboot. With UEFI Lock the setting is stored
            in firmware; setting Not Configured will NOT reverse it. Reversal requires explicitly setting
            Disabled and following Microsoft's documented UEFI Lock removal procedure. Unsigned LSA plug-ins
            and drivers (e.g. some smart card / credential providers) may fail to load - test first.
            A reboot is required for the change to take effect.
#>

function Invoke-Control189272 {
    param([bool]$Apply = $false)

    $controlId   = '18.9.27.2'
    $title       = "Ensure 'Configures LSASS to run as a protected process' is set to 'Enabled: Enabled with UEFI Lock'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
    $valueName   = 'RunAsPPL'
    $targetValue = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($current -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current: $valueName = $currentDisplay | Target: $targetValue (Enabled with UEFI Lock)"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $currentDisplay"
    Write-Host "WARNING: UEFI Lock persists in firmware. Removing the policy will not undo it; reversal requires Microsoft's UEFI Lock removal procedure. Reboot required." -ForegroundColor Yellow

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $title"
    } else {
        Write-Log "Auto-applying remediation for Control ID ${controlId} (-Apply)"
    }

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if ($verified -eq $targetValue -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: Set $valueName = $verified (REG_DWORD). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            Write-Host "Note: A reboot is required for LSASS protection to take effect." -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: Reboot required for change to take effect."
        } else {
            $msg = "Control ID ${controlId}: Verification FAILED. $valueName = $verified ($kind)"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}
