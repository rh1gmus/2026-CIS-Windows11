<#
.SYNOPSIS
    CIS 18.10.94.2.1 - Ensure 'Configure Automatic Updates' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate = 0 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Windows Update\Manage end user experience\Configure Automatic Updates
    Short-circuits if already compliant. Verifies the value after applying.
    The 'Configure automatic updating' sub-setting (AUOptions) is not scored and is not modified.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Critical operating system updates and service packs will be installed as necessary.
            Organizations using a third-party patching solution may be exempt and keep this Disabled.
#>

function Invoke-Control18109421 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.94.2.1'
    $title       = "Ensure 'Configure Automatic Updates' is set to 'Enabled'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $valueName   = 'NoAutoUpdate'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and $current -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current: $valueName = $currentDisplay | Target: $targetValue"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $currentDisplay"
    Write-Host "Note: If this host is patched by a third-party solution, this control may be intentionally exempt." -ForegroundColor Yellow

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

        if ($null -ne $verified -and $verified -eq $targetValue -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: Set $valueName = $verified (REG_DWORD). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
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
