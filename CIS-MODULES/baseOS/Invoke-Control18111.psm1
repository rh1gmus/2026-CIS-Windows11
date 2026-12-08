<#
.SYNOPSIS
    CIS 18.1.1.1 - Ensure 'Prevent enabling lock screen camera' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization\NoLockScreenCamera = 1 (REG_DWORD).
    Equivalent GP path:
      Computer Configuration\Policies\Administrative Templates\Control Panel\Personalization\
      Prevent enabling lock screen camera = Enabled
    Short-circuits if already compliant. Verifies by read-back after apply.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level: L1
    On domain-joined machines, a conflicting GPO will overwrite this at the next policy refresh.
#>

function Invoke-Control18111 {
    param([bool]$Apply = $false)

    $controlId   = '18.1.1.1'
    $title       = "Ensure 'Prevent enabling lock screen camera' is set to 'Enabled'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization'
    $valueName   = 'NoLockScreenCamera'
    $desiredData = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Pre-check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($current -eq $desiredData) {
        $msg = "PASS: Control ID $controlId already compliant ($valueName = $current). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current: $valueName = $currentDisplay  |  Required: $desiredData"
    Write-Log "Control ID ${controlId}: current $valueName = $currentDisplay, required $desiredData"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredData `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if ($verified -eq $desiredData -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $msg = "PASS: Set $valueName = $desiredData (REG_DWORD). Lock screen camera disabled."
            Write-Host $msg -ForegroundColor Green
            Write-Log "Control ID ${controlId}: $msg"
        } else {
            $msg = "FAIL: Verification mismatch for $valueName (value=$verified, type=$kind)."
            Write-Host $msg -ForegroundColor Red
            Write-Log "Control ID ${controlId}: $msg"
        }

        Write-Host "Note: if domain-joined, confirm no GPO sets this to Disabled (gpresult /h)." -ForegroundColor Yellow
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}