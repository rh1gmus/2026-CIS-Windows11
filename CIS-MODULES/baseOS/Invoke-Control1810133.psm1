<#
.SYNOPSIS
    CIS 18.10.13.3 - Ensure 'Turn off Microsoft consumer experiences' is set to 'Enabled'

.DESCRIPTION
    Sets the policy registry value backing:
      Computer Configuration\Policies\Administrative Templates\Windows Components\
      Cloud Content\Turn off Microsoft consumer experiences = Enabled

    Registry:
      HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent
      DisableWindowsConsumerFeatures (REG_DWORD) = 1

    Notes:
      - Windows only honors this policy on Enterprise/Education editions. On Pro the value is
        still written (and CIS-CAT will score it as compliant), but the OS ignores it.
      - On domain-joined machines a conflicting GPO will overwrite this at the next refresh.

.PARAMETER Apply
    Apply without interactive confirmation.

.NOTES
    Author:  Rob Stark
    Control: 18.10.13.3 (L1)
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control1810133 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.13.3'
    $title       = "Ensure 'Turn off Microsoft consumer experiences' is set to 'Enabled'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'
    $valueName   = 'DisableWindowsConsumerFeatures'
    $desiredData = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Short-circuit if already compliant ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($current -eq $desiredData) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentText = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentText (desired: $desiredData)"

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

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord `
            -Value $desiredData -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ($verify -eq $desiredData) {
            $msg = "Control ID ${controlId}: PASS - Set $valueName = $verify (was $currentText)"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - Verification read $valueName = $verify, expected $desiredData"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).EditionID
        if ($edition -and $edition -notmatch 'Enterprise|Education') {
            $note = "Control ID ${controlId}: NOTE - Edition '$edition' does not enforce this policy; value is set for scan compliance only."
            Write-Host $note -ForegroundColor Yellow
            Write-Log $note
        }
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}