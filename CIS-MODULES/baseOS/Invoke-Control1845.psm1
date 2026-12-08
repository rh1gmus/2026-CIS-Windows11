<#
.SYNOPSIS
    CIS 18.4.5 - Ensure 'Enable Structured Exception Handling Overwrite Protection (SEHOP)' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel\DisableExceptionChainValidation
    to 0 (REG_DWORD). This is the same value written by the MS Security Guide ADMX (SecGuide.admx).

    CIS-CAT OVAL check: value must exist and equal 0. A missing value fails the scan
    ("No matching system items were found"), even though SEHOP may be on by default.

    IMPACT: Legacy Cygwin, older Skype builds, and Armadillo-protected applications may break.
    A REBOOT is required for the kernel to pick up the change.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Control: 18.4.5 (L1)
#>

function Invoke-Control1845 {
    param([bool]$Apply = $false)

    $controlId = '18.4.5'
    $regPath   = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel'
    $valueName = 'DisableExceptionChainValidation'
    $expected  = 0

    Write-Host "`nControl ID ${controlId}: Enable Structured Exception Handling Overwrite Protection (SEHOP)"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $item = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
        $current = $item.$valueName
        $kind = (Get-Item -Path $regPath).GetValueKind($valueName)
    } catch {
        $kind = $null
    }

    if ($null -ne $current -and $current -eq $expected -and $kind -eq 'DWord') {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log "PASS - $msg"
        return
    }

    $stateText = if ($null -eq $current) { 'not present' } else { "$current ($kind)" }
    Write-Host "Current value: $stateText. Expected: $expected (REG_DWORD)."
    Write-Host "Note: Legacy Cygwin, older Skype, and Armadillo-protected apps may break. Reboot required." -ForegroundColor Yellow
    Write-Log "Control ID ${controlId}: Current $valueName = $stateText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Enable SEHOP"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
        }

        # Remove first if it exists with the wrong type, so New-ItemProperty creates a clean DWORD
        if ($null -ne $kind -and $kind -ne 'DWord') {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type ($kind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $expected -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verifyValue = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind  = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verifyValue -eq $expected -and $verifyKind -eq 'DWord') {
            $cmdOutput = "Set $valueName to $expected (REG_DWORD). SEHOP enabled - reboot required to take effect."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log "PASS - Control ID ${controlId}: $cmdOutput"
        } else {
            $cmdOutput = "Verification failed: $valueName = $verifyValue ($verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log "FAIL - Control ID ${controlId}: $cmdOutput"
        }

        Write-Log "Control ID ${controlId}: If domain-joined, a GPO using SecGuide.admx may override this value at next refresh."
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}