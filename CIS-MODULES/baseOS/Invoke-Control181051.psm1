<#
.SYNOPSIS
    CIS 18.10.5.1 - Ensure 'Let Windows apps activate with voice while the system is locked'
    is set to 'Enabled: Force Deny'.

.DESCRIPTION
    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             App Privacy\Let Windows apps activate with voice while the system is locked

    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy
              LetAppsActivateWithVoiceAboveLock = 2 (REG_DWORD)
              0 = User in control, 1 = Force Allow, 2 = Force Deny

    Impact: Users cannot activate apps (incl. Cortana) by voice while the device is locked.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level:   L1
#>

function Invoke-Control181051 {
    param([bool]$Apply = $false)

    $controlId     = '18.10.5.1'
    $regPath       = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy'
    $valueName     = 'LetAppsActivateWithVoiceAboveLock'
    $expectedValue = 2   # Force Deny

    Write-Host "`nControl ID ${controlId}: Let Windows apps activate with voice while the system is locked = Enabled: Force Deny"

    # --- Short-circuit if already compliant ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($current -eq $expectedValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $currentDisplay | Required: $expectedValue (Force Deny)"
    Write-Log  "Control ID ${controlId}: Non-compliant. Current $valueName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: LetAppsActivateWithVoiceAboveLock = Force Deny"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $expectedValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ($verify -eq $expectedValue) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName to $expectedValue (Force Deny)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch. Expected $expectedValue, found $verify"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        Write-Host "Note: On domain-joined systems, a conflicting GPO will override this at next policy refresh." -ForegroundColor Yellow
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log  $err
    }
}