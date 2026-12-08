<#
.SYNOPSIS
    CIS 18.10.18.2 - Ensure 'Enable App Installer Experimental Features' is set to 'Disabled'

.DESCRIPTION
    Sets the Desktop App Installer (winget) policy that blocks users from enabling
    experimental features.

    GP path : Computer Configuration\Policies\Administrative Templates\Windows Components\
              Desktop App Installer\Enable App Installer Experimental Features
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller
              EnableExperimentalFeatures (REG_DWORD) = 0

    Short-circuits if the value is already compliant. Verifies after applying.

.NOTES
    Author : Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
    On domain-joined machines a conflicting GPO will overwrite this at the next refresh.
#>

function Invoke-Control1810182 {
    param([bool]$Apply = $false)

    $controlId    = '18.10.18.2'
    $title        = "Ensure 'Enable App Installer Experimental Features' is set to 'Disabled'"
    $regPath      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller'
    $valueName    = 'EnableExperimentalFeatures'
    $desiredValue = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        # Key or value not present - treated as non-compliant
    }

    if ($null -ne $current -and [int]$current -eq $desiredValue) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $current). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current: $valueName = $currentDisplay | Desired: $desiredValue"
    Write-Log  "Control ID ${controlId}: current $valueName = $currentDisplay, desired = $desiredValue"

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
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ([int]$verify -eq $desiredValue) {
            $cmdOutput = "Control ID ${controlId}: PASS - set $valueName to $desiredValue (Disabled)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification read $valueName = $verify, expected $desiredValue"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}