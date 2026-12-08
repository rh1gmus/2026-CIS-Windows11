<#
.SYNOPSIS
    CIS Control 18.10.18.6 - Ensure 'Enable App Installer ms-appinstaller protocol' is set to 'Disabled'

.DESCRIPTION
    Disables the ms-appinstaller URI protocol so users cannot install packages by clicking
    a link on a website. Equivalent GPO path:
      Computer Configuration\Policies\Administrative Templates\Windows Components\
      Desktop App Installer\Enable App Installer ms-appinstaller protocol = Disabled

    Registry:
      HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller
      EnableMSAppInstallerProtocol (REG_DWORD) = 0

.PARAMETER Apply
    If $true, applies without prompting. If $false, prompts for confirmation.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1 (L1)
    Impact:  ms-appinstaller links in browsers will no longer launch App Installer.
             Direct .msix/.appx installs and winget are not affected by this setting.
#>

function Invoke-Control1810186 {
    param([bool]$Apply = $false)

    $controlId    = '18.10.18.6'
    $regPath      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller'
    $valueName    = 'EnableMSAppInstallerProtocol'
    $desiredValue = 0

    Write-Host "`nControl ID ${controlId}: Ensure 'Enable App Installer ms-appinstaller protocol' is set to 'Disabled'"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    $currentDisplay = if ($null -eq $current) { '<not configured>' } else { $current }
    Write-Host "Current value of ${valueName}: $currentDisplay"
    Write-Log  "Control ID ${controlId}: current ${valueName} = $currentDisplay"

    if ($null -ne $current -and [int]$current -eq $desiredValue) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $desiredValue). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Disable ms-appinstaller protocol"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ([int]$verify -eq $desiredValue) {
            $cmdOutput = "Set $valueName to $desiredValue (Disabled). Verification PASSED."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  "Control ID ${controlId}: $cmdOutput"
        } else {
            $cmdOutput = "Verification FAILED: expected $desiredValue, found $verify."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  "Control ID ${controlId}: $cmdOutput"
        }

        Write-Host "Note: on domain-joined machines a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}