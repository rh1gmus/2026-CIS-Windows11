<#
.SYNOPSIS
    CIS 18.10.18.4 - Ensure 'Enable App Installer Local Archive Malware Scan Override' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller\EnableLocalArchiveMalwareScanOverride
    to 0 (REG_DWORD), preventing users from overriding malware scans when installing archive files
    from a local manifest via winget command line arguments.

    GP equivalent:
      Computer Configuration\Policies\Administrative Templates\Windows Components\
      Desktop App Installer\Enable App Installer Local Archive Malware Scan Override = Disabled
    (DesktopAppInstaller.admx - Windows 11 24H2 Administrative Templates or newer)

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level:   L1
    Impact:  Users cannot override malware scans when installing archived packages.
#>

function Invoke-Control1810184 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.18.4'
    $title       = "Enable App Installer Local Archive Malware Scan Override = Disabled"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller'
    $valueName   = 'EnableLocalArchiveMalwareScanOverride'
    $desired     = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Short-circuit if already compliant ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int]$current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentDisplay (desired: $desired)"
    Write-Log  "Control ID ${controlId}: Non-compliant. $valueName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $title"
    } else {
        Write-Log "Auto-applying remediation for Control ID ${controlId}: $title"
    }

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        if ([int]$verify -eq $desired) {
            $cmdOutput = "Control ID ${controlId}: Set $valueName = $desired (REG_DWORD). Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification read back $verify, expected $desired"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: NOTE - domain-joined host; a GPO may override this value at next Group Policy refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}