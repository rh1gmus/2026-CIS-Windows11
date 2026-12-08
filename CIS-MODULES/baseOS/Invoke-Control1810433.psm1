<#
.SYNOPSIS
    CIS 18.10.43.3 - Ensure 'Allow data persistence for Microsoft Defender Application Guard' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM:\SOFTWARE\Policies\Microsoft\AppHVSI\AllowPersistence = 0 (REG_DWORD).
    Equivalent GPO path:
      Computer Configuration\Policies\Administrative Templates\Windows Components\
      Microsoft Defender Application Guard\Allow data persistence for Microsoft Defender Application Guard

    Disabled is also the Windows default; this module makes the policy explicit so CIS-CAT
    (which checks for the registry value, not the effective default) reports a pass.

    Short-circuits if the value is already compliant. Verifies the value after writing.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1 (Windows 11 only - moved from NG profile)
    Domain-joined hosts: a conflicting GPO will overwrite this at the next Group Policy refresh.
#>

function Invoke-Control1810433 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.43.3'
    $title       = "Allow data persistence for Microsoft Defender Application Guard = Disabled"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\AppHVSI'
    $valueName   = 'AllowPersistence'
    $desired     = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Pre-check / short-circuit ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int]$current -eq $desired) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $current). No change made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentText = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentText (desired: $desired)"
    Write-Log  "Control ID ${controlId}: current $valueName = $currentText"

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

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        if ([int]$verify -eq $desired) {
            $cmdOutput = "Control ID ${controlId}: PASS - set $valueName = $verify (REG_DWORD)"
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification read $valueName = $verify, expected $desired"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        if ((Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: host is domain-joined - a conflicting GPO may revert this at next gpupdate."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}