<#
.SYNOPSIS
    CIS 18.10.15.3 - Ensure 'Prevent the use of security questions for local accounts' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\System\NoLocalPasswordResetQuestions = 1 (REG_DWORD).
    GP equivalent: Computer Configuration\Policies\Administrative Templates\Windows Components\
    Credential User Interface\Prevent the use of security questions for local accounts = Enabled
    (CredUI.admx, Windows 10 1903+ templates).

    Impact: local accounts can no longer set up or use security questions for password reset.
    Domain accounts are unaffected.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level:   L1
#>

function Invoke-Control1810153 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.15.3'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
    $valueName   = 'NoLocalPasswordResetQuestions'
    $desiredData = 1

    Write-Host "`nControl ID ${controlId}: Prevent the use of security questions for local accounts (Enabled)"

    # --- Short-circuit if already compliant ---
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $valueName
    } catch {
        $current = $null
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    }

    if ($current -eq $desiredData -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $current, REG_DWORD). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current value: $currentDisplay  |  Desired: $desiredData (REG_DWORD)"
    Write-Log  "Control ID ${controlId}: current $valueName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Prevent the use of security questions for local accounts"

    # --- Apply ---
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        # Remove first if the value exists with the wrong type, so it is recreated as REG_DWORD
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: removed $valueName (wrong type: $currentKind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredData `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desiredData -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $desiredData (REG_DWORD)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = $verify, $verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: host is domain-joined - a GPO may override this local setting at next refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    } finally {
        # No temp files used by this control
    }
}