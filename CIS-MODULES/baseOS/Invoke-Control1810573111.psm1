<#
.SYNOPSIS
    CIS 18.10.57.3.11.1 - Ensure 'Do not delete temp folders upon exit' is set to 'Disabled'

.DESCRIPTION
    Configures Remote Desktop Services to delete per-session temporary folders at logoff.
    Setting the policy to Disabled corresponds to:
        HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services
        DeleteTempDirsOnExit = 1 (REG_DWORD)

    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Remote Desktop Services\Remote Desktop Session Host\Temporary Folders\
             Do not delete temp folders upon exit

    Impact: None - this is the default behavior.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Control: 18.10.57.3.11.1 (L1)
#>

function Invoke-Control18105731111 {
    param([bool]$Apply = $false)

    $controlId    = '18.10.57.3.11.1'
    $controlTitle = "Ensure 'Do not delete temp folders upon exit' is set to 'Disabled'"
    $regPath      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $valueName    = 'DeleteTempDirsOnExit'
    $desiredValue = 1

    Write-Host "`nControl ID ${controlId}: $controlTitle"

    # --- Short-circuit if already compliant ---
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    } catch {
        $current = $null
        $currentKind = $null
    }

    if ($current -eq $desiredValue -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current value: $valueName = $currentDisplay"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $controlTitle"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if the value exists with the wrong type (e.g. REG_SZ), so it is recreated as DWORD
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredValue -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desiredValue -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $desiredValue (REG_DWORD). RDS temp folders will be deleted at logoff."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch ($valueName = $verify, $verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: NOTE - Host is domain-joined; a conflicting GPO will override this local setting at next refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}