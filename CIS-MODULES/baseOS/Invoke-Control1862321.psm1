<#
.SYNOPSIS
    CIS 18.6.23.2.1 - Ensure 'Allow Windows to automatically connect to suggested open hotspots,
    to networks shared by contacts, and to hotspots offering paid services' is set to 'Disabled'.

.DESCRIPTION
    Disables Wi-Fi Sense by setting:
        HKLM\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config
        AutoConnectAllowedOEM (REG_DWORD) = 0

    CIS-CAT OVAL check requires the value to EXIST and equal 0. A missing value fails the scan
    ("No matching system items were found"), so the key is created if absent.

    GP equivalent:
        Computer Configuration\Policies\Administrative Templates\Network\WLAN Service\
        WLAN Settings\Allow Windows to automatically connect to suggested open hotspots... = Disabled

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
#>

function Invoke-Control1862321 {
    param([bool]$Apply = $false)

    $controlId   = '18.6.23.2.1'
    $regPath     = 'HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'
    $valueName   = 'AutoConnectAllowedOEM'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: Disable Wi-Fi Sense auto-connect (open hotspots / contacts / paid services)"

    # --- Short-circuit: already compliant ---
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $valueName
        $kind    = (Get-Item -Path $regPath).GetValueKind($valueName)
    } catch {
        $current = $null
        $kind    = $null
    }

    if ($current -eq $targetValue -and $kind -eq 'DWord') {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($kind)" }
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
    Write-Log "User approved remediation for Control ID ${controlId}: Disable Wi-Fi Sense auto-connect"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if the value exists with the wrong type (e.g. REG_SZ) so it is recreated as DWORD
        if ($null -ne $kind -and $kind -ne 'DWord') {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type ($kind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
                         -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $targetValue -and $verifyKind -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $targetValue (REG_DWORD)"
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch ($valueName = $verify, $verifyKind)"
        }
        Write-Host $cmdOutput
        Write-Log  $cmdOutput

        Write-Host "Note: On domain-joined systems, a GPO configuring this setting will take precedence at next refresh."
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log  $err
    }
}