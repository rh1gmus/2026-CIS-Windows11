<#
.SYNOPSIS
    CIS 2.3.9.1 - Ensure 'Microsoft network server: Amount of idle time required before
    suspending session' is set to '15 or fewer minute(s)'.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\AutoDisconnect
    (REG_DWORD) to 15. The CIS-CAT OVAL check requires the value to EXIST and be <= 15;
    a missing value fails even though the OS default is 15 ("No matching system items").

    Short-circuits if an existing value is already 0-15. A value of 0xFFFFFFFF (reads as -1
    in PowerShell) disables auto-disconnect and is treated as non-compliant.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    On domain-joined hosts, a GPO setting this policy will override the local value at the
    next Group Policy refresh.
#>

function Invoke-Control2391 {
    param([bool]$Apply = $false)

    $controlId  = '2.3.9.1'
    $regPath    = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $valueName  = 'AutoDisconnect'
    $target     = 15

    Write-Host "`nControl ID ${controlId}: Microsoft network server - idle time before suspending session (<= $target min)"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int64]$current -ge 0 -and [int64]$current -le $target) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $current). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentText = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current $valueName value: $currentText"
    Write-Log  "Control ID ${controlId}: current $valueName = $currentText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: set $valueName to $target"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -Path $regPath -Name $valueName -Value $target -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        if ([int64]$verify -eq $target) {
            $msg = "Control ID ${controlId}: set $valueName to $target minutes (verified)."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification read back '$verify', expected $target."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}