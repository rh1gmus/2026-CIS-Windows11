function Invoke-Control543 {
<#
.SYNOPSIS
    CIS Control 5.43 - Ensure 'Xbox Live Game Save (XblGameSave)' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\XblGameSave\Start to 4 (Disabled), which is the
    value the CIS-CAT OVAL check evaluates. Stops the service (and any dependents) first so the
    disabled state takes effect without a reboot.

    Short-circuits when the service is already compliant, and when the service key is absent
    (service not installed / removed by image), which the OVAL check treats as not-applicable.

.PARAMETER Apply
    When $true, applies the remediation without an interactive confirmation prompt.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
#>
    param([bool]$Apply = $false)

    $controlId   = '5.43'
    $serviceName = 'XblGameSave'
    $regPath     = 'HKLM:\SYSTEM\CurrentControlSet\Services\XblGameSave'
    $valueName   = 'Start'
    $desired     = 4   # 2 = Automatic, 3 = Manual, 4 = Disabled

    Write-Host "`nControl ID ${controlId}: Status of the Xbox Live Game Save (XblGameSave) service"

    try {
        # --- Not applicable: service not installed on this host ---
        if (-not (Test-Path -Path $regPath)) {
            $msg = "Control ID ${controlId}: PASS (not applicable) - service key '$regPath' does not exist"
            Write-Host $msg
            Write-Log $msg
            return
        }

        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName

        # --- Short-circuit: already compliant ---
        if ([int]$current -eq $desired) {
            $msg = "Control ID ${controlId}: PASS - '$valueName' is already $desired (Disabled). No change made."
            Write-Host $msg
            Write-Log $msg
            return
        }

        Write-Host "Current '$valueName' value is $current (expected $desired)."

        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne 'y') {
                Write-Log "User skipped remediation for Control ID ${controlId}"
                return
            }
        }

        Write-Log "User approved remediation for Control ID ${controlId}: Xbox Live Game Save (XblGameSave) set to Disabled"

        # --- Stop the service (and dependents) so Disabled takes effect without a reboot ---
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            try {
                Stop-Service -Name $serviceName -Force -ErrorAction Stop
                Write-Log "Stopped service '$serviceName' prior to disabling"
            } catch {
                # Non-fatal: the registry change still satisfies the benchmark after a reboot.
                Write-Log "WARNING Control ID ${controlId}: could not stop service '$serviceName': $_"
            }
        }

        # --- Apply: write Start = 4 (REG_DWORD) ---
        Set-ItemProperty -Path $regPath -Name $valueName -Value $desired -Type DWord -Force -ErrorAction Stop

        # --- Post-apply verification (read back, do not trust the write) ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ([int]$verify -eq $desired) {
            $cmdOutput = "Control ID ${controlId}: PASS - set '$valueName' to $desired (Disabled) for service '$serviceName'"
            Write-Host $cmdOutput
            Write-Log $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification read returned $verify, expected $desired"
            Write-Host $cmdOutput
            Write-Log $cmdOutput
        }
    } catch {
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}