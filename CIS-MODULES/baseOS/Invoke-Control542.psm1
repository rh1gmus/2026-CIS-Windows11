function Invoke-Control542 {
<#
.SYNOPSIS
    CIS 5.42 (L1) - Ensure 'Xbox Live Auth Manager (XblAuthManager)' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\XblAuthManager\Start to 4 (Disabled),
    stops the service if it is currently running, and verifies the resulting registry
    value. Short-circuits with a PASS if the host is already compliant.

    OVAL check: HKLM\SYSTEM\CurrentControlSet\Services\XblAuthManager -> Start (REG_DWORD) = 4

.PARAMETER Apply
    When $true, applies without prompting. Supplied by Invoke-Controls.ps1 via -ApplyAll.

.NOTES
    Author: Rob Stark
    Control: 5.42 (L1)
    Related service controls usually flagged in the same scan:
      5.43 XblGameSave, 5.44 XboxGipSvc, 5.45 XboxNetApiSvc
    Impact: Xbox Live connections fail; Store/Game Bar sign-in and any app that
    depends on Xbox Live auth will fail. Not a concern in managed enterprise builds.
#>
    param([bool]$Apply = $false)

    $controlId    = '5.42'
    $serviceName  = 'XblAuthManager'
    $regPath      = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    $desiredStart = 4    # 2 = Automatic, 3 = Manual, 4 = Disabled

    Write-Host "`nControl ID ${controlId}: Status of the Xbox Live Auth Manager ($serviceName) service"

    # --- Pre-check: does the service key exist on this host? ---------------
    if (-not (Test-Path -Path $regPath)) {
        $msg = "Control ID ${controlId}: service key not found ($regPath). $serviceName is not installed - no action taken."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentStart = $null
    try {
        $currentStart = [int](Get-ItemProperty -Path $regPath -Name 'Start' -ErrorAction Stop).Start
    } catch {
        Write-Log "Control ID ${controlId}: unable to read current Start value: $_"
    }

    # --- Short-circuit if already compliant --------------------------------
    if ($currentStart -eq $desiredStart) {
        $msg = "Control ID ${controlId}: PASS - $serviceName Start is already 4 (Disabled). Skipping."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    Write-Host "Current Start value: $currentStart (target: 4 = Disabled)"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }

    Write-Log "User approved remediation for Control ID ${controlId}: Xbox Live Auth Manager set to Disabled"

    try {
        # Stop the service first so the change takes effect without a reboot.
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            try {
                Stop-Service -Name $serviceName -Force -ErrorAction Stop
                Write-Log "Control ID ${controlId}: stopped running service $serviceName"
            } catch {
                Write-Log "Control ID ${controlId}: WARNING - could not stop ${serviceName}: $($_.Exception.Message). Disable will take effect at next boot."
            }
        }

        # Primary path: write the registry value the OVAL check evaluates.
        $regWriteOk = $true
        try {
            Set-ItemProperty -Path $regPath -Name 'Start' -Value $desiredStart -Type DWord -ErrorAction Stop
        } catch {
            $regWriteOk = $false
            Write-Log "Control ID ${controlId}: direct registry write failed: $($_.Exception.Message). Falling back to sc.exe."
        }

        # Fallback: service control manager (handles keys with restrictive ACLs).
        if (-not $regWriteOk) {
            $scOutput = sc.exe config $serviceName start= disabled 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "sc.exe config $serviceName start= disabled failed with exit code ${LASTEXITCODE}: $scOutput"
            }
            Write-Log "Control ID ${controlId}: sc.exe fallback reported success"
        }

        # --- Post-apply verification ---------------------------------------
        $verify = [int](Get-ItemProperty -Path $regPath -Name 'Start' -ErrorAction Stop).Start
        if ($verify -eq $desiredStart) {
            $cmdOutput = "Set $serviceName (Xbox Live Auth Manager) startup type to Disabled (Start = 4)"
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "FAIL - Control ID ${controlId}: verification failed. Start = $verify, expected $desiredStart"
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}