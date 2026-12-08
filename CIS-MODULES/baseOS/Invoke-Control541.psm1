<#
.SYNOPSIS
    CIS 5.41 - Ensure 'Xbox Accessory Management Service (XboxGipSvc)' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\XboxGipSvc\Start = 4 (REG_DWORD) and stops
    the service if it is running. CIS-CAT OVAL check requires the value to exist and equal 4.

    Impact: Connected Xbox accessories may not function.

.NOTES
    Author: Rob Stark
    Control: 5.41 (CIS Windows 11 L1)
    Function/file name uses dot-free notation per framework convention.
#>

function Invoke-Control541 {
    param([bool]$Apply = $false)

    $controlId   = '5.41'
    $serviceName = 'XboxGipSvc'
    $regPath     = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    $valueName   = 'Start'
    $desired     = 4   # 4 = Disabled

    Write-Host "`nControl ID ${controlId}: Ensure 'Xbox Accessory Management Service ($serviceName)' is set to 'Disabled'"

    # --- Pre-check: service must exist for the OVAL check to pass at all ---
    if (-not (Test-Path $regPath)) {
        $msg = "Control ID ${controlId}: Service key '$regPath' not found. Service is not installed on this host; " +
               "CIS-CAT existence check will not pass and no remediation is possible. Skipping."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log "WARN $msg"
        return
    }

    # --- Short-circuit if already compliant ---
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current $valueName value: $(if ($null -eq $current) { '<not set>' } else { $current }) (desired: $desired)"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Disable $serviceName"

    try {
        # Stop the service first if running (non-fatal if it refuses)
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            try {
                Stop-Service -Name $serviceName -Force -ErrorAction Stop
                Write-Log "Control ID ${controlId}: Stopped $serviceName"
            } catch {
                Write-Log "WARN Control ID ${controlId}: Could not stop $serviceName (will be disabled at next boot): $_"
            }
        }

        # Write the value directly as REG_DWORD - this is exactly what the OVAL check evaluates
        Set-ItemProperty -Path $regPath -Name $valueName -Value $desired -Type DWord -ErrorAction Stop

        # --- Post-apply verification ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ($verify -eq $desired) {
            $cmdOutput = "Control ID ${controlId}: Set $serviceName $valueName to $desired (Disabled). Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $cmdOutput = "FAIL Control ID ${controlId}: Verification mismatch - $valueName is '$verify', expected $desired."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log $cmdOutput
        }

        Write-Host "Note: On domain-joined / Intune-managed hosts, a GPO or CSP System Services setting may override this at next refresh." -ForegroundColor DarkYellow
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}