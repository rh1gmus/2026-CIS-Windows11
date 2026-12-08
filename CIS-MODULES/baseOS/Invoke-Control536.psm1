<#
.SYNOPSIS
    CIS 5.36 - Ensure 'Windows Mobile Hotspot Service (icssvc)' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\icssvc\Start to 4 (REG_DWORD, Disabled)
    and stops the service if it is running. This is the exact value the CIS-CAT OVAL
    check evaluates.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Impact: Windows Mobile Hotspot feature will be unavailable.
    GPO: On domain-joined hosts, a GPO under
         Computer Configuration\Policies\Windows Settings\Security Settings\System Services
         can override this local setting at the next policy refresh.
#>

function Invoke-Control536 {
    param([bool]$Apply = $false)

    $controlId   = '5.36'
    $serviceName = 'icssvc'
    $regPath     = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    $valueName   = 'Start'
    $desired     = 4   # 2=Automatic, 3=Manual, 4=Disabled

    Write-Host "`nControl ID ${controlId}: Ensure 'Windows Mobile Hotspot Service (icssvc)' is set to 'Disabled'"

    # Service not installed on this host (e.g. stripped image) - nothing to remediate
    if (-not (Test-Path $regPath)) {
        $msg = "Control ID ${controlId}: Service '$serviceName' not present on this host. Skipping (N/A)."
        Write-Host $msg
        Write-Log $msg
        return
    }

    # Short-circuit if already compliant
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant (Start=$current). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current Start value: $current (desired: $desired)"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Windows Mobile Hotspot Service (icssvc) -> Disabled"

    try {
        # Stop the service first; a failure here should not block the startup-type change
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            try {
                Stop-Service -Name $serviceName -Force -ErrorAction Stop
                Write-Log "Control ID ${controlId}: Stopped service '$serviceName'"
            } catch {
                $warn = "Control ID ${controlId}: WARNING could not stop '$serviceName' (will be disabled after reboot): $_"
                Write-Host $warn -ForegroundColor Yellow
                Write-Log $warn
            }
        }

        # Write the registry value directly - this is what the OVAL check reads
        Set-ItemProperty -Path $regPath -Name $valueName -Value $desired -Type DWord -ErrorAction Stop

        # Post-apply verification
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ($verify -eq $desired) {
            $cmdOutput = "Control ID ${controlId}: PASS - '$serviceName' Start set to $verify (Disabled). Previous value: $current"
            Write-Host $cmdOutput -ForegroundColor Green
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Start value is $verify after apply (expected $desired)"
            Write-Host $cmdOutput -ForegroundColor Red
        }
        Write-Log $cmdOutput
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log $err
    }
}