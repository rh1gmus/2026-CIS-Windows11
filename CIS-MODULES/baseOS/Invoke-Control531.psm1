<#
.SYNOPSIS
    CIS Control 5.31 - Ensure 'UPnP Device Host (upnphost)' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM:\SYSTEM\CurrentControlSet\Services\upnphost\Start to 4 (REG_DWORD, Disabled)
    and stops the service if it is running. CIS-CAT OVAL check evaluates the Start value only.

    Impact: Any hosted UPnP devices stop functioning; no additional hosted devices can be added.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GPO path: Computer Configuration\Policies\Windows Settings\Security Settings\System Services\UPnP Device Host
    On domain-joined hosts, a System Services GPO can override this at the next policy refresh.
#>

function Invoke-Control531 {
    param([bool]$Apply = $false)

    $controlId   = '5.31'
    $serviceName = 'upnphost'
    $regPath     = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    $valueName   = 'Start'
    $desired     = 4

    Write-Host "`nControl ID ${controlId}: Ensure 'UPnP Device Host ($serviceName)' is set to 'Disabled'"

    # Service not installed = nothing to remediate (OVAL requires the value to exist, so flag it)
    if (-not (Test-Path $regPath)) {
        $msg = "Control ID ${controlId}: Service key '$regPath' not found. Service not installed - no action taken (scanner may still report fail/not applicable)."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    # Short-circuit if already compliant
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    $svc     = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($current -eq $desired -and ($null -eq $svc -or $svc.Status -eq 'Stopped')) {
        $msg = "Control ID ${controlId}: Already compliant (Start=$current, Status=$($svc.Status)). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current state: Start=$current, Status=$($svc.Status)"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Disable UPnP Device Host (current Start=$current)"

    try {
        # Stop first so the service isn't left running after being disabled
        if ($svc -and $svc.Status -ne 'Stopped') {
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Stopped service '$serviceName'"
        }

        # Write directly to the registry as REG_DWORD - this is what the OVAL check evaluates
        Set-ItemProperty -Path $regPath -Name $valueName -Value $desired -Type DWord -ErrorAction Stop

        # Post-apply verification
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyType = (Get-Item -Path $regPath).GetValueKind($valueName)
        $verifySvc  = (Get-Service -Name $serviceName -ErrorAction SilentlyContinue).Status

        if ($verify -eq $desired -and $verifyType -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: PASS - Start=$verify ($verifyType), Status=$verifySvc"
            Write-Host $cmdOutput -ForegroundColor Green
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification mismatch. Start=$verify ($verifyType), expected $desired (DWord)"
            Write-Host $cmdOutput -ForegroundColor Red
        }
        Write-Log $cmdOutput
    }
    catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log $err
    }
}