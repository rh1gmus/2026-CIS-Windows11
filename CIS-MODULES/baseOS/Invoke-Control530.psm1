<#
.SYNOPSIS
    CIS 5.30 - Ensure 'SSDP Discovery (SSDPSRV)' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\SSDPSRV\Start = 4 (REG_DWORD) and stops
    the service if it is running. Stopping SSDPSRV also stops its dependent, UPnP Device
    Host (upnphost). Short-circuits if the service is already disabled.

    GPO path: Computer Configuration\Policies\Windows Settings\Security Settings\
              System Services\SSDP Discovery
    On domain-joined hosts, a GPO System Services setting will override this at the next refresh.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    CIS-CAT: OVAL check expects Start = 4, type reg_dword
#>

function Invoke-Control530 {
    param([bool]$Apply = $false)

    $controlId   = '5.30'
    $serviceName = 'SSDPSRV'
    $regPath     = 'HKLM:\SYSTEM\CurrentControlSet\Services\SSDPSRV'
    $expected    = 4

    Write-Host "`nControl ID ${controlId}: Ensure 'SSDP Discovery (SSDPSRV)' is set to 'Disabled'"

    # --- Pre-check ---------------------------------------------------------
    if (-not (Test-Path $regPath)) {
        $msg = "Control ID ${controlId}: $serviceName service not present on this host - nothing to remediate (scanner will evaluate as N/A or pass)"
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $current = (Get-ItemProperty -Path $regPath -Name Start -ErrorAction SilentlyContinue).Start
    $svc     = Get-Service -Name $serviceName -ErrorAction SilentlyContinue

    if ($current -eq $expected -and ($null -eq $svc -or $svc.Status -eq 'Stopped')) {
        $msg = "Control ID ${controlId}: already compliant (Start=$current, Status=$($svc.Status)) - skipping"
        Write-Host $msg
        Write-Log  $msg
        return
    }

    Write-Host "Current state: Start=$current, Status=$($svc.Status). Target: Start=$expected (Disabled), Stopped"
    Write-Host "Impact: SSDP/UPnP devices will not be discovered; UPnP Device Host (upnphost) will also stop."

    # --- Confirmation ------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: SSDP Discovery (SSDPSRV) -> Disabled"

    # --- Apply -------------------------------------------------------------
    try {
        # Update SCM config first so the change is live without a reboot
        Set-Service -Name $serviceName -StartupType Disabled -ErrorAction Stop

        # Belt and braces: guarantee the exact value/type the OVAL check reads
        $after = Get-ItemProperty -Path $regPath -Name Start -ErrorAction SilentlyContinue
        if ($after.Start -ne $expected) {
            Set-ItemProperty -Path $regPath -Name Start -Value $expected -Type DWord -Force -ErrorAction Stop
        }

        # Stop the service (and dependents such as upnphost) if running
        $svc = Get-Service -Name $serviceName -ErrorAction Stop
        if ($svc.Status -ne 'Stopped') {
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: stopped $serviceName (and any dependent services)"
        }

        # --- Verify --------------------------------------------------------
        $verifyItem = Get-Item -Path $regPath
        $verifyVal  = $verifyItem.GetValue('Start')
        $verifyKind = $verifyItem.GetValueKind('Start')
        $verifySvc  = (Get-Service -Name $serviceName).Status

        if ($verifyVal -eq $expected -and $verifyKind -eq 'DWord') {
            $cmdOutput = "Set SSDP Discovery (SSDPSRV) to Disabled (Start=$verifyVal, $verifyKind, Status=$verifySvc)"
            Write-Host $cmdOutput
            Write-Log  "Control ID ${controlId}: PASS - $cmdOutput"
        }
        else {
            $cmdOutput = "Verification failed - Start=$verifyVal, Type=$verifyKind, Status=$verifySvc"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  "Control ID ${controlId}: FAIL - $cmdOutput"
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}