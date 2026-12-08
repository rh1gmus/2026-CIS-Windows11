<#
.SYNOPSIS
    CIS 5.23 - Ensure 'Remote Procedure Call (RPC) Locator (RpcLocator)' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM:\SYSTEM\CurrentControlSet\Services\RpcLocator\Start to 4 (REG_DWORD),
    which is exactly what the CIS-CAT OVAL check evaluates. Stops the service first if
    it is running. RpcLocator is a legacy service with no function on Vista and later
    beyond compatibility with very old applications.

    Short-circuits (no write) when the value is already 4 as a REG_DWORD.

.NOTES
    Author:  Rob Stark
    Date:    2026-09-15
    Control: 5.23 (CIS L1) | GRID: MS-00000151
    GPO:     On domain-joined systems, a GPO "System Services" setting for this
             service will override local config at the next Group Policy refresh.
#>

function Invoke-Control523 {
    param([bool]$Apply = $false)

    $controlId   = '5.23'
    $serviceName = 'RpcLocator'
    $regPath     = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    $valueName   = 'Start'
    $desired     = 4   # 2=Automatic, 3=Manual, 4=Disabled

    Write-Host "`nControl ID ${controlId}: Ensure 'Remote Procedure Call (RPC) Locator (RpcLocator)' is set to 'Disabled'"

    # --- Elevation check -------------------------------------------------------
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
               ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        $msg = "FAIL Control ID ${controlId}: Not running elevated. Cannot modify service configuration."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # --- Pre-check -------------------------------------------------------------
    if (-not (Test-Path $regPath)) {
        $msg = "WARN Control ID ${controlId}: '$regPath' not found (service not installed). " +
               "Nothing to remediate. Note: the CIS-CAT check requires the value to exist and may still report FAIL."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    $current     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    $currentKind = $null
    try { $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName) } catch { }

    Write-Log "Control ID ${controlId}: Current $valueName = '$current' (type: '$currentKind')"

    if ($current -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "PASS Control ID ${controlId}: $serviceName already Disabled (Start=4). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: Start=$current ($currentKind)  ->  Desired: Start=$desired (DWord)"

    # --- Confirmation ----------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Disable $serviceName"

    # --- Apply -----------------------------------------------------------------
    try {
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Stopped running service $serviceName"
        }

        # New-ItemProperty -Force overwrites and guarantees REG_DWORD even if the
        # existing value was written with a different type.
        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
                         -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ------------------------------------------------------------
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $msg = "PASS Control ID ${controlId}: Set $serviceName Start=4 (Disabled). Verified."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            Write-Log "Control ID ${controlId}: Reminder - a domain GPO System Services setting can override this."
        }
        else {
            $msg = "FAIL Control ID ${controlId}: Verification mismatch. Start='$verify' (type '$verifyKind')."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    }
    catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}