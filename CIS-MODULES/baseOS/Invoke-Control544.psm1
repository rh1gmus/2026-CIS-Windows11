<#
.SYNOPSIS
    CIS Control 5.44 - Ensure 'Xbox Live Networking Service (XboxNetApiSvc)' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\XboxNetApiSvc\Start to 4 (Disabled) and stops the
    service if it is currently running. The CIS-CAT OVAL check reads the registry value directly,
    so the registry is the authoritative write target; Stop-Service is best-effort cleanup only.

    Short-circuits with a PASS if Start is already 4.

.PARAMETER Apply
    When $true, applies the remediation without prompting. When $false, prompts for confirmation.

.NOTES
    Author: Rob Stark
    Date: 2026-09-17
    Control: 5.44 (CIS Level 1)
    Registry: HKLM\SYSTEM\CurrentControlSet\Services\XboxNetApiSvc -> Start (REG_DWORD) = 4
#>

function Invoke-Control544 {
    [CmdletBinding()]
    param([bool]$Apply = $false)

    $ControlId   = '5.44'
    $ControlDesc = "Ensure 'Xbox Live Networking Service (XboxNetApiSvc)' is set to 'Disabled'"
    $ServiceName = 'XboxNetApiSvc'
    $RegPath     = 'HKLM:\SYSTEM\CurrentControlSet\Services\XboxNetApiSvc'
    $RegName     = 'Start'
    $Desired     = 4   # 2 = Automatic, 3 = Manual, 4 = Disabled

    Write-Host "`nControl ID ${ControlId}: $ControlDesc"

    # --- Elevation check -------------------------------------------------------
    $isAdmin = ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $isAdmin) {
        $msg = "FAIL Control ID ${ControlId}: administrative privileges are required to write $RegPath"
        Write-Host $msg
        Write-Log $msg
        return
    }

    # --- Current state ---------------------------------------------------------
    $keyExists = Test-Path -Path $RegPath
    $current   = $null

    if ($keyExists) {
        $current = (Get-ItemProperty -Path $RegPath -Name $RegName -ErrorAction SilentlyContinue).$RegName
    }

    if (-not $keyExists) {
        Write-Host "Service key not present (Xbox Live Networking Service is not installed on this host)."
        Write-Log "Control ID ${ControlId}: $RegPath does not exist; service not installed."
    }
    else {
        Write-Host "Current '$RegName' value: $(if ($null -ne $current) { $current } else { '<not set>' })"
    }

    # --- Short-circuit if already compliant ------------------------------------
    if ($current -eq $Desired) {
        $msg = "PASS Control ID ${ControlId}: $ServiceName is already set to Disabled (Start=$Desired). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    # Nothing to remediate if the service does not exist on this host. Creating an
    # orphan service key would not produce a real disabled service, so leave it alone
    # and surface it for manual review against the scan results.
    if (-not $keyExists) {
        $msg = "SKIP Control ID ${ControlId}: $ServiceName is not installed; no registry key to remediate."
        Write-Host $msg
        Write-Log $msg
        return
    }

    # --- Confirmation ----------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $ControlId"
            return
        }
    }

    Write-Log "User approved remediation for Control ID ${ControlId}: $ControlDesc"

    # --- Apply -----------------------------------------------------------------
    try {
        Set-ItemProperty -Path $RegPath -Name $RegName -Value $Desired -Type DWord -Force -ErrorAction Stop

        $cmdOutput = "Set $ServiceName Start to $Desired (Disabled)"
        Write-Host $cmdOutput
        Write-Log $cmdOutput

        # Best effort: stop the service so the change takes effect without a reboot.
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            try {
                Stop-Service -Name $ServiceName -Force -ErrorAction Stop
                Write-Host "Stopped running service $ServiceName"
                Write-Log "Stopped running service $ServiceName for Control ID $ControlId"
            }
            catch {
                $warn = "WARN Control ID ${ControlId}: registry set, but could not stop $ServiceName - $($_.Exception.Message). A reboot will complete the change."
                Write-Host $warn
                Write-Log $warn
            }
        }

        # --- Verification ------------------------------------------------------
        $verify = (Get-ItemProperty -Path $RegPath -Name $RegName -ErrorAction SilentlyContinue).$RegName
        if ($verify -eq $Desired) {
            $msg = "VERIFIED Control ID ${ControlId}: $RegName = $verify (Disabled)"
            Write-Host $msg
            Write-Log $msg
        }
        else {
            $msg = "FAIL Control ID ${ControlId}: post-apply verification returned '$verify', expected '$Desired'"
            Write-Host $msg
            Write-Log $msg
        }

        # GPO awareness: this setting is also delivered via
        # Computer Configuration\Policies\Windows Settings\Security Settings\System Services.
        # On a domain-joined host a conflicting GPO will overwrite this at the next policy refresh.
        Write-Log "Control ID ${ControlId}: note - a conflicting System Services GPO will override this local change at the next Group Policy refresh."
    }
    catch {
        Write-Log "ERROR applying remediation for Control ID ${ControlId}: $_"
        Write-Host "ERROR applying remediation for Control ID ${ControlId}: $_"
    }
}