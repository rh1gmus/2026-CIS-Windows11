<#
.SYNOPSIS
    CIS 5.35 - Ensure 'Windows Media Player Network Sharing Service (WMPNetworkSvc)'
    is set to 'Disabled' or 'Not Installed'.

.DESCRIPTION
    Compliant when either:
      - HKLM:\SYSTEM\CurrentControlSet\Services\WMPNetworkSvc does not exist (Not Installed), or
      - the 'Start' DWORD under that key equals 4 (Disabled).

    Short-circuits when already compliant. Otherwise stops the service (if running),
    sets the startup type to Disabled, falls back to a direct registry write if
    Set-Service does not take, and verifies the result the same way CIS-CAT does
    (registry 'Start' value, not the SCM view).

.NOTES
    Author: Rob Stark
    Control: 5.35 (CIS Windows 11 L1)
    GPO note: on domain-joined hosts, a System Services GPO may override this at the next refresh.
#>

function Invoke-Control535 {
    param([bool]$Apply = $false)

    $controlId   = '5.35'
    $serviceName = 'WMPNetworkSvc'
    $regPath     = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"

    Write-Host "`nControl ID ${controlId}: Windows Media Player Network Sharing Service (WMPNetworkSvc) - Disabled or Not Installed"

    # --- Admin check ---------------------------------------------------------
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
               ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        $msg = "FAIL Control ID ${controlId}: must be run elevated. No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # --- Current state (mirrors the OVAL checks) -----------------------------
    if (-not (Test-Path $regPath)) {
        $msg = "PASS Control ID ${controlId}: $serviceName is not installed. No action required."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentStart = (Get-ItemProperty -Path $regPath -Name Start -ErrorAction SilentlyContinue).Start
    if ($currentStart -eq 4) {
        $msg = "PASS Control ID ${controlId}: $serviceName Start is already 4 (Disabled). No action required."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current Start value: $currentStart (expected 4)"
    Write-Log  "Control ID ${controlId}: non-compliant - $serviceName Start=$currentStart"

    # --- Confirmation --------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: disable $serviceName"

    # --- Remediation ---------------------------------------------------------
    try {
        $svc = Get-Service -Name $serviceName -ErrorAction Stop

        if ($svc.Status -ne 'Stopped') {
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: stopped $serviceName (was $($svc.Status))"
        }

        try {
            Set-Service -Name $serviceName -StartupType Disabled -ErrorAction Stop
        } catch {
            Write-Log "Control ID ${controlId}: Set-Service failed ($_); falling back to registry write"
        }

        # Fallback / belt-and-braces: CIS-CAT reads the registry value directly
        $afterSet = (Get-ItemProperty -Path $regPath -Name Start -ErrorAction SilentlyContinue).Start
        if ($afterSet -ne 4) {
            Set-ItemProperty -Path $regPath -Name Start -Value 4 -Type DWord -ErrorAction Stop
        }

        # --- Verification ----------------------------------------------------
        $verify = (Get-ItemProperty -Path $regPath -Name Start -ErrorAction Stop).Start
        if ($verify -eq 4) {
            $msg = "PASS Control ID ${controlId}: $serviceName set to Disabled (Start=4)"
            Write-Host $msg -ForegroundColor Green
        } else {
            $msg = "FAIL Control ID ${controlId}: $serviceName Start is $verify after remediation (expected 4)"
            Write-Host $msg -ForegroundColor Red
        }
        Write-Log $msg
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}