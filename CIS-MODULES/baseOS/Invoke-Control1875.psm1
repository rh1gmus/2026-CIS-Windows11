<#
.SYNOPSIS
    CIS 18.7.5 - Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections'
    is set to 'Enabled: RPC over TCP'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC\RpcProtocols = 5 (REG_DWORD).
    This stops the print spooler from accepting incoming RPC over named pipes and forces RPC over TCP.

    Mirrors what the GPO writes when the policy is Enabled: if ForceKerberosAuthentication (the
    companion 'Authentication protocol' element, CIS 18.7.6) is absent, it is set to 0 (Negotiate).
    An existing value is left alone, since 1 (Kerberos) is also compliant.

.NOTES
    Author:  Rob Stark
    Control: 18.7.5 (Windows 11 L1)
    OVAL:    RpcProtocols must exist and equal 5
    Impact:  Clients printing to this machine over named pipes will stop working. Low risk on
             endpoints that do not share printers; review before applying to print servers.
             The spooler reads this at startup - takes effect after a spooler restart or reboot.
#>

function Invoke-Control1875 {
    param([bool]$Apply = $false)

    $controlId = '18.7.5'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC'
    $valueName = 'RpcProtocols'
    $desired   = 5

    Write-Host "`nControl ID ${controlId}: Configure RPC listener settings - Protocols for incoming RPC connections = RPC over TCP"

    # Short-circuit if already compliant
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }
    Write-Log "Control ID ${controlId}: Current $valueName = $(if ($null -eq $current) { '<not set>' } else { $current })"

    if (-not $Apply) {
        Write-Host "WARNING: Incoming print connections using named pipes will stop working after the spooler restarts." -ForegroundColor Yellow
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: RPC listener protocols = RPC over TCP"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Control ID ${controlId}: Created key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # Companion element the GPO writes alongside RpcProtocols (CIS 18.7.6) - only set if missing
        $kerb = Get-ItemProperty -Path $regPath -Name 'ForceKerberosAuthentication' -ErrorAction SilentlyContinue
        if ($null -eq $kerb) {
            New-ItemProperty -Path $regPath -Name 'ForceKerberosAuthentication' -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: ForceKerberosAuthentication was absent; set to 0 (Negotiate)"
        }

        # Verify
        $verify = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
        $type   = (Get-Item $regPath).GetValueKind($valueName)
        if ($verify.$valueName -eq $desired -and $type -eq 'DWord') {
            $msg = "Control ID ${controlId}: PASS - $valueName = $desired (REG_DWORD). Restart the Print Spooler or reboot for it to take effect."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification read $valueName = $($verify.$valueName) ($type)"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            Write-Log "Control ID ${controlId}: Domain-joined - a conflicting GPO may override this value at next refresh."
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}