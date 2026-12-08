<#
.SYNOPSIS
    CIS 18.7.7 - Ensure 'Configure RPC over TCP port' is set to 'Enabled: 0'

.DESCRIPTION
    Sets HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC\RpcTcpPort = 0 (REG_DWORD),
    forcing the print spooler to use dynamic ports for RPC over TCP.
    GP path: Computer Configuration\Policies\Administrative Templates\Printers\Configure RPC over TCP port

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Impact:  Environments pinned to a static spooler RPC port may need firewall changes.
             The spooler reads this at startup; a Spooler restart or reboot is needed for
             the runtime change (the CIS-CAT check only evaluates the registry value).
#>

function Invoke-Control1877 {
    param([bool]$Apply = $false)

    $controlId  = '18.7.7'
    $title      = "Ensure 'Configure RPC over TCP port' is set to 'Enabled: 0'"
    $regPath    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC'
    $valueName  = 'RpcTcpPort'
    $desired    = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Short-circuit if already compliant ---
    $current = $null
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $valueName
    } catch { }

    if ($null -ne $current -and [int]$current -eq $desired) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentDisplay (desired: $desired)"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                  Select-Object -ExpandProperty $valueName
        $kind   = (Get-Item $regPath).GetValueKind($valueName)

        if ([int]$verify -eq $desired -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: PASS - set $valueName = $verify (REG_DWORD). Restart Spooler or reboot for runtime effect."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = $verify, type $kind)"
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            Write-Log "Control ID ${controlId}: host is domain-joined; a GPO may override this local setting at next refresh."
        }
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log  $msg
    }
}