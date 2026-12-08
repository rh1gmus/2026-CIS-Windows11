<#
.SYNOPSIS
    CIS 18.7.4 - Ensure 'Configure RPC connection settings: Use authentication for outgoing
    RPC connections' is set to 'Enabled: Default'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC\RpcAuthentication = 0 (REG_DWORD).
    GPO equivalent: Computer Configuration\Policies\Administrative Templates\Printers\
                    Configure RPC connection settings -> Enabled, "Default".

    OVAL check: RpcAuthentication must exist and equal 0.

    IMPACT: Print configurations still relying on the legacy named-pipes protocol to remote
    print spoolers may stop working. Validate printing against print servers after applying.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Control: 18.7.4 (L1)
#>

function Invoke-Control1874 {
    param([bool]$Apply = $false)

    $controlId    = '18.7.4'
    $controlTitle = "Configure RPC connection settings: Use authentication for outgoing RPC connections = 'Enabled: Default'"
    $regPath      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC'
    $valueName    = 'RpcAuthentication'
    $desiredValue = 0

    Write-Host "`nControl ID ${controlId}: $controlTitle"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int]$current -eq $desiredValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentText = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current ${valueName}: $currentText  ->  Desired: $desiredValue"
    Write-Host "WARNING: Printers using the legacy named-pipes RPC protocol to remote spoolers may stop working." -ForegroundColor Yellow

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $controlTitle (current=$currentText)"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        if ([int]$verify -eq $desiredValue) {
            $msg = "Control ID ${controlId}: Set $valueName = $verify (REG_DWORD). Verified."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification read back $verify, expected $desiredValue."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems a conflicting GPO will overwrite this at the next policy refresh."
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    } finally {
        # No temp files for registry-based controls; block retained for framework consistency.
    }
}