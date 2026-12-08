<#
.SYNOPSIS
    CIS 2.3.11.12 - Ensure 'Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers' is set to 'Audit all' or higher.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\RestrictSendingNTLMTraffic = 1 (REG_DWORD, Audit all).
    Values: 0 = Allow all, 1 = Audit all, 2 = Deny all. Both 1 and 2 are compliant.
    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\
             Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers
    Short-circuits if already compliant (1 or 2). Applies 'Audit all' (1) instead of 'Deny all' (2)
    so applications that still need NTLM keep working. Verifies the value after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Outgoing NTLM authentication traffic is logged to
            Applications and Services Logs\Microsoft\Windows\NTLM\Operational. No traffic is blocked.
#>

function Invoke-Control231112 {
    param([bool]$Apply = $false)

    $controlId       = '2.3.11.12'
    $title           = "Ensure 'Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers' is set to 'Audit all' or higher"
    $regPath         = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
    $valueName       = 'RestrictSendingNTLMTraffic'
    $targetValue     = 1
    $compliantValues = @(1, 2)

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and $compliantValues -contains $current) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current: $valueName = $currentDisplay | Target: $targetValue (Audit all; 2 = Deny all also compliant)"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $title"
    } else {
        Write-Log "Auto-applying remediation for Control ID ${controlId} (-Apply)"
    }

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if ($compliantValues -contains $verified -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: Set $valueName = $verified (REG_DWORD). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: Verification FAILED. $valueName = $verified ($kind)"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}
