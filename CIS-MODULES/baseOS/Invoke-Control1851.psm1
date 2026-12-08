<#
.SYNOPSIS
    CIS 18.5.1 - Ensure 'MSS: (AutoAdminLogon) Enable Automatic Logon' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoAdminLogon = "0" (REG_SZ)
    and ensures the plaintext 'DefaultPassword' value does not exist.
    GP path: Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\
             MSS: (AutoAdminLogon) Enable Automatic Logon
    The scan failed with CONVERT_ERROR_DWORD_TO_STRING: AutoAdminLogon exists as a REG_DWORD,
    but Windows and the CIS audit expect a REG_SZ. This module replaces it with a REG_SZ "0"
    (type is part of the compliance check, not only the data).
    Short-circuits if already compliant. Verifies the values after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: None - this is the default behavior. Any configured automatic logon will stop working.
#>

function Invoke-Control1851 {
    param([bool]$Apply = $false)

    $controlId   = '18.5.1'
    $title       = "Ensure 'MSS: (AutoAdminLogon) Enable Automatic Logon' is set to 'Disabled'"
    $regPath     = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $valueName   = 'AutoAdminLogon'
    $targetValue = '0'
    $pwdName     = 'DefaultPassword'

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    $current    = $null
    $kind       = $null
    $pwdPresent = $false
    try {
        $item = Get-Item -Path $regPath -ErrorAction Stop
        if ($item.GetValueNames() -contains $valueName) {
            $current = $item.GetValue($valueName)
            $kind    = $item.GetValueKind($valueName)
        }
        $pwdPresent = ($item.GetValueNames() -contains $pwdName)
    } catch {
        $current = $null
    }

    if ("$current" -eq $targetValue -and $kind -eq 'String' -and -not $pwdPresent) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = '$current' REG_SZ, $pwdName absent). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "'$current' ($kind)" }
    Write-Host "Current: $valueName = $currentDisplay; $pwdName present = $pwdPresent | Target: $valueName = '$targetValue' (String); $pwdName absent"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $currentDisplay; $pwdName present = $pwdPresent"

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

        # Remove a wrong-typed value first so it is recreated as REG_SZ
        if ($null -ne $kind -and $kind -ne 'String') {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type $kind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        if ($pwdPresent) {
            Remove-ItemProperty -Path $regPath -Name $pwdName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed plaintext $pwdName value"
        }

        # --- Verify ---
        $item        = Get-Item -Path $regPath -ErrorAction Stop
        $verified    = $item.GetValue($valueName)
        $verKind     = $item.GetValueKind($valueName)
        $pwdStill    = ($item.GetValueNames() -contains $pwdName)

        if ("$verified" -eq $targetValue -and $verKind -eq 'String' -and -not $pwdStill) {
            $msg = "Control ID ${controlId}: Set $valueName = '$verified' (REG_SZ); $pwdName absent. PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: Verification FAILED. $valueName = '$verified' ($verKind); $pwdName present = $pwdStill"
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
