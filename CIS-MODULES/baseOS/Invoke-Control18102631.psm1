<#
.SYNOPSIS
    CIS 18.10.26.3.1 - Ensure 'Setup: Control Event Log behavior when the log file reaches its
    maximum size' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup\Retention = "0" (REG_SZ).
    "Disabled" in the GPO UI writes the string "0" (overwrite old events as needed).
    The value must be REG_SZ to satisfy the CIS-CAT OVAL check; an existing value of any
    other type is removed and recreated.

    Impact: None - this is the Windows default behavior.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    GPO: Computer Configuration\Policies\Administrative Templates\Windows Components\
         Event Log Service\Setup\Control Event Log behavior when the log file reaches its maximum size
#>

function Invoke-Control18102631 {
    param([bool]$Apply = $false)

    $controlId = "18.10.26.3.1"
    $regPath   = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup"
    $valueName = "Retention"
    $desired   = "0"

    Write-Host "`nControl ID ${controlId}: Setup: Control Event Log behavior when the log file reaches its maximum size (Disabled)"

    # --- Pre-check: short-circuit if already compliant ---
    try {
        $key = Get-Item -Path $regPath -ErrorAction SilentlyContinue
        if ($key) {
            $current = $key.GetValue($valueName, $null)
            $kind    = if ($null -ne $current) { $key.GetValueKind($valueName) } else { $null }
            if ($current -eq $desired -and $kind -eq [Microsoft.Win32.RegistryValueKind]::String) {
                $msg = "Control ID ${controlId}: Already compliant ($valueName = '$current', REG_SZ). No change made."
                Write-Host $msg
                Write-Log $msg
                return
            }
            Write-Log "Control ID ${controlId}: Current state: $valueName = '$current' (Type: $kind)"
        } else {
            Write-Log "Control ID ${controlId}: Policy key not present (not configured)."
        }
    } catch {
        Write-Log "Control ID ${controlId}: WARNING - pre-check failed: $_"
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Setup log retention = Disabled"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created key $regPath"
        }

        # Remove a wrong-typed value (e.g. DWORD) so it can be recreated as REG_SZ
        $existing = Get-Item -Path $regPath
        if ($null -ne $existing.GetValue($valueName, $null) -and
            $existing.GetValueKind($valueName) -ne [Microsoft.Win32.RegistryValueKind]::String) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed non-REG_SZ $valueName value prior to rewrite"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verifyKey  = Get-Item -Path $regPath
        $verifyVal  = $verifyKey.GetValue($valueName, $null)
        $verifyKind = $verifyKey.GetValueKind($valueName)

        if ($verifyVal -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::String) {
            $cmdOutput = "Control ID ${controlId}: PASS - $valueName set to '$desired' (REG_SZ)."
            Write-Host $cmdOutput
            Write-Log $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = '$verifyVal', Type: $verifyKind)."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log $cmdOutput
        }

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $note = "Control ID ${controlId}: NOTE - host is domain-joined; a conflicting GPO will overwrite this at next refresh."
            Write-Host $note -ForegroundColor Yellow
            Write-Log $note
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}