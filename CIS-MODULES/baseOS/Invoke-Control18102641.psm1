<#
.SYNOPSIS
    CIS 18.10.26.4.1 - Ensure 'System: Control Event Log behavior when the log file reaches its maximum size'
    is set to 'Disabled'.

.DESCRIPTION
    Sets the policy-backed registry value that the EventLog.admx template writes when this setting is Disabled:

        HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System
        Retention = "0"   (REG_SZ)

    The ADMX defines this value as a string ("0" = Disabled / overwrite as needed, "-1" = Enabled / retain).
    It must be written as REG_SZ, not DWORD, or the CIS-CAT OVAL check will fail.

    Impact: None - Disabled is the Windows default behavior (new events overwrite old ones when full).

.PARAMETER Apply
    If $true, applies without prompting. If $false, prompts for confirmation.

.NOTES
    Author:  Rob Stark
    Control: 18.10.26.4.1 (L1)
    Project: CIS Compliance Automation for Windows Systems
    GPO:     On domain-joined machines, a GPO targeting this setting will override local changes at next refresh.
#>

function Invoke-Control18102641 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.26.4.1'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System'
    $valueName   = 'Retention'
    $targetValue = '0'

    Write-Host "`nControl ID ${controlId}: System: Control Event Log behavior when the log file reaches its maximum size = Disabled"

    # --- Current state check (short-circuit if already compliant) ---
    $current = $null
    $currentKind = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $current     = $key.GetValue($valueName)
            $currentKind = $key.GetValueKind($valueName)
        }
    }

    if ($currentKind -eq [Microsoft.Win32.RegistryValueKind]::String -and $current -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = '$current' REG_SZ). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $stateMsg = if ($null -eq $current) { 'not configured' } else { "'$current' ($currentKind)" }
    Write-Host "Current value: $stateMsg"
    Write-Log  "Control ID ${controlId}: Current $valueName value is $stateMsg"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if the existing value is the wrong type, so it is recreated as REG_SZ
        if ($currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::String) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---
        $verifyKey  = Get-Item -Path $regPath -ErrorAction Stop
        $verifyVal  = $verifyKey.GetValue($valueName)
        $verifyKind = $verifyKey.GetValueKind($valueName)

        if ($verifyVal -eq $targetValue -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::String) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = '$targetValue' (REG_SZ). Event Log 'System' will overwrite old events when full."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
            Write-Host "Note: If domain-joined, a conflicting GPO will override this at next refresh."
        }
        else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch. Found '$verifyVal' ($verifyKind), expected '$targetValue' (String)."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}