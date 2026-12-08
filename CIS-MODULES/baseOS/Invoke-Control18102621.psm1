<#
.SYNOPSIS
    CIS 18.10.26.2.1 - Ensure 'Security: Control Event Log behavior when the log file reaches its
    maximum size' is set to 'Disabled'.

.DESCRIPTION
    Sets the policy-backed registry value:
        HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security
        Retention = "0" (REG_SZ)

    EventLog.admx defines Retention as a STRING value ("0" = Disabled, "-1" = Enabled).
    Writing it as a DWORD will fail the CIS-CAT OVAL check, so this module enforces REG_SZ and
    corrects the type if an existing value was written as DWORD.

    Short-circuits if the value already exists as REG_SZ "0".

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact:  None - Disabled is the default behavior (new events overwrite oldest when full).
    GPO:     On domain-joined machines, a GPO setting for this policy will override local
             configuration at the next Group Policy refresh.
#>

function Invoke-Control18102621 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.26.2.1'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'
    $valueName   = 'Retention'
    $desired     = '0'

    Write-Host "`nControl ID ${controlId}: Security: Control Event Log behavior when the log file reaches its maximum size = Disabled"

    # --- Current state / short-circuit -----------------------------------------------------
    $currentValue = $null
    $currentKind  = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $currentValue = [string]$key.GetValue($valueName)
            $currentKind  = $key.GetValueKind($valueName)
        }
    }

    if ($currentValue -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::String) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = '$desired', REG_SZ). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $stateMsg = if ($null -eq $currentValue) { 'not set' } else { "'$currentValue' ($currentKind)" }
    Write-Host "Current state: $valueName is $stateMsg"
    Write-Log  "Control ID ${controlId}: Current state - $valueName is $stateMsg"

    # --- Confirmation ----------------------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Event Log (Security) retention behavior"

    # --- Apply -----------------------------------------------------------------------------
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if the existing value is the wrong type; New-ItemProperty -Force will
        # not change the kind of an existing value via Set-ItemProperty semantics.
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::String) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type ($currentKind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # --- Verify ------------------------------------------------------------------------
        $verifyKey   = Get-Item -Path $regPath -ErrorAction Stop
        $verifyValue = [string]$verifyKey.GetValue($valueName)
        $verifyKind  = $verifyKey.GetValueKind($valueName)

        if ($verifyValue -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::String) {
            $cmdOutput = "Set $valueName = '$desired' (REG_SZ) - Security log behavior when full: Disabled"
            Write-Host $cmdOutput
            Write-Log  "Control ID ${controlId}: PASS - $cmdOutput"
        }
        else {
            $fail = "Control ID ${controlId}: FAIL - verification read back '$verifyValue' ($verifyKind)"
            Write-Host $fail -ForegroundColor Red
            Write-Log  $fail
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}