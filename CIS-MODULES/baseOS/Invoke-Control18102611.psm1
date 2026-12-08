<#
.SYNOPSIS
    CIS 18.10.26.1.1 - Ensure 'Application: Control Event Log behavior when the log file
    reaches its maximum size' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application\Retention to "0"
    (REG_SZ). This is what the GPO writes when the setting is Disabled, and the type the
    CIS-CAT OVAL check expects. A value of "0" means new events overwrite old events when
    the log is full, so logging never stops.

    Short-circuits if the value is already compliant. Verifies the value after writing.

.NOTES
    Author: Rob Stark
    Control: 18.10.26.1.1 (L1)
    GP Path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Event Log Service\Application\Control Event Log behavior when the log file
             reaches its maximum size
    On domain-joined machines a GPO may override this at the next Group Policy refresh.
#>

function Invoke-Control18102611 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.26.1.1'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application'
    $valueName   = 'Retention'
    $desiredData = '0'

    Write-Host "`nControl ID ${controlId}: Application event log - Control behavior at max size = Disabled"

    # --- Current state check / short-circuit ---
    $current = $null
    $currentKind = $null
    try {
        if (Test-Path $regPath) {
            $key = Get-Item -Path $regPath -ErrorAction Stop
            if ($key.GetValueNames() -contains $valueName) {
                $current     = $key.GetValue($valueName)
                $currentKind = $key.GetValueKind($valueName)
            }
        }
    } catch {
        Write-Log "WARN reading current state for Control ID ${controlId}: $_"
    }

    if ($currentKind -eq [Microsoft.Win32.RegistryValueKind]::String -and "$current" -eq $desiredData) {
        $msg = "Control ID ${controlId} already compliant ($valueName = `"$current`" REG_SZ). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $stateText = if ($null -eq $currentKind) { 'not set' } else { "`"$current`" ($currentKind)" }
    Write-Host "Current value: $stateText. Desired: `"$desiredData`" (String/REG_SZ)"
    Write-Log  "Control ID ${controlId} current state: $valueName = $stateText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Application log Retention = Disabled"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Created registry key $regPath"
        }

        # If an existing value has the wrong type, remove it first so the type is corrected
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::String) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Removed $valueName with incorrect type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredData `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $key = Get-Item -Path $regPath -ErrorAction Stop
        $verifyData = $key.GetValue($valueName)
        $verifyKind = $key.GetValueKind($valueName)

        if ($verifyKind -eq [Microsoft.Win32.RegistryValueKind]::String -and "$verifyData" -eq $desiredData) {
            $cmdOutput = "PASS: Set $valueName = `"$desiredData`" (REG_SZ) under $regPath"
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
            Write-Host "Note: on domain-joined systems, a GPO may override this at the next refresh."
        } else {
            $cmdOutput = "FAIL: Verification mismatch for Control ID ${controlId}. Found `"$verifyData`" ($verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}