<#
.SYNOPSIS
    CIS 2.3.11.1 - Ensure 'Network security: Allow Local System to use computer identity for NTLM' is set to 'Enabled'

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Control\Lsa\UseMachineId to 1 (REG_DWORD).
    CIS-CAT OVAL check: registry value UseMachineId must exist and equal 1.
    Short-circuits if the value is already compliant (correct value AND correct type).

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GPO:     Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\
             Security Options\Network security: Allow Local System to use computer identity for NTLM
    Impact:  Local System services that fall back from Negotiate to NTLM will use the computer
             identity instead of a NULL session. Some legacy cross-OS authentication may fail and log errors.
#>

function Invoke-Control23111 {
    param([bool]$Apply = $false)

    $controlId  = '2.3.11.1'
    $regPath    = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $valueName  = 'UseMachineId'
    $desired    = 1
    $desiredKind = [Microsoft.Win32.RegistryValueKind]::DWord

    Write-Host "`nControl ID ${controlId}: Network security: Allow Local System to use computer identity for NTLM (Enabled)"

    # --- Read current state -------------------------------------------------
    $current     = $null
    $currentKind = $null
    try {
        $key = Get-Item -Path $regPath -ErrorAction Stop
        if ($key.GetValueNames() -contains $valueName) {
            $current     = $key.GetValue($valueName)
            $currentKind = $key.GetValueKind($valueName)
        }
    } catch {
        $msg = "ERROR reading $regPath for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    $stateText = if ($null -eq $current) { 'not present' } else { "$current ($currentKind)" }
    Write-Host "Current ${valueName}: $stateText"
    Write-Log  "Control ID ${controlId}: current ${valueName} = $stateText"

    # --- Short-circuit if already compliant ---------------------------------
    if ($currentKind -eq $desiredKind -and $current -eq $desired) {
        $msg = "Control ID ${controlId} already compliant (${valueName} = $desired, REG_DWORD). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    # --- Confirmation -------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID ${controlId}"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Allow Local System to use computer identity for NTLM"

    # --- Apply --------------------------------------------------------------
    try {
        # Wrong type present (e.g. REG_SZ) -> remove first so the DWORD is written cleanly
        if ($null -ne $currentKind -and $currentKind -ne $desiredKind) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: removed ${valueName} with incorrect type ($currentKind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
                         -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---------------------------------------------------------
        $verifyKey  = Get-Item -Path $regPath -ErrorAction Stop
        $verifyVal  = $verifyKey.GetValue($valueName)
        $verifyKind = $verifyKey.GetValueKind($valueName)

        if ($verifyKind -eq $desiredKind -and $verifyVal -eq $desired) {
            $msg = "PASS: Control ID ${controlId} - set ${valueName} = $desired (REG_DWORD)"
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
            Write-Host "Note: on domain-joined hosts, a GPO may override this at the next policy refresh."
        } else {
            $msg = "FAIL: Control ID ${controlId} - verification mismatch (${valueName} = $verifyVal, $verifyKind)"
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log  $msg
    }
}