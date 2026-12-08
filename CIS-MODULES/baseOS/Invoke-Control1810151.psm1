<#
.SYNOPSIS
    CIS 18.10.15.1 - Ensure 'Do not display the password reveal button' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\CredUI\DisablePasswordReveal = 1 (REG_DWORD).
    GP equivalent: Computer Configuration\Policies\Administrative Templates\Windows Components\
    Credential User Interface\Do not display the password reveal button = Enabled.

    Short-circuits if the value is already compliant. Verifies the write by re-reading the value.

.PARAMETER Apply
    Apply without the interactive confirmation prompt.

.NOTES
    Author: Rob Stark
    Profile: L1
    Impact: The password reveal (eye) button is no longer shown in password entry fields.
    GPO: On domain-joined hosts, a conflicting GPO will overwrite this at the next policy refresh.
#>

function Invoke-Control1810151 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.15.1'
    $title       = "Ensure 'Do not display the password reveal button' is set to 'Enabled'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI'
    $valueName   = 'DisablePasswordReveal'
    $desiredData = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    }

    if ($current -eq $desiredData -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current value: $currentDisplay  |  Required: $desiredData (DWord)"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentDisplay"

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
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if an existing value is the wrong type, so it is recreated as DWORD
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed existing $valueName of type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredData `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desiredData -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $desiredData (REG_DWORD). Password reveal button disabled."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch. Read back $verify ($verifyKind)."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log $cmdOutput
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: Host is domain-joined - a conflicting GPO may override this at next gpupdate."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}