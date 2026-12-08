<#
.SYNOPSIS
    CIS 18.10.29.6 - Ensure 'Turn off shell protocol protected mode' is set to 'Disabled'

.DESCRIPTION
    Sets the policy-backed registry value that keeps the shell protocol in protected mode.

    GPO path : Computer Configuration\Policies\Administrative Templates\Windows Components\
               File Explorer\Turn off shell protocol protected mode  (WindowsExplorer.admx)
    Registry : HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer
    Value    : PreXPSP2ShellProtocolBehavior (REG_DWORD) = 0   (0 = Disabled = protected mode ON)

    Note: an absent value is functionally the Windows default, but CIS-CAT's OVAL check
    requires the value to exist and equal 0, so the module writes it explicitly.

.NOTES
    Author : Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level  : L1
    Impact : None - this is the default behavior.
#>

function Invoke-Control1810296 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.29.6'
    $title       = "Ensure 'Turn off shell protocol protected mode' is set to 'Disabled'"
    $regPath     = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $valueName   = 'PreXPSP2ShellProtocolBehavior'
    $desired     = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state / short-circuit ---------------------------------------
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    }

    if ($current -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current value: $valueName = $currentDisplay  |  Desired: $desired (REG_DWORD)"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentDisplay"

    # --- Confirmation ---------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply ----------------------------------------------------------------
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if it exists with the wrong type, so New-ItemProperty sets REG_DWORD cleanly
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type ($currentKind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $desired -Force -ErrorAction Stop | Out-Null

        # --- Verify -----------------------------------------------------------
        $verify     = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $desired (REG_DWORD). Shell protocol protected mode enforced."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch ($valueName = $verify, $verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        Write-Log "Control ID ${controlId}: Note - on domain-joined hosts, a conflicting GPO will override this local setting at next refresh."
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}