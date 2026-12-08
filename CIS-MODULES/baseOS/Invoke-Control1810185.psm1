<#
.SYNOPSIS
    CIS 18.10.18.5 - Ensure 'Enable App Installer Microsoft Store Source Certificate Validation Bypass' is set to 'Disabled'

.DESCRIPTION
    Prevents Windows Package Manager (winget) from bypassing certificate pinning validation
    when connecting to the Microsoft Store source.

    GP path : Computer Configuration\Policies\Administrative Templates\Windows Components\
              Desktop App Installer\Enable App Installer Microsoft Store Source Certificate Validation Bypass
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller
              EnableBypassCertificatePinningForMicrosoftStore = 0 (REG_DWORD)

    The ADMX (DesktopAppInstaller.admx) ships with the 24H2+ templates, but the policy value is
    honored by winget regardless of whether the ADMX is present in the local PolicyDefinitions store.

.PARAMETER Apply
    If $true, applies without prompting.

.NOTES
    Author : Rob Stark
    Level  : L1
    On domain-joined machines a conflicting GPO will overwrite this value at the next refresh.
#>

function Invoke-Control1810185 {
    param([bool]$Apply = $false)

    $controlId = '18.10.18.5'
    $keyPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller'
    $valueName = 'EnableBypassCertificatePinningForMicrosoftStore'
    $desired   = 0

    Write-Host "`nControl ID ${controlId}: Ensure 'Enable App Installer Microsoft Store Source Certificate Validation Bypass' is set to 'Disabled'"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $item = Get-ItemProperty -Path $keyPath -Name $valueName -ErrorAction Stop
        $current = $item.$valueName
    } catch {
        $current = $null
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $keyPath).GetValueKind($valueName)
    }

    if ($current -eq $desired -and $currentKind -eq 'DWord') {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $stateText = if ($null -eq $current) { 'not configured' } else { "$current ($currentKind)" }
    Write-Host "Current value: $stateText  ->  Desired: $desired (REG_DWORD)"
    Write-Log  "Control ID ${controlId}: Current $valueName = $stateText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID $controlId"

    # --- Apply ---
    try {
        if (-not (Test-Path -Path $keyPath)) {
            New-Item -Path $keyPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created key $keyPath"
        }

        # Remove first if an incorrect type exists so we end up with a clean REG_DWORD
        if ($null -ne $currentKind -and $currentKind -ne 'DWord') {
            Remove-ItemProperty -Path $keyPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed existing $valueName of wrong type ($currentKind)"
        }

        New-ItemProperty -Path $keyPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = (Get-ItemProperty -Path $keyPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $keyPath).GetValueKind($valueName)

        if ($verify -eq $desired -and $verifyKind -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $desired (REG_DWORD). Note: a domain GPO may override at next refresh."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch ($valueName = $verify, $verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}