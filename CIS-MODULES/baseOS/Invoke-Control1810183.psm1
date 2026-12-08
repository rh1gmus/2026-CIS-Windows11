<#
.SYNOPSIS
    CIS 18.10.18.3 - Ensure 'Enable App Installer Hash Override' is set to 'Disabled'

.DESCRIPTION
    Prevents users from overriding SHA256 hash validation in Windows Package Manager (winget).
    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Desktop App Installer\Enable App Installer Hash Override = Disabled
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller
              EnableHashOverride (REG_DWORD) = 0

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
    On domain-joined machines, a conflicting domain GPO will overwrite this value at the next
    Group Policy refresh.
#>

function Invoke-Control1810183 {
    param([bool]$Apply = $false)

    $controlId = '18.10.18.3'
    $title     = "Ensure 'Enable App Installer Hash Override' is set to 'Disabled'"
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller'
    $valueName = 'EnableHashOverride'
    $desired   = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Read current state ---
    $current     = $null
    $currentKind = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $current     = $key.GetValue($valueName)
            $currentKind = $key.GetValueKind($valueName)
        }
    }

    $stateText = if ($null -eq $current) { 'Not configured' } else { "$current ($currentKind)" }
    Write-Host "Current value: $stateText"
    Write-Log  "Control ID ${controlId}: current $valueName = $stateText"

    # --- Short-circuit if already compliant ---
    if ($current -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = 0, REG_DWORD). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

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
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        # Remove first if the existing value is the wrong type, so -PropertyType takes effect cleanly
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: removed existing $valueName of type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $key        = Get-Item -Path $regPath
        $verifyVal  = $key.GetValue($valueName)
        $verifyKind = $key.GetValueKind($valueName)

        if ($verifyVal -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "PASS: Set 'Enable App Installer Hash Override' to Disabled ($valueName = 0, REG_DWORD)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  "Control ID ${controlId}: $cmdOutput"
        } else {
            $cmdOutput = "FAIL: Verification mismatch - $valueName = $verifyVal ($verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  "Control ID ${controlId}: $cmdOutput"
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Note: machine is domain-joined; a conflicting domain GPO may revert this at next refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  "Control ID ${controlId}: $gpoNote"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}