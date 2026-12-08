<#
.SYNOPSIS
    CIS 18.1.2.2 - Ensure 'Allow users to enable online speech recognition services' is set to 'Disabled'

.DESCRIPTION
    Disables input personalization (automatic learning of speech, inking and typing) so that speech,
    handwriting patterns, typing history, contacts and calendar data are not collected or sent to Microsoft.

    Registry:  HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization
    Value:     AllowInputPersonalization = 0 (REG_DWORD)

    GP path:   Computer Configuration\Policies\Administrative Templates\Control Panel\
               Regional and Language Options\Allow users to enable online speech recognition services
               (Globalization.admx; named 'Allow input personalization' in pre-1809 templates)

    Impact:    Automatic learning stops and users cannot change the setting in PC Settings.

.NOTES
    Author:   Rob Stark
    Profile:  L1
    Project:  CIS Compliance Automation for Windows Systems
#>

function Invoke-Control18122 {
    param([bool]$Apply = $false)

    $controlId = '18.1.2.2'
    $title     = "Ensure 'Allow users to enable online speech recognition services' is set to 'Disabled'"
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization'
    $valueName = 'AllowInputPersonalization'
    $desired   = 0
    $dword     = [Microsoft.Win32.RegistryValueKind]::DWord

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Read current state ---------------------------------------------------
    $current     = $null
    $currentKind = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $current     = $key.GetValue($valueName)
            $currentKind = $key.GetValueKind($valueName)
        }
    }

    if ($null -eq $current) {
        $stateText = 'Not configured'
    } else {
        $stateText = "$current ($currentKind)"
    }
    Write-Host "Current state: $stateText"
    Write-Log  "Control ID ${controlId}: current $valueName = $stateText"

    # --- Short-circuit if already compliant ---------------------------------
    if ($current -eq $desired -and $currentKind -eq $dword) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = 0, REG_DWORD). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    # --- Confirmation ----------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply -------------------------------------------------------------
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        # -Force replaces an existing value even if it was written with the wrong type
        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify --------------------------------------------------------
        $key        = Get-Item -Path $regPath
        $verifyVal  = $key.GetValue($valueName)
        $verifyKind = $key.GetValueKind($valueName)

        if ($verifyVal -eq $desired -and $verifyKind -eq $dword) {
            $msg = "Control ID ${controlId}: PASS - set $valueName to 0 (REG_DWORD). Online speech recognition / input personalization disabled."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification read back '$verifyVal' ($verifyKind), expected 0 (DWord)."
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }

        # --- GPO awareness ---------------------------------------------------
        $partOfDomain = $false
        try { $partOfDomain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } catch { }
        if ($partOfDomain) {
            $note = "Control ID ${controlId}: host is domain-joined - a domain GPO may override this value at the next Group Policy refresh."
            Write-Host $note -ForegroundColor Yellow
            Write-Log  $note
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}