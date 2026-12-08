<#
.SYNOPSIS
    CIS 18.10.43.2 - Ensure 'Allow camera and microphone access in Microsoft Defender Application Guard' is set to 'Disabled'

.DESCRIPTION
    Sets the policy registry value that blocks applications inside the Microsoft Defender Application Guard (MDAG)
    container from accessing the device's camera and microphone.

    Registry:  HKLM\SOFTWARE\Policies\Microsoft\Hvsi
    Value:     AllowCameraMicrophoneRedirection (REG_DWORD) = 0
    GP path:   Computer Configuration\Policies\Administrative Templates\Windows Components\
               Microsoft Defender Application Guard\Allow camera and microphone access in Microsoft Defender Application Guard

    Profile:   Level 1 (Windows 11 only; moved from NG to L1)

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    - Policy value is written whether or not the MDAG feature is installed; CIS-CAT evaluates the registry value only.
    - On domain-joined machines a conflicting GPO will overwrite this at the next Group Policy refresh.
#>

function Invoke-Control1810432 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.43.2'
    $title       = "Allow camera and microphone access in Microsoft Defender Application Guard = Disabled"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Hvsi'
    $valueName   = 'AllowCameraMicrophoneRedirection'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int]$current -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentDisplay (target: $targetValue)"
    Write-Log "Control ID ${controlId}: Current $valueName = $currentDisplay"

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
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        $kind   = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ([int]$verify -eq $targetValue -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - $valueName set to $verify (REG_DWORD)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = $verify, type = $kind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log $cmdOutput
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}