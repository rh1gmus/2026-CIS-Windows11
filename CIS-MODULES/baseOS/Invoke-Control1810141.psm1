<#
.SYNOPSIS
    CIS 18.10.14.1 - Ensure 'Require pin for pairing' is set to 'Enabled: First Time' OR 'Enabled: Always'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\Connect\RequirePinForPairing (REG_DWORD).
        1 = Enabled: First Time
        2 = Enabled: Always
    Either value is compliant. If the system is already compliant (correct value AND REG_DWORD type),
    the module short-circuits and leaves the existing choice in place.

    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\Connect\Require pin for pairing

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    On domain-joined machines, a GPO may override this local value at the next Group Policy refresh.
#>

# Operator-selectable mode applied when remediation is needed: 1 = First Time, 2 = Always
$script:PinPairingMode = 1

function Invoke-Control1810141 {
    param([bool]$Apply = $false)

    $controlId = '18.10.14.1'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Connect'
    $valueName = 'RequirePinForPairing'
    $compliant = @(1, 2)
    $modeNames = @{ 1 = 'Enabled: First Time'; 2 = 'Enabled: Always' }
    $desired   = $script:PinPairingMode

    Write-Host "`nControl ID ${controlId}: Ensure 'Require pin for pairing' is set to 'Enabled: First Time' OR 'Enabled: Always'"

    # Guard against a misconfigured mode variable
    if ($compliant -notcontains $desired) {
        $msg = "FAIL Control ID ${controlId}: invalid `$script:PinPairingMode value '$desired' (must be 1 or 2). No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # Read current state (value + registry type)
    $currentValue = $null
    $currentKind  = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $currentValue = $key.GetValue($valueName)
            $currentKind  = $key.GetValueKind($valueName)
        }
    }

    $currentText = if ($null -eq $currentValue) { 'Not configured' } else { "$currentValue ($currentKind)" }
    Write-Host "Current value: $currentText"
    Write-Log  "Control ID ${controlId}: current $valueName = $currentText"

    # Short-circuit if already compliant
    if ($currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $compliant -contains [int]$currentValue) {
        $msg = "Control ID ${controlId}: already compliant ($($modeNames[[int]$currentValue])). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? ($valueName = $desired / $($modeNames[$desired])) (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Require pin for pairing"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        # Remove a wrong-typed value first so the DWORD write is clean
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: removed existing $valueName of type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $desired -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $key      = Get-Item -Path $regPath
        $newValue = $key.GetValue($valueName)
        $newKind  = $key.GetValueKind($valueName)

        if ($newKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and [int]$newValue -eq $desired) {
            $cmdOutput = "Set Require pin for pairing to $($modeNames[$desired]) ($valueName = $desired, REG_DWORD). Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $msg = "FAIL Control ID ${controlId}: verification mismatch. Expected $desired (DWord), found $newValue ($newKind)."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}