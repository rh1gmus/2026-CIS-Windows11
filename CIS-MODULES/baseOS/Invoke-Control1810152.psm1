<#
.SYNOPSIS
    CIS 18.10.15.2 - Ensure 'Enumerate administrator accounts on elevation' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI\EnumerateAdministrators
    to 0 (REG_DWORD). This is the registry value backing the GP setting:
    Computer Configuration\Policies\Administrative Templates\Windows Components\
        Credential User Interface\Enumerate administrator accounts on elevation = Disabled

    Impact: None - matches default behavior. Short-circuits if already compliant.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
#>

function Invoke-Control1810152 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.15.2'
    $title       = "Ensure 'Enumerate administrator accounts on elevation' is set to 'Disabled'"
    $regPath     = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI'
    $valueName   = 'EnumerateAdministrators'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Pre-check / short-circuit ---
    $current = $null
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int]$current -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentDisplay (target: $targetValue)"
    Write-Log  "Control ID ${controlId}: Non-compliant. Current $valueName = $currentDisplay"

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

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                  Select-Object -ExpandProperty $valueName

        if ([int]$verify -eq $targetValue) {
            $msg = "Control ID ${controlId}: PASS - Set $valueName to $targetValue (Disabled)"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - Verification mismatch. Expected $targetValue, found $verify"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        # GPO awareness
        if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) {
            $gpoMsg = "Control ID ${controlId}: NOTE - Host is domain-joined; a domain GPO may override this value at next refresh."
            Write-Host $gpoMsg -ForegroundColor Yellow
            Write-Log $gpoMsg
        }
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}