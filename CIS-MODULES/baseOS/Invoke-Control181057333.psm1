<#
.SYNOPSIS
    CIS 18.10.57.3.3.3 - Ensure 'Do not allow drive redirection' is set to 'Enabled'

.DESCRIPTION
    Prevents users from redirecting local client drives (\\TSClient\<drive>$) into
    Remote Desktop sessions hosted on this machine.

    GP path : Computer Configuration\Policies\Administrative Templates\Windows Components\
              Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\
              Do not allow drive redirection
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services
              fDisableCdm (REG_DWORD) = 1

    Impact: Inbound RDP sessions to this host can no longer map client drives.
    Use network shares for file transfer instead. Does NOT affect this machine's
    ability to redirect its own drives when it acts as an RDP client.

.NOTES
    Author : Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
#>

function Invoke-Control18105733 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.57.3.3.3'
    $title       = "Ensure 'Do not allow drive redirection' is set to 'Enabled'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $valueName   = 'fDisableCdm'
    $desiredData = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Short-circuit if already compliant ---
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($current -eq $desiredData) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentDisplay (desired: $desiredData)"
    Write-Host "Impact: Inbound RDP sessions will no longer be able to map client drives (\\TSClient)." -ForegroundColor Yellow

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
            Write-Log "Created registry key: $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredData `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ($verify -eq $desiredData) {
            $msg = "Control ID ${controlId}: PASS - Set $valueName = $verify (Do not allow drive redirection: Enabled)"
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - Verification mismatch. Expected $desiredData, found '$verify'"
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }

        # GPO awareness
        $partOfDomain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain
        if ($partOfDomain) {
            $note = "Control ID ${controlId}: NOTE - Host is domain-joined; a domain GPO may override this local setting at next refresh."
            Write-Host $note -ForegroundColor Yellow
            Write-Log  $note
        }

        Write-Host "Takes effect for new RDP sessions; existing sessions must reconnect."
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log  $err
    }
}