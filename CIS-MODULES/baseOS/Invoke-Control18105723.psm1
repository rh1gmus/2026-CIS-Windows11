<#
.SYNOPSIS
    CIS 18.10.57.2.3 - Ensure 'Do not allow passwords to be saved' is set to 'Enabled'

.DESCRIPTION
    Prevents Remote Desktop clients from saving passwords on this computer.
    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Remote Desktop Services\Remote Desktop Connection Client\Do not allow passwords to be saved
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services
              DisablePasswordSaving = 1 (REG_DWORD)

    Impact: The "Remember me" / save-password checkbox is disabled in mstsc. Any previously
    saved RDP passwords are deleted the first time an RDP client disconnects from a server.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
#>

function Invoke-Control18105723 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.57.2.3'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $valueName   = 'DisablePasswordSaving'
    $desired     = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Do not allow passwords to be saved' is set to 'Enabled'"

    # Current state
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }
    $currentDisplay = if ($null -eq $current) { 'Not configured' } else { $current }
    Write-Host "Current value: $currentDisplay"
    Write-Log  "Control ID ${controlId}: current $valueName = $currentDisplay"

    # Short-circuit if already compliant
    if ($current -eq $desired) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $desired). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    if (-not $Apply) {
        Write-Host "Note: saved RDP passwords will be deleted on next RDP client disconnect." -ForegroundColor Yellow
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }

    Write-Log "User approved remediation for Control ID ${controlId}: Do not allow passwords to be saved"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ($verify -eq $desired) {
            $msg = "Control ID ${controlId}: PASS - set $valueName to $desired (Enabled)."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification read back '$verify', expected $desired."
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }

        # GPO awareness
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.PartOfDomain) {
            $msg = "Control ID ${controlId}: host is domain-joined; a conflicting domain GPO may overwrite this value at next gpupdate."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log  $msg
        }
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log  $msg
    }
}