<#
.SYNOPSIS
    CIS 18.6.8.3 - Ensure 'Audit server does not support signing' is set to 'Enabled'

.DESCRIPTION
    Configures the SMB client (Lanman Workstation) to log Event ID 3022 to
    Applications and Services Logs\Microsoft\Windows\SMBServer\Audit when an
    SMB server does not support signing.

    Registry:
        HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation
        AuditServerDoesNotSupportSigning = 1 (REG_DWORD)

    Requires Windows 11 24H2+ for the setting to take effect. Audit-only;
    no change to SMB connectivity.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control18683 {
    param([bool]$Apply = $false)

    $controlId = '18.6.8.3'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
    $valueName = 'AuditServerDoesNotSupportSigning'
    $desired   = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit server does not support signing' is set to 'Enabled'"

    # Short-circuit if already compliant
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($null -ne $current -and [int]$current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }
    $currentText = if ($null -eq $current) { 'not set' } else { $current }
    Write-Host "Current value: $currentText"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentText"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit server does not support signing"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ([int]$verify -eq $desired) {
            $cmdOutput = "Set $valueName to $desired (Enabled). Verified."
            Write-Host $cmdOutput
            Write-Log  "Control ID ${controlId}: $cmdOutput"
        } else {
            throw "Verification failed: $valueName = $verify (expected $desired)"
        }

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Domain-joined: a conflicting GPO may override this at next Group Policy refresh."
            Write-Host $gpoNote
            Write-Log  "Control ID ${controlId}: $gpoNote"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}