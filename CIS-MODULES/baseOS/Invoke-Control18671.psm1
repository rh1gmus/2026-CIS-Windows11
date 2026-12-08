<#
.SYNOPSIS
    CIS 18.6.7.1 - Ensure 'Audit client does not support encryption' is set to 'Enabled'

.DESCRIPTION
    Configures the SMB server (LanmanServer) to log an event when a connecting SMB client
    does not support encryption.

    GPO path : Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\
               Audit client does not support encryption
    Registry : HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer
    Value    : AuditClientDoesNotSupportEncryption (REG_DWORD) = 1

    OVAL check is a registry value equality check against '1' with "at least one exists",
    so the value must be present as a DWORD 1.

.NOTES
    Author : Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
    Requires the Windows 11 24H2 (or newer) LanmanServer.admx for the GPO path to appear;
    the registry value itself is honored regardless of whether the ADMX is present.
    On domain-joined machines, a conflicting GPO will overwrite this at the next refresh.
#>

function Invoke-Control18671 {
    param([bool]$Apply = $false)

    $controlId   = '18.6.7.1'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer'
    $valueName   = 'AuditClientDoesNotSupportEncryption'
    $desired     = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit client does not support encryption' is set to 'Enabled'"

    # --- Current state / short-circuit ---------------------------------------------------
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int]$current -eq $desired) {
        $kind = (Get-Item -Path $regPath).GetValueKind($valueName)
        if ($kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, $kind). No change made."
            Write-Host $msg
            Write-Log  $msg
            return
        }
        Write-Log "Control ID ${controlId}: $valueName = $current but type is $kind (expected DWord). Will rewrite."
    } else {
        $shown = if ($null -eq $current) { '<not set>' } else { $current }
        Write-Log "Control ID ${controlId}: Current $valueName = $shown"
    }

    # --- Confirmation --------------------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit client does not support encryption"

    # --- Apply ---------------------------------------------------------------------------
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if it exists with the wrong type, so the DWORD write is clean
        if ($null -ne $current) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $desired -Force -ErrorAction Stop | Out-Null

        # --- Verify ----------------------------------------------------------------------
        $after = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        $kind  = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ([int]$after -eq $desired -and $kind -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: Set $valueName = $after ($kind) at $regPath"
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $err = "Control ID ${controlId}: VERIFY FAILED - $valueName = $after ($kind), expected $desired (DWord)"
            Write-Host $err -ForegroundColor Red
            Write-Log  "ERROR $err"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}