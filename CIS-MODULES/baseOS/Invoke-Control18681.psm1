<#
.SYNOPSIS
    CIS 18.6.8.1 - Ensure 'Audit insecure guest logon' is set to 'Enabled'

.DESCRIPTION
    Configures the SMB client (Lanman Workstation) to log events when it logs on to a
    server using the guest account. Events land in:
      Applications and Services Logs\Microsoft\Windows\SMBClient\Security
      (Event IDs 3023, 31017, 31018, 31022)

    GP path:
      Computer Configuration\Policies\Administrative Templates\Network\
      Lanman Workstation\Audit insecure guest logon

    Registry:
      HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation
        AuditInsecureGuestLogon            = 1 (REG_DWORD)  <- the actual policy value

    NOTE - CIS-CAT OVAL discrepancy:
      The CIS-CAT assessment for 18.6.8.1 evaluates 'AuditClientDoesNotSupportSigning' = 1,
      not 'AuditInsecureGuestLogon'. To satisfy both the policy intent and the scanner,
      this module writes BOTH values. Both are audit-only (logging) settings with no
      functional impact on SMB connectivity.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Requires: Win11 24H2+ ADMX for the GP path to appear in gpedit (registry works regardless)
#>

function Invoke-Control18681 {
    param([bool]$Apply = $false)

    $controlId = '18.6.8.1'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
    $values    = [ordered]@{
        'AuditInsecureGuestLogon'          = 1   # policy value per GP/ADMX
        'AuditClientDoesNotSupportSigning' = 1   # value evaluated by CIS-CAT OVAL
    }

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit insecure guest logon' is set to 'Enabled'"

    # --- Pre-check / short-circuit ---------------------------------------------------
    $nonCompliant = @()
    foreach ($name in $values.Keys) {
        $current = (Get-ItemProperty -Path $regPath -Name $name -ErrorAction SilentlyContinue).$name
        $kind    = $null
        if ($null -ne $current) {
            $kind = (Get-Item -Path $regPath).GetValueKind($name)
        }
        if ($current -ne $values[$name] -or $kind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            $nonCompliant += $name
            Write-Host "  $name : current='$current' type='$kind' (expected 1 / DWord)"
        }
    }

    if ($nonCompliant.Count -eq 0) {
        $msg = "Control ID ${controlId}: already compliant - no changes made"
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    # --- Confirmation ----------------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit insecure guest logon"

    # --- Apply -----------------------------------------------------------------------
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        foreach ($name in $nonCompliant) {
            # Remove first in case the value exists with the wrong type (e.g. REG_SZ)
            Remove-ItemProperty -Path $regPath -Name $name -ErrorAction SilentlyContinue
            New-ItemProperty -Path $regPath -Name $name -Value $values[$name] `
                -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: set $name = $($values[$name]) (REG_DWORD)"
        }

        # --- Verify --------------------------------------------------------------------
        $failed = @()
        foreach ($name in $values.Keys) {
            $readBack = (Get-ItemProperty -Path $regPath -Name $name -ErrorAction SilentlyContinue).$name
            if ($readBack -ne $values[$name]) { $failed += "$name='$readBack'" }
        }

        if ($failed.Count -gt 0) {
            $msg = "Control ID ${controlId}: VERIFY FAILED - $($failed -join ', ')"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            return
        }

        $cmdOutput = "Enabled 'Audit insecure guest logon' (AuditInsecureGuestLogon=1, AuditClientDoesNotSupportSigning=1)"
        Write-Host $cmdOutput -ForegroundColor Green
        Write-Log "Control ID ${controlId}: $cmdOutput"

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: host is domain-joined - a GPO setting this policy may override local values on next refresh"
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log $gpoNote
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}