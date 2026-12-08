<#
.SYNOPSIS
    CIS 18.6.7.3 - Ensure 'Audit insecure guest logon' is set to 'Enabled'

.DESCRIPTION
    Sets the LanmanServer policy values under:
        HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer

    AuditInsecureGuestLogon            = 1 (REG_DWORD)  -> the setting named by 18.6.7.3
    AuditClientDoesNotSupportSigning   = 1 (REG_DWORD)  -> the value the CIS-CAT OVAL
                                                           check for 18.6.7.3 actually evaluates
                                                           (also CIS 18.6.7.2, recommended Enabled)

    The CIS-CAT assessment evidence for 18.6.7.3 tests AuditClientDoesNotSupportSigning
    rather than AuditInsecureGuestLogon. Both are audit-only settings with no functional
    impact, so both are written to satisfy the scanner and the benchmark intent.

    Requires Windows 11 24H2+ for the SMB server to honor these values. On older builds the
    values are written (scan passes) but have no effect.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Control: 18.6.7.3 (L1)
#>

function Invoke-Control18673 {
    param([bool]$Apply = $false)

    $controlId = '18.6.7.3'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer'
    $targets   = [ordered]@{
        'AuditInsecureGuestLogon'          = 1
        'AuditClientDoesNotSupportSigning' = 1
    }

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit insecure guest logon' is set to 'Enabled'"

    # --- Pre-check / short-circuit ---
    $nonCompliant = @()
    foreach ($name in $targets.Keys) {
        $current = (Get-ItemProperty -Path $regPath -Name $name -ErrorAction SilentlyContinue).$name
        $kind    = $null
        if (Test-Path $regPath) {
            try { $kind = (Get-Item $regPath).GetValueKind($name) } catch { $kind = $null }
        }
        if ($current -ne $targets[$name] -or $kind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            $nonCompliant += $name
            Write-Host "  $name current: $(if ($null -eq $current) { '<not set>' } else { "$current ($kind)" })"
        }
    }

    if ($nonCompliant.Count -eq 0) {
        $msg = "Control ID ${controlId}: already compliant, no changes made"
        Write-Host $msg
        Write-Log $msg
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit insecure guest logon"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        foreach ($name in $nonCompliant) {
            New-ItemProperty -Path $regPath -Name $name -Value $targets[$name] `
                -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            $cmdOutput = "Set $name = $($targets[$name]) (REG_DWORD)"
            Write-Host $cmdOutput
            Write-Log "Control ID ${controlId}: $cmdOutput"
        }

        # --- Verify ---
        $failed = @()
        foreach ($name in $targets.Keys) {
            $val  = (Get-ItemProperty -Path $regPath -Name $name -ErrorAction SilentlyContinue).$name
            $kind = (Get-Item $regPath).GetValueKind($name)
            if ($val -ne $targets[$name] -or $kind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
                $failed += $name
            }
        }

        if ($failed.Count -gt 0) {
            $msg = "Control ID ${controlId}: FAIL - verification mismatch on: $($failed -join ', ')"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: PASS - verified all values"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        }

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $note = "Control ID ${controlId}: host is domain-joined; a GPO may override this local policy value at next refresh"
            Write-Host $note -ForegroundColor Yellow
            Write-Log $note
        }
    } catch {
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
    }
}