<#
.SYNOPSIS
    CIS 17.1.1 - Ensure 'Audit Credential Validation' is set to 'Success and Failure'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "Credential Validation" (Account Logon)
    to audit both Success and Failure (events 4774, 4775, 4776, 4777).

    Uses auditpol.exe with the subcategory GUID rather than the display name so the module
    works on non-English Windows builds. Reads the numeric 'Setting Value' column from
    'auditpol /r' output for locale-independent verification:
        0 = No Auditing, 1 = Success, 2 = Failure, 3 = Success and Failure

    Short-circuits (no prompt, no change) if the system is already compliant.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Requires: Elevated session.
    Dependency: Advanced audit subcategories are only honored when CIS 2.3.2.1
                ('Force audit policy subcategory settings...') is Enabled
                (HKLM\SYSTEM\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy = 1).
                This module warns if that is not set but does not change it.
    GPO:     On domain-joined machines, a GPO that defines Advanced Audit Policy will
             overwrite this local setting at the next Group Policy refresh.
#>

function Invoke-Control1711 {
    param([bool]$Apply = $false)

    $controlId   = '17.1.1'
    $title       = 'Audit Credential Validation'
    $subcatGuid  = '{0CCE923F-69AE-11D9-BED3-505054503030}'   # Credential Validation
    $targetValue = 3                                           # Success and Failure
    $stateNames  = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }

    Write-Host "`nControl ID ${controlId}: Ensure '$title' is set to 'Success and Failure'"

    # --- Helper: read current subcategory setting (numeric, locale-independent) ---
    function Get-AuditSettingValue {
        $raw = auditpol.exe /get /subcategory:$subcatGuid /r 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
        }
        $row = $raw | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv | Select-Object -First 1
        if (-not $row) { throw "auditpol returned no data for subcategory $subcatGuid" }

        # 'Setting Value' is the last column; read by position in case headers are localized
        $value = ($row.PSObject.Properties | Select-Object -Last 1).Value
        return [int]$value
    }

    # --- Pre-flight: elevation ---
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        $msg = "FAIL Control ID ${controlId}: session is not elevated; auditpol requires administrator rights."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    try {
        # --- Current state / short-circuit ---
        $current = Get-AuditSettingValue
        $currentName = $stateNames[$current]
        Write-Host "Current setting: $currentName"
        Write-Log "Control ID ${controlId}: current '$title' = $currentName ($current)"

        if ($current -eq $targetValue) {
            $msg = "PASS Control ID ${controlId}: already compliant (Success and Failure). No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        }
        else {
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
            $out = auditpol.exe /set /subcategory:$subcatGuid /success:enable /failure:enable 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
            }

            # --- Verify ---
            $after = Get-AuditSettingValue
            if ($after -eq $targetValue) {
                $msg = "PASS Control ID ${controlId}: '$title' set to Success and Failure (was: $currentName)."
                Write-Host $msg -ForegroundColor Green
                Write-Log $msg
            }
            else {
                $msg = "FAIL Control ID ${controlId}: verification mismatch. Expected Success and Failure, found $($stateNames[$after])."
                Write-Host $msg -ForegroundColor Red
                Write-Log $msg
            }
        }

        # --- Dependency check: 2.3.2.1 must be enabled for subcategory policy to take effect ---
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                                -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
        if (-not $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
            $msg = "WARN Control ID ${controlId}: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). " +
                   "Legacy category audit policy may override this subcategory setting."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }

        # --- GPO awareness ---
        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $msg = "INFO Control ID ${controlId}: host is domain-joined; a GPO defining Advanced Audit Policy will override this at next refresh."
            Write-Host $msg
            Write-Log $msg
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}