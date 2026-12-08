<#
.SYNOPSIS
    CIS 17.6.2 - Ensure 'Audit File Share' is set to 'Success and Failure'

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "File Share" (Object Access)
    to audit both Success and Failure using auditpol.exe.

    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\
             Advanced Audit Policy Configuration\Audit Policies\Object Access\Audit File Share

    The subcategory is targeted by GUID so the set/get calls are locale-independent.
    Generates Event ID 5140 (network share object accessed) on success/failure.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level:   L1
    Depends: 2.3.2.1 'Audit: Force audit policy subcategory settings' = Enabled
             (SCENoApplyLegacyAuditPolicy = 1). Without it, legacy category-level
             audit policy can override subcategory settings. This module warns
             but does not change it - that is its own control.
    Rollback: auditpol /set /subcategory:"{0CCE9224-69AE-11D9-BED3-505054503030}" /success:disable /failure:disable
#>

function Invoke-Control1762 {
    param([bool]$Apply = $false)

    $controlId     = '17.6.2'
    $subcatGuid    = '{0CCE9224-69AE-11D9-BED3-505054503030}'   # Audit File Share
    $desiredState  = 'Success and Failure'

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit File Share' is set to 'Success and Failure'"

    # Reads the current inclusion setting for the subcategory.
    # Note: 'Inclusion Setting' text is localized; comparison assumes an en-US OS.
    $getState = {
        $raw = & auditpol.exe /get /subcategory:$subcatGuid /r 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
        }
        $row = $raw | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv | Select-Object -First 1
        if (-not $row) { throw "auditpol returned no data for subcategory $subcatGuid" }
        return $row.'Inclusion Setting'.Trim()
    }

    try {
        # --- Dependency check: force subcategory settings (2.3.2.1) ---
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                                -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
        if (-not $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
            $msg = "WARN ${controlId}: SCENoApplyLegacyAuditPolicy is not 1 (control 2.3.2.1). Legacy audit policy may override this subcategory."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }

        # --- GPO awareness ---
        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $msg = "WARN ${controlId}: Host is domain-joined. A GPO defining Advanced Audit Policy will overwrite this local setting at next refresh."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }

        # --- Current state / short-circuit ---
        $current = & $getState
        Write-Log "Control ID ${controlId}: current 'Audit File Share' = '$current'"

        if ($current -eq $desiredState) {
            $msg = "PASS ${controlId}: Already set to '$desiredState'. No change made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        Write-Host "Current setting: '$current'  ->  Target: '$desiredState'"

        # --- Confirmation ---
        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne 'y') {
                Write-Log "User skipped remediation for Control ID $controlId"
                return
            }
        }
        Write-Log "User approved remediation for Control ID ${controlId}: Audit File Share"

        # --- Apply ---
        $setOut = & auditpol.exe /set /subcategory:$subcatGuid /success:enable /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($setOut -join ' ')"
        }

        # --- Verify ---
        $after = & $getState
        if ($after -eq $desiredState) {
            $msg = "PASS ${controlId}: 'Audit File Share' set to '$after' (was '$current')."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        }
        else {
            $msg = "FAIL ${controlId}: Post-apply verification returned '$after', expected '$desiredState'."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    }
    catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}