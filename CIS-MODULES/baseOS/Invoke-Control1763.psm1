<#
.SYNOPSIS
    CIS 17.6.3 - Ensure 'Audit Other Object Access Events' is set to 'Success and Failure'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "Other Object Access Events" to audit
    Success and Failure. Covers scheduled task (create/delete/enable/disable/update) and
    COM+ catalog changes.

    Uses the subcategory GUID rather than the display name so the auditpol call is
    locale-independent.

    DEPENDENCY: Advanced audit subcategory settings are only honored when
    CIS 2.3.2.1 'Audit: Force audit policy subcategory settings to override audit policy
    category settings' is Enabled (SCENoApplyLegacyAuditPolicy = 1). This module warns
    if that is not set but does not change it.

    GPO NOTE: On domain-joined hosts, an Advanced Audit Policy GPO (audit.csv) will
    overwrite this local setting at the next Group Policy refresh.

.NOTES
    Author: Rob Stark
    Control: 17.6.3 (L1)
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control1763 {
    param([bool]$Apply = $false)

    $controlId   = '17.6.3'
    $subcatName  = 'Other Object Access Events'
    $subcatGuid  = '{0CCE9227-69AE-11D9-BED3-505054503030}'
    $desired     = 'Success and Failure'

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit $subcatName' is set to '$desired'"

    # --- Helper: read current inclusion setting via CSV report output ---
    function Get-SubcategorySetting {
        param([string]$Guid)
        $raw = auditpol /get /subcategory:$Guid /r 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
        }
        $row = $raw | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv | Select-Object -First 1
        if (-not $row) { throw "auditpol returned no data for subcategory $Guid" }
        return $row.'Inclusion Setting'
    }

    # --- Pre-check: dependency on 2.3.2.1 ---
    try {
        $scenoKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $sceno = (Get-ItemProperty -Path $scenoKey -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
        if ($sceno -ne 1) {
            $msg = "WARNING ${controlId}: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Subcategory settings may be overridden by legacy category policy."
            Write-Warning $msg
            Write-Log $msg
        }
    } catch {
        Write-Log "WARNING ${controlId}: Unable to read SCENoApplyLegacyAuditPolicy: $_"
    }

    # --- Current state / short-circuit ---
    try {
        $current = Get-SubcategorySetting -Guid $subcatGuid
    } catch {
        Write-Host "ERROR: $_" -ForegroundColor Red
        Write-Log  "ERROR reading current state for Control ID ${controlId}: $_"
        return
    }

    Write-Host "Current setting: $current"
    Write-Log  "Control ID ${controlId} current setting: $current"

    if ($current -eq $desired) {
        $msg = "Control ID ${controlId} already compliant ($desired). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit $subcatName"

    # --- Apply ---
    try {
        $out = auditpol /set /subcategory:$subcatGuid /success:enable /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
        }

        # --- Verify ---
        $after = Get-SubcategorySetting -Guid $subcatGuid
        if ($after -eq $desired) {
            $msg = "PASS ${controlId}: '$subcatName' set to '$after'"
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        } else {
            $msg = "FAIL ${controlId}: Post-apply verification returned '$after' (expected '$desired')"
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }
    } catch {
        Write-Host "ERROR: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}