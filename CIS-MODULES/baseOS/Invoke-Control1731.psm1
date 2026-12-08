<#
.SYNOPSIS
    CIS 17.3.1 - Ensure 'Audit PNP Activity' is set to include 'Success'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "Plug and Play Events"
    (Detailed Tracking) to include Success auditing via auditpol.exe.

    - Subcategory is targeted by GUID, not name, so it works on non-English OS builds.
    - "Include Success" semantics: Failure auditing is left as-is (merge, not replace).
    - Short-circuits if Success is already included.
    - Post-apply verification re-reads the policy; auditpol exit codes are checked
      explicitly since native commands do not throw.

    Dependency: legacy category-level audit policy can override subcategory settings
    unless 'Audit: Force audit policy subcategory settings...' (CIS 2.3.2.1,
    SCENoApplyLegacyAuditPolicy = 1) is enabled. This module warns if it is not.

.NOTES
    Author: Rob Stark
    Control: CIS 17.3.1 (L1)
    Project: CIS Compliance Automation for Windows Systems
#>

# Plug and Play Events subcategory GUID (locale-independent)
$script:PnpSubcategoryGuid = '{0CCE9248-69AE-11D9-BED3-505054503030}'

function Get-PnpAuditSetting {
    # /r returns CSV; 'Inclusion Setting' = No Auditing | Success | Failure | Success and Failure
    $raw = auditpol /get /subcategory:"$script:PnpSubcategoryGuid" /r 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
    }
    $row = $raw | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv | Select-Object -First 1
    if (-not $row) { throw "Unable to parse auditpol output: $($raw -join ' ')" }
    return $row.'Inclusion Setting'
}

function Invoke-Control1731 {
    param([bool]$Apply = $false)

    $controlId = '17.3.1'
    Write-Host "`nControl ID ${controlId}: Ensure 'Audit PNP Activity' is set to include 'Success'"

    # --- Current state / short-circuit ---
    try {
        $current = Get-PnpAuditSetting
    } catch {
        Write-Host "ERROR reading current audit policy: $_" -ForegroundColor Red
        Write-Log "ERROR reading current audit policy for Control ID ${controlId}: $_"
        return
    }

    Write-Host "Current setting: $current"
    Write-Log "Control ID ${controlId}: current Plug and Play Events setting = '$current'"

    if ($current -match 'Success') {
        Write-Host "Already compliant. No changes made." -ForegroundColor Green
        Write-Log "Control ID ${controlId}: already compliant ('$current'). Skipping."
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
    Write-Log "User approved remediation for Control ID ${controlId}: Audit PNP Activity"

    # --- Apply ---
    try {
        # /success:enable only touches Success; existing Failure setting is preserved
        $out = auditpol /set /subcategory:"$script:PnpSubcategoryGuid" /success:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
        }

        # --- Verify ---
        $after = Get-PnpAuditSetting
        if ($after -match 'Success') {
            $msg = "Set Audit PNP Activity to include Success (now '$after')"
            Write-Host $msg -ForegroundColor Green
            Write-Log "Control ID ${controlId}: $msg"
        } else {
            throw "Verification failed: setting is '$after' after apply"
        }

        # --- Dependency check: subcategory override (CIS 2.3.2.1) ---
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                                -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
        if (-not $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
            $warn = "WARNING: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy category audit policy may override this subcategory setting."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: $warn"
        }

        # --- GPO note ---
        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $gpo = "NOTE: Domain-joined. A GPO with Advanced Audit Policy configured will overwrite local auditpol settings at next refresh."
            Write-Host $gpo -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: $gpo"
        }
    } catch {
        Write-Host "ERROR: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}