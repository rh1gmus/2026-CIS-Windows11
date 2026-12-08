<#
.SYNOPSIS
    CIS 17.6.1 - Ensure 'Audit Detailed File Share' is set to include 'Failure'.

.DESCRIPTION
    Enables Failure auditing for the Object Access \ Detailed File Share subcategory
    (Event ID 5145) using auditpol. Existing Success auditing, if present, is preserved
    ("include" semantics) - only the Failure flag is touched.

    The subcategory is addressed by GUID rather than name so the module works on
    non-English Windows builds.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Requires: Elevated session.
    Dependency: CIS 2.3.2.1 ('Force audit policy subcategory settings ... to override
    audit policy category settings') must be Enabled, or legacy category-level audit
    policy can override this subcategory setting.
#>

# Detailed File Share subcategory GUID (locale-independent)
$script:SubcategoryGuid = '{0CCE9244-69AE-11D9-BED3-505054503030}'
$script:ControlLabel    = '17.6.1'

function Get-DetailedFileShareAuditSetting {
    # Returns the Inclusion Setting string (e.g. 'No Auditing', 'Failure', 'Success and Failure')
    $raw = auditpol.exe /get /subcategory:$script:SubcategoryGuid /r 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
    }
    $row = $raw | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv | Select-Object -First 1
    if (-not $row) {
        throw "auditpol /get returned no parseable output."
    }
    return $row.'Inclusion Setting'
}

function Invoke-Control1761 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID $($script:ControlLabel): Ensure 'Audit Detailed File Share' is set to include 'Failure'"

    # --- Pre-check / short-circuit ---
    try {
        $current = Get-DetailedFileShareAuditSetting
        Write-Host "Current setting: $current"
        Write-Log  "Control ID $($script:ControlLabel): current Detailed File Share audit setting = '$current'"

        if ($current -match 'Failure') {
            $msg = "Control ID $($script:ControlLabel): already compliant ('$current'). No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
            return
        }
    } catch {
        Write-Host "ERROR reading current audit setting: $_" -ForegroundColor Red
        Write-Log  "ERROR reading current audit setting for Control ID $($script:ControlLabel): $_"
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $($script:ControlLabel)"
            return
        }
    }
    Write-Log "User approved remediation for Control ID $($script:ControlLabel): Audit Detailed File Share include Failure"

    # --- Apply ---
    try {
        # Only touches the Failure flag; Success state is left as-is
        $out = auditpol.exe /set /subcategory:$script:SubcategoryGuid /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
        }

        # --- Verify ---
        $after = Get-DetailedFileShareAuditSetting
        if ($after -match 'Failure') {
            $msg = "Set Audit Detailed File Share to '$after' (was '$current')."
            Write-Host $msg -ForegroundColor Green
            Write-Log  "Control ID $($script:ControlLabel): PASS - $msg"
        } else {
            $msg = "Verification failed: setting is '$after' after apply."
            Write-Host $msg -ForegroundColor Red
            Write-Log  "Control ID $($script:ControlLabel): FAIL - $msg"
        }

        # Advisory: subcategory override dependency (CIS 2.3.2.1)
        $override = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                        -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
        if (-not $override -or $override.SCENoApplyLegacyAuditPolicy -ne 1) {
            $warn = "WARNING: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy category audit policy may override this subcategory setting."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log  "Control ID $($script:ControlLabel): $warn"
        }
    } catch {
        Write-Host "ERROR applying remediation: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID $($script:ControlLabel): $_"
    }
}