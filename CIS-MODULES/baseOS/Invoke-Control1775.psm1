<#
.SYNOPSIS
    CIS 17.7.5 - Ensure 'Audit Other Policy Change Events' is set to include 'Failure'.

.DESCRIPTION
    Enables Failure auditing for the 'Other Policy Change Events' advanced audit subcategory
    using auditpol.exe. Existing Success auditing (if any) is preserved, since the benchmark
    requires the setting to *include* Failure, not to equal it.

    The subcategory is addressed by GUID rather than name so the module works on
    non-English Windows builds.

    Dependency: advanced audit subcategories are only honored when CIS 2.3.2.1
    ('Audit: Force audit policy subcategory settings...') is Enabled
    (HKLM\SYSTEM\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy = 1).
    This module warns if that is not set but does not change it.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Requires: Elevated session
#>

$script:SubcategoryGuid = '{0CCE9234-69AE-11D9-BED3-505054503030}'
$script:SubcategoryName = 'Other Policy Change Events'

function Get-AuditState1775 {
    $raw = & auditpol.exe /get /subcategory:$script:SubcategoryGuid /r 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
    }

    $row = $raw | Where-Object { $_ -match '\S' } | ConvertFrom-Csv | Select-Object -First 1
    if (-not $row) {
        throw "auditpol returned no data for subcategory $script:SubcategoryGuid"
    }

    # Prefer the numeric 'Setting Value' (locale-independent bitmask: 1=Success, 2=Failure)
    if ($row.PSObject.Properties.Name -contains 'Setting Value' -and $row.'Setting Value' -match '^\d+$') {
        $v = [int]$row.'Setting Value'
        $success = [bool]($v -band 1)
        $failure = [bool]($v -band 2)
    } else {
        $success = $row.'Inclusion Setting' -match 'Success'
        $failure = $row.'Inclusion Setting' -match 'Failure'
    }

    [pscustomobject]@{
        Inclusion = $row.'Inclusion Setting'
        Success   = $success
        Failure   = $failure
    }
}

function Test-SubcategoryOverride1775 {
    try {
        $val = Get-ItemPropertyValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                                     -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction Stop
        return ($val -eq 1)
    } catch {
        return $false
    }
}

function Invoke-Control1775 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID 17.7.5: Ensure 'Audit Other Policy Change Events' is set to include 'Failure'"

    # --- Current state / short-circuit ---
    try {
        $before = Get-AuditState1775
    } catch {
        Write-Host "ERROR reading audit policy: $_" -ForegroundColor Red
        Write-Log  "ERROR reading current state for Control ID 17.7.5: $_"
        return
    }

    Write-Host "Current setting: $($before.Inclusion)"
    Write-Log  "Control ID 17.7.5 current setting: $($before.Inclusion)"

    if (-not (Test-SubcategoryOverride1775)) {
        $warn = "WARNING: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Subcategory audit settings may be ignored in favor of legacy category policy."
        Write-Host $warn -ForegroundColor Yellow
        Write-Log  "Control ID 17.7.5 $warn"
    }

    if ($before.Failure) {
        Write-Host "Already compliant - Failure auditing is enabled. No change made." -ForegroundColor Green
        Write-Log  "Control ID 17.7.5 already compliant ($($before.Inclusion)). Skipping."
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 17.7.5"
            return
        }
    }
    Write-Log "User approved remediation for Control ID 17.7.5: Audit Other Policy Change Events include Failure"

    # --- Apply ---
    try {
        # /failure:enable only touches the Failure flag; existing Success state is left as-is
        $out = & auditpol.exe /set /subcategory:$script:SubcategoryGuid /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
        }

        # --- Verify ---
        $after = Get-AuditState1775
        if ($after.Failure) {
            $cmdOutput = "Set '$script:SubcategoryName' to '$($after.Inclusion)' (was '$($before.Inclusion)')"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  "PASS Control ID 17.7.5: $cmdOutput"
        } else {
            throw "Verification failed - setting is '$($after.Inclusion)' after apply"
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "NOTE: Domain-joined host - a GPO with Advanced Audit Policy may override this at next refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  "Control ID 17.7.5 $gpoNote"
        }
    } catch {
        Write-Host "ERROR: $_" -ForegroundColor Red
        Write-Log  "FAIL Control ID 17.7.5 - ERROR applying remediation: $_"
    }
}