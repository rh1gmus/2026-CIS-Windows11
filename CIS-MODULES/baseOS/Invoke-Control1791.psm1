<#
.SYNOPSIS
    CIS 17.9.1 - Ensure 'Audit IPsec Driver' is set to 'Success and Failure'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "IPsec Driver" (System category)
    to audit Success and Failure using auditpol.exe.

    - Subcategory is addressed by GUID, not name, so the module works on non-English OS builds.
    - Short-circuits (no change) if the system is already compliant.
    - Verifies the setting after apply by re-querying auditpol.
    - Warns if 'Force audit policy subcategory settings...' (CIS 2.3.2.1,
      SCENoApplyLegacyAuditPolicy) is not enabled, since legacy category-level
      audit policy can otherwise override subcategory settings.

.PARAMETER Apply
    If $true, applies the remediation without prompting.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Control: 17.9.1 (L1)
    Events covered: 4960-4963, 4965, 5478-5480, 5483-5485
#>

$script:SubcategoryGuid1791 = '{0CCE9213-69AE-11D9-BED3-505054503030}'   # IPsec Driver
$script:DesiredSetting1791  = 'Success and Failure'

function Get-AuditSetting1791 {
    $raw = & auditpol.exe /get "/subcategory:$script:SubcategoryGuid1791" /r 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
    }
    $row = $raw | Where-Object { $_ -and $_.ToString().Trim() } | ConvertFrom-Csv | Select-Object -First 1
    if (-not $row -or -not $row.'Inclusion Setting') {
        throw "Unable to parse auditpol output: $($raw -join ' ')"
    }
    return $row.'Inclusion Setting'.Trim()
}

function Test-SubcategoryOverride1791 {
    # CIS 2.3.2.1 - subcategory settings only reliably apply when this is 1
    $val = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
    return ($val -eq 1)
}

function Invoke-Control1791 {
    param([bool]$Apply = $false)

    $controlId = '17.9.1'
    Write-Host "`nControl ID ${controlId}: Ensure 'Audit IPsec Driver' is set to 'Success and Failure'"

    # --- Pre-check ---
    try {
        $current = Get-AuditSetting1791
    } catch {
        Write-Host "ERROR reading current audit setting: $_" -ForegroundColor Red
        Write-Log "ERROR reading current setting for Control ID ${controlId}: $_"
        return
    }

    Write-Host "Current setting: $current"
    Write-Log "Control ID ${controlId}: current 'IPsec Driver' audit setting = '$current'"

    if ($current -eq $script:DesiredSetting1791) {
        Write-Host "Already compliant. No changes made." -ForegroundColor Green
        Write-Log "PASS Control ID ${controlId}: already compliant, skipping"
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID ${controlId}"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit IPsec Driver"

    # --- Apply ---
    try {
        $setOut = & auditpol.exe /set "/subcategory:$script:SubcategoryGuid1791" /success:enable /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($setOut -join ' ')"
        }

        # --- Verify ---
        $after = Get-AuditSetting1791
        if ($after -eq $script:DesiredSetting1791) {
            $msg = "Set 'Audit IPsec Driver' to '$after'"
            Write-Host $msg -ForegroundColor Green
            Write-Log "PASS Control ID ${controlId}: $msg"
        } else {
            $msg = "Verification failed: expected '$($script:DesiredSetting1791)', found '$after'"
            Write-Host $msg -ForegroundColor Red
            Write-Log "FAIL Control ID ${controlId}: $msg"
        }

        # --- Dependency warning ---
        if (-not (Test-SubcategoryOverride1791)) {
            $warn = "WARNING: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy category audit policy may override this subcategory setting."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: $warn"
        }
    } catch {
        Write-Host "ERROR applying remediation: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}