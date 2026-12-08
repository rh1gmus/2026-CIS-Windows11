<#
.SYNOPSIS
    CIS 17.5.1 - Ensure 'Audit Account Lockout' is set to include 'Failure'.

.DESCRIPTION
    Uses auditpol.exe against the subcategory GUID (locale-independent) to enable Failure
    auditing for Logon/Logoff\Account Lockout. Existing Success auditing is preserved
    ("include Failure" means Success and Failure is also compliant).

    Short-circuits if Failure is already included. Verifies post-apply by re-reading
    the subcategory with auditpol /r.

    Note: advanced audit subcategories are only honored when
    'Audit: Force audit policy subcategory settings' (CIS 2.3.2.1,
    SCENoApplyLegacyAuditPolicy = 1) is enabled. This module warns if it is not.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Control: 17.5.1 (L1)
#>

$script:SubcategoryGuid = '{0CCE9217-69AE-11D9-BED3-505054503030}'   # Account Lockout
$script:ControlId       = '17.5.1'

function Get-AuditInclusion1751 {
    $raw = auditpol /get /subcategory:"$script:SubcategoryGuid" /r 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
    }
    $row = $raw | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv | Select-Object -First 1
    if (-not $row) { throw "auditpol returned no data for $script:SubcategoryGuid" }
    return $row.'Inclusion Setting'
}

function Invoke-Control1751 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID $script:ControlId`: Ensure 'Audit Account Lockout' is set to include 'Failure'"

    try {
        $current = Get-AuditInclusion1751
        Write-Host "Current setting: $current"
        Write-Log "Control ID $script:ControlId current Account Lockout audit setting: $current"

        # Prerequisite check - legacy category policy can override subcategory settings
        $lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $force  = (Get-ItemProperty -Path $lsaKey -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
        if ($force -ne 1) {
            $warn = "WARNING: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Subcategory audit settings may be overridden by legacy category policy."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log "Control ID $script:ControlId $warn"
        }

        if ($current -match 'Failure') {
            $msg = "Control ID $script:ControlId already compliant ($current). No change made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne "y") {
                Write-Log "User skipped remediation for Control ID $script:ControlId"
                return
            }
        }
        Write-Log "User approved remediation for Control ID $script:ControlId"

        # Preserve Success if it is already on; always enable Failure
        $successArg = if ($current -match 'Success') { '/success:enable' } else { $null }
        $args1751   = @('/set', "/subcategory:$script:SubcategoryGuid", '/failure:enable')
        if ($successArg) { $args1751 += $successArg }

        $out = & auditpol.exe @args1751 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
        }

        # Post-apply verification
        $after = Get-AuditInclusion1751
        if ($after -match 'Failure') {
            $msg = "Control ID $script:ControlId PASS: Account Lockout auditing set to '$after'"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID $script:ControlId FAIL: verification read back '$after'"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: on domain-joined hosts, a GPO-defined advanced audit policy will override this at next refresh."
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID $script:ControlId`: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID $script:ControlId`: $_"
    }
}