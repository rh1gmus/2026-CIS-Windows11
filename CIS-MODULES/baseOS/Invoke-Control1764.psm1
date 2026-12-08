<#
.SYNOPSIS
    CIS 17.6.4 - Ensure 'Audit Removable Storage' is set to 'Success and Failure'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "Removable Storage" (Object Access)
    to audit both Success and Failure using auditpol.exe.

    - Subcategory is addressed by GUID so the module works on non-English OS builds.
    - Current state is read from 'auditpol /backup' (numeric "Setting Value"), which is
      locale-independent, unlike the text output of 'auditpol /get'.
    - Short-circuits if the system is already compliant.
    - Post-apply verification re-reads the policy; auditpol does not throw on failure,
      so $LASTEXITCODE is checked after every call.

    Setting Value map: 0 = No Auditing, 1 = Success, 2 = Failure, 3 = Success and Failure

.NOTES
    Author: Rob Stark
    Date: 2026-10-19
    Script Version: 1.0
    Project: CIS Compliance Automation for Windows Systems

    Dependency: Advanced audit subcategories are only honored when CIS 2.3.2.1
    ('Force audit policy subcategory settings to override audit policy category settings')
    is Enabled (HKLM\SYSTEM\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy = 1).
    This module warns if it is not set but does not change it.

    GPO: On domain-joined machines, a GPO-delivered Advanced Audit Policy (audit.csv)
    will overwrite this local setting at the next Group Policy refresh.
#>

$script:SubcategoryGuid = '{0CCE9245-69AE-11D9-BED3-505400000000}'
$script:SubcategoryName = 'Removable Storage'
$script:TargetValue     = 3
$script:SettingNames    = @{
    0 = 'No Auditing'
    1 = 'Success'
    2 = 'Failure'
    3 = 'Success and Failure'
}

function Get-AuditSettingValue1764 {
    param(
        [Parameter(Mandatory)][string]$Guid,
        [Parameter(Mandatory)][string]$BackupPath
    )

    if (Test-Path $BackupPath) { Remove-Item $BackupPath -Force }

    $out = auditpol /backup /file:"$BackupPath" 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /backup failed (exit $LASTEXITCODE): $out"
    }

    $row = Import-Csv -Path $BackupPath | Where-Object { $_.'Subcategory GUID' -eq $Guid } | Select-Object -First 1

    # Subcategory absent from the backup = not configured = No Auditing
    if (-not $row -or [string]::IsNullOrWhiteSpace($row.'Setting Value')) { return 0 }
    return [int]$row.'Setting Value'
}

function Invoke-Control1764 {
    param([bool]$Apply = $false)

    $controlId = '17.6.4'
    $tempCsv   = 'C:\Temp\auditpol_1764.csv'

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit Removable Storage' is set to 'Success and Failure'"

    try {
        # --- Dependency check: CIS 2.3.2.1 (subcategory override) ---
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
        if (-not $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
            $warn = "WARNING [$controlId]: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy category audit policy may override this subcategory setting."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log $warn
        }

        # --- Current state ---
        $current = Get-AuditSettingValue1764 -Guid $script:SubcategoryGuid -BackupPath $tempCsv
        $msg = "[$controlId] Current '$($script:SubcategoryName)' auditing: $($script:SettingNames[$current]) ($current)"
        Write-Host $msg
        Write-Log $msg

        if ($current -eq $script:TargetValue) {
            $msg = "[$controlId] PASS - already compliant. No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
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
        Write-Log "User approved remediation for Control ID ${controlId}: Audit Removable Storage"

        # --- Apply ---
        $out = auditpol /set /subcategory:"$($script:SubcategoryGuid)" /success:enable /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $out"
        }

        # --- Verify ---
        $after = Get-AuditSettingValue1764 -Guid $script:SubcategoryGuid -BackupPath $tempCsv
        if ($after -eq $script:TargetValue) {
            $msg = "[$controlId] Set 'Audit Removable Storage' to Success and Failure (verified)."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "[$controlId] FAIL - post-apply verification returned '$($script:SettingNames[$after])' ($after)."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
    finally {
        if (Test-Path $tempCsv) { Remove-Item $tempCsv -Force -ErrorAction SilentlyContinue }
    }
}