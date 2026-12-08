<#
.SYNOPSIS
    CIS 17.5.5 - Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "Other Logon/Logoff Events" to audit both
    Success and Failure using auditpol.exe. The subcategory is addressed by GUID so the module works
    on non-English Windows builds. Current state is read from an auditpol /backup export using the
    numeric "Setting Value" column (also locale-independent):
        0 = No Auditing, 1 = Success, 2 = Failure, 3 = Success and Failure

    Covers events: 4649, 4778, 4779, 4800, 4801, 4802, 4803, 5378, 5632, 5633.

    Short-circuits (no change) if the system is already compliant.

.NOTES
    Author:  Rob Stark
    Date:    2026-10-19
    Control: 17.5.5 (L1)
    GP Path: Computer Configuration\Policies\Windows Settings\Security Settings\
             Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Other Logon/Logoff Events

    Dependency: CIS 2.3.2.1 (SCENoApplyLegacyAuditPolicy = 1). Without it, legacy category-level
    audit policy can override subcategory settings. This module warns but does not change it.
#>

$script:SubcategoryGuid = '{0CCE921C-69AE-11D9-BED3-505054503030}'   # Other Logon/Logoff Events
$script:TargetValue     = 3                                          # Success and Failure
$script:SettingNames    = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }

function Get-AuditSettingValue1755 {
    $backupFile = Join-Path $env:TEMP 'auditpol_1755.csv'
    try {
        if (Test-Path $backupFile) { Remove-Item $backupFile -Force }

        $null = auditpol /backup /file:"$backupFile" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /backup failed with exit code $LASTEXITCODE (is the session elevated?)"
        }

        $row = Import-Csv -Path $backupFile |
            Where-Object { $_.'Subcategory GUID' -eq $script:SubcategoryGuid } |
            Select-Object -First 1

        # Subcategory absent from the export = not configured = No Auditing
        if (-not $row -or [string]::IsNullOrWhiteSpace($row.'Setting Value')) { return 0 }
        return [int]$row.'Setting Value'
    }
    finally {
        if (Test-Path $backupFile) { Remove-Item $backupFile -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-Control1755 {
    param([bool]$Apply = $false)

    $controlId = '17.5.5'
    Write-Host "`nControl ID ${controlId}: Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure'"

    # --- Dependency check: 2.3.2.1 Force audit policy subcategory settings ---
    $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                            -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
    if (-not $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
        $warn = "WARNING ${controlId}: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy audit policy may override this subcategory setting."
        Write-Host $warn -ForegroundColor Yellow
        Write-Log $warn
    }

    # --- GPO awareness ---
    try {
        if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain) {
            $note = "NOTE ${controlId}: Domain-joined system. A GPO deploying Advanced Audit Policy (audit.csv) will overwrite this local setting at next refresh."
            Write-Host $note -ForegroundColor Cyan
            Write-Log $note
        }
    } catch { }

    # --- Current state ---
    try {
        $current = Get-AuditSettingValue1755
    } catch {
        Write-Host "FAIL ${controlId}: unable to read current audit policy: $_" -ForegroundColor Red
        Write-Log  "FAIL ${controlId}: unable to read current audit policy: $_"
        return
    }

    $currentName = $script:SettingNames[$current]
    Write-Host "Current setting: $currentName"
    Write-Log  "Control ID ${controlId} current setting: $currentName ($current)"

    if ($current -eq $script:TargetValue) {
        Write-Host "PASS ${controlId}: already set to 'Success and Failure'. No change made." -ForegroundColor Green
        Write-Log  "PASS ${controlId}: already compliant. No change made."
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
    Write-Log "User approved remediation for Control ID ${controlId}: Audit Other Logon/Logoff Events"

    # --- Apply + verify ---
    try {
        $out = auditpol /set /subcategory:"$script:SubcategoryGuid" /success:enable /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed with exit code ${LASTEXITCODE}: $($out -join ' ')"
        }

        $after = Get-AuditSettingValue1755
        if ($after -eq $script:TargetValue) {
            $msg = "PASS ${controlId}: 'Audit Other Logon/Logoff Events' set to 'Success and Failure' (was '$currentName')."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        } else {
            $msg = "FAIL ${controlId}: verification failed. Expected 'Success and Failure', found '$($script:SettingNames[$after])'."
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}