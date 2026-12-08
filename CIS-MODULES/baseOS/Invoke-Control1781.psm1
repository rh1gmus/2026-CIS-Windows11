<#
.SYNOPSIS
    CIS 17.8.1 - Ensure 'Audit Sensitive Privilege Use' is set to 'Success'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "Sensitive Privilege Use"
    (Privilege Use category) to audit Success only, using auditpol.exe.

    The subcategory is addressed by GUID rather than name, and the current state is read
    from the numeric "Setting Value" column of an auditpol backup, so detection and
    remediation work on non-English Windows builds.

    Setting Value map: 0 = No Auditing, 1 = Success, 2 = Failure, 3 = Success and Failure

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Dependency: Advanced Audit Policy only takes effect when
                'Audit: Force audit policy subcategory settings ... to override audit policy
                category settings' (CIS 2.3.2.1, SCENoApplyLegacyAuditPolicy = 1) is enabled.
                This module warns if it is not, but does not change it.
#>

$script:SubcategoryGuid = '{0CCE9228-69AE-11D9-BED3-505054503030}'   # Sensitive Privilege Use
$script:TargetValue     = 1                                          # Success
$script:TempDir         = 'C:\Temp'
$script:BackupFile      = Join-Path $script:TempDir 'auditpol_1781.csv'
$script:Labels          = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }

function Get-AuditSettingValue1781 {
    # Returns the numeric Setting Value for the subcategory. Throws on auditpol failure.
    try {
        New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null
        Remove-Item $script:BackupFile -Force -ErrorAction SilentlyContinue

        $out = auditpol /backup /file:"$script:BackupFile" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /backup exited with code $LASTEXITCODE. Output: $out"
        }

        $row = Import-Csv -Path $script:BackupFile |
            Where-Object { $_.'Subcategory GUID' -eq $script:SubcategoryGuid } |
            Select-Object -First 1

        # Subcategories that are not configured are omitted from the backup = No Auditing
        if (-not $row) { return 0 }
        return [int]$row.'Setting Value'
    }
    finally {
        Remove-Item $script:BackupFile -Force -ErrorAction SilentlyContinue
    }
}

function Test-AuditOverrideEnabled1781 {
    # CIS 2.3.2.1 prerequisite. Without it, legacy category policy can override subcategory settings.
    $val = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                             -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
    return ($val -eq 1)
}

function Invoke-Control1781 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID 17.8.1: Ensure 'Audit Sensitive Privilege Use' is set to 'Success'"

    # --- Prerequisite check (warn only) ---
    if (-not (Test-AuditOverrideEnabled1781)) {
        $warn = "WARN 17.8.1: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Subcategory audit settings may be overridden by legacy category policy."
        Write-Host $warn -ForegroundColor Yellow
        Write-Log $warn
    }

    # --- Current state ---
    try {
        $current = Get-AuditSettingValue1781
    } catch {
        Write-Host "ERROR reading current audit policy for 17.8.1: $_" -ForegroundColor Red
        Write-Log  "ERROR reading current audit policy for Control ID 17.8.1: $_"
        return
    }

    $currentLabel = $script:Labels[$current]
    Write-Host "Current setting: $currentLabel"
    Write-Log  "Control ID 17.8.1 current setting: $currentLabel ($current)"

    # --- Short-circuit if already compliant ---
    if ($current -eq $script:TargetValue) {
        Write-Host "Already compliant. No change made." -ForegroundColor Green
        Write-Log  "PASS Control ID 17.8.1: already set to Success. No change made."
        return
    }

    if ($current -eq 3) {
        Write-Host "Note: current setting includes Failure. Remediation will set Success only (Failure auditing disabled)." -ForegroundColor Yellow
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 17.8.1"
            return
        }
    }
    Write-Log "User approved remediation for Control ID 17.8.1: Audit Sensitive Privilege Use = Success"

    # --- Apply ---
    try {
        $out = auditpol /set /subcategory:"$script:SubcategoryGuid" /success:enable /failure:disable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set exited with code $LASTEXITCODE. Output: $out"
        }

        # --- Verify ---
        $after = Get-AuditSettingValue1781
        if ($after -eq $script:TargetValue) {
            $msg = "PASS Control ID 17.8.1: Audit Sensitive Privilege Use set to Success (was: $currentLabel)"
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        } else {
            $msg = "FAIL Control ID 17.8.1: post-apply verification read '$($script:Labels[$after])', expected 'Success'"
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }
    } catch {
        Write-Host "ERROR applying remediation for 17.8.1: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID 17.8.1: $_"
    }
}