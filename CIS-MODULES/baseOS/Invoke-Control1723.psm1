<#
.SYNOPSIS
    CIS 17.2.3 - Ensure 'Audit User Account Management' is set to 'Success and Failure'

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory 'User Account Management' (Account Management category)
    to audit Success and Failure using auditpol.exe. The subcategory is addressed by GUID so the module works
    on non-English OS builds. Current state is checked first; compliant systems are skipped. The change is
    verified by re-reading the policy after apply, since auditpol does not throw on failure.

    Events covered include 4720, 4722-4726, 4738, 4740, 4765-4767, 4780, 4781, 4794, 5376, 5377.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Dependency: CIS 2.3.2.1 (SCENoApplyLegacyAuditPolicy = 1). Without it, legacy category-level audit
    policy can override subcategory settings.
#>

$script:SubcategoryGuid = '{0CCE9235-69AE-11D9-BED3-505054503030}'
$script:SubcategoryName = 'User Account Management'
$script:TargetSetting   = 'Success and Failure'

function Get-AuditSetting1723 {
    $raw = auditpol.exe /get /subcategory:$script:SubcategoryGuid /r 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
    }
    $row = $raw | Where-Object { $_ -and $_.ToString().Trim() } | ConvertFrom-Csv | Select-Object -First 1
    if (-not $row) { throw "auditpol returned no data for $script:SubcategoryGuid" }
    return $row.'Inclusion Setting'.Trim()
}

function Invoke-Control1723 {
    param([bool]$Apply = $false)

    $id = '17.2.3'
    Write-Host "`nControl ID ${id}: Ensure 'Audit User Account Management' is set to '$script:TargetSetting'"

    # Pre-check: short-circuit if already compliant
    try {
        $current = Get-AuditSetting1723
        Write-Host "Current setting: $current"
        Write-Log "Control ID ${id}: current '$script:SubcategoryName' audit setting = '$current'"
        if ($current -eq $script:TargetSetting) {
            Write-Host "Already compliant. No changes made." -ForegroundColor Green
            Write-Log "Control ID ${id}: already compliant, skipping"
            return
        }
    } catch {
        Write-Host "ERROR reading current state: $_" -ForegroundColor Red
        Write-Log "ERROR reading current state for Control ID ${id}: $_"
        return
    }

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID ${id}"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${id}: Audit User Account Management"

    try {
        $out = auditpol.exe /set /subcategory:$script:SubcategoryGuid /success:enable /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
        }

        # Post-apply verification
        $after = Get-AuditSetting1723
        if ($after -ne $script:TargetSetting) {
            throw "Verification failed: setting is '$after' after apply (expected '$script:TargetSetting')"
        }

        $cmdOutput = "Set '$script:SubcategoryName' audit policy to '$script:TargetSetting' (was '$current'). Verified."
        Write-Host $cmdOutput -ForegroundColor Green
        Write-Log "Control ID ${id}: $cmdOutput"

        # Dependency check: 2.3.2.1 must be enabled or legacy category policy can override subcategories
        $scen = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
        if ($scen -ne 1) {
            $warn = "WARNING: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy audit policy may override this setting."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log "Control ID ${id}: $warn"
        }

        # GPO awareness
        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "NOTE: Domain-joined. A GPO defining Advanced Audit Policy will overwrite this at next refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log "Control ID ${id}: $gpoNote"
        }
    } catch {
        Write-Host "ERROR: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${id}: $_"
    }
}