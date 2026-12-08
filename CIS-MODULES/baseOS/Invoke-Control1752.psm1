<#
.SYNOPSIS
    CIS 17.5.2 - Ensure 'Audit Group Membership' is set to include 'Success'.

.DESCRIPTION
    Enables Success auditing for the Logon/Logoff > Group Membership advanced audit subcategory.
    "Include Success" semantics: any existing Failure auditing is preserved (merge, not replace).

    The subcategory is addressed by GUID rather than name so the module works on non-English builds.

    Prerequisite awareness: advanced audit subcategories only take effect if
    'Audit: Force audit policy subcategory settings ... to override audit policy category settings'
    (CIS 2.3.2.1, SCENoApplyLegacyAuditPolicy = 1) is enabled. This module warns if it is not,
    but does not change it - that belongs to its own control module.

.PARAMETER Apply
    If $true, applies the remediation without prompting.

.NOTES
    Author: Rob Stark
    Control: 17.5.2 (L1)
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control1752 {
    param([bool]$Apply = $false)

    $controlId    = '17.5.2'
    $controlName  = "Audit Group Membership includes 'Success'"
    $subcatGuid   = '{0CCE9249-69AE-11D9-BED3-505054503030}'   # Logon/Logoff > Group Membership

    Write-Host "`nControl ID ${controlId}: $controlName"

    # --- Helper: read current setting value (0=None, 1=Success, 2=Failure, 3=Success+Failure) ---
    function Get-AuditSettingValue {
        $raw = & auditpol.exe /get /subcategory:$subcatGuid /r 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
        }
        $row = $raw | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv | Select-Object -First 1
        if (-not $row) { throw "auditpol returned no data for $subcatGuid" }

        # 'Setting Value' is the last CSV column; index by position in case headers are localized
        $value = ($row.PSObject.Properties | Select-Object -Last 1).Value
        if ($value -notmatch '^\d+$') { throw "Unexpected auditpol output: $($raw -join ' ')" }
        return [int]$value
    }

    function ConvertTo-AuditLabel([int]$v) {
        switch ($v) { 0 {'No Auditing'} 1 {'Success'} 2 {'Failure'} 3 {'Success and Failure'} default {"Unknown ($v)"} }
    }

    try {
        # --- Elevation check: auditpol requires admin ---
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            $msg = "FAIL: Control ID $controlId requires an elevated session. No changes made."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            return
        }

        # --- Prerequisite warning (2.3.2.1) ---
        $lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $scen   = (Get-ItemProperty -Path $lsaKey -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
        if ($scen -ne 1) {
            $msg = "WARNING: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy category audit policy may override subcategory settings."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: $msg"
        }

        # --- Local GPO audit.csv warning: it will re-apply on gpupdate and can revert this change ---
        $auditCsv = "$env:SystemRoot\System32\GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv"
        if (Test-Path $auditCsv) {
            $msg = "NOTE: Local GPO advanced audit policy exists ($auditCsv). If it defines Group Membership, it will override this setting at next policy refresh."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: $msg"
        }

        # --- Current state / short-circuit ---
        $current = Get-AuditSettingValue
        Write-Host "Current setting: $(ConvertTo-AuditLabel $current)"
        Write-Log "Control ID ${controlId}: current setting = $(ConvertTo-AuditLabel $current)"

        if ($current -band 1) {
            $msg = "Control ID ${controlId} already compliant (includes Success). No changes made."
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
        Write-Log "User approved remediation for Control ID ${controlId}: $controlName"

        # --- Apply: enable Success only; Failure flag left untouched ---
        $out = & auditpol.exe /set /subcategory:$subcatGuid /success:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
        }

        # --- Verify ---
        $after = Get-AuditSettingValue
        if ($after -band 1) {
            $msg = "Set Audit Group Membership to '$(ConvertTo-AuditLabel $after)'. Verified."
            Write-Host $msg -ForegroundColor Green
            Write-Log "Control ID ${controlId}: $msg"
        }
        else {
            $msg = "FAIL: Control ID $controlId verification failed. Setting is '$(ConvertTo-AuditLabel $after)'."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}