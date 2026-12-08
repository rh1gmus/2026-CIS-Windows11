<#
.SYNOPSIS
    CIS 17.9.4 - Ensure 'Audit Security System Extension' is set to include 'Success'.

.DESCRIPTION
    Enables Success auditing for the Advanced Audit Policy subcategory
    System > Security System Extension (events 4610, 4611, 4614, 4622, 4697).

    - Uses the subcategory GUID rather than its display name, so it works on
      non-English OS builds.
    - Reads state via 'auditpol /backup' and the numeric 'Setting Value'
      column (0=None, 1=Success, 2=Failure, 3=Both) instead of parsing
      localized text.
    - "Include Success" semantics: only Success is enabled; an existing
      Failure setting is left untouched.
    - Short-circuits if Success is already included.
    - Warns (does not remediate) if 2.3.2.1 'Force audit policy subcategory
      settings' (SCENoApplyLegacyAuditPolicy) is not enabled, since legacy
      category-level policy can override this subcategory.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Control: 17.9.4 (L1)
#>

$script:SubcategoryGuid = '{0CCE9211-69AE-11D9-BED3-505054503030}'
$script:SubcategoryName = 'Security System Extension'
$script:TempBackup      = 'C:\Temp\auditpol_1794.csv'

function Get-AuditSettingValue1794 {
    # Returns the numeric audit setting for the subcategory: 0=None, 1=Success, 2=Failure, 3=Success+Failure
    try {
        if (Test-Path $script:TempBackup) { Remove-Item $script:TempBackup -Force }

        $out = & auditpol.exe /backup /file:"$script:TempBackup" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /backup failed (exit $LASTEXITCODE): $out"
        }

        $row = Import-Csv -Path $script:TempBackup |
            Where-Object { $_.'Subcategory GUID' -eq $script:SubcategoryGuid } |
            Select-Object -First 1

        if (-not $row -or [string]::IsNullOrWhiteSpace($row.'Setting Value')) { return 0 }
        return [int]$row.'Setting Value'
    }
    finally {
        Remove-Item $script:TempBackup -Force -ErrorAction SilentlyContinue
    }
}

function Format-AuditSetting1794 {
    param([int]$Value)
    switch ($Value) {
        0       { 'No Auditing' }
        1       { 'Success' }
        2       { 'Failure' }
        3       { 'Success and Failure' }
        default { "Unknown ($Value)" }
    }
}

function Invoke-Control1794 {
    param([bool]$Apply = $false)

    $controlId = '17.9.4'
    Write-Host "`nControl ID ${controlId}: Ensure 'Audit $script:SubcategoryName' is set to include 'Success'"

    # --- Dependency check: 2.3.2.1 Force audit policy subcategory settings ---
    $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
        -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
    if (-not $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
        $msg = "WARNING Control ID ${controlId}: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy category audit policy may override this subcategory setting."
        Write-Warning $msg
        Write-Log $msg
    }

    # --- Pre-check ---
    try {
        $current = Get-AuditSettingValue1794
    } catch {
        $msg = "ERROR reading audit policy for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    $currentText = Format-AuditSetting1794 $current
    Write-Host "Current setting: $currentText"
    Write-Log "Control ID ${controlId}: current setting is '$currentText'"

    if ($current -band 1) {
        $msg = "PASS Control ID ${controlId}: Success auditing already included. No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit $script:SubcategoryName (include Success)"

    # --- Apply ---
    try {
        $out = & auditpol.exe /set /subcategory:"$script:SubcategoryGuid" /success:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $out"
        }

        # --- Verify ---
        $after     = Get-AuditSettingValue1794
        $afterText = Format-AuditSetting1794 $after

        if ($after -band 1) {
            $msg = "PASS Control ID ${controlId}: '$script:SubcategoryName' changed from '$currentText' to '$afterText'"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "FAIL Control ID ${controlId}: auditpol reported success but verification shows '$afterText'"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        # --- GPO awareness ---
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.PartOfDomain) {
            $msg = "NOTE Control ID ${controlId}: Domain-joined. A GPO defining Advanced Audit Policy will override this local setting at next refresh."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}