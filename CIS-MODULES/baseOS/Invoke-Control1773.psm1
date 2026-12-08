<#
.SYNOPSIS
    CIS 17.7.3 - Ensure 'Audit Authorization Policy Change' is set to include 'Success'.

.DESCRIPTION
    Enables Success auditing for the Advanced Audit Policy subcategory
    'Authorization Policy Change' (events 4703, 4704, 4705, 4670, 4911, 4913).

    - Uses the subcategory GUID rather than its name, so it works on non-English OS builds.
    - Uses "include" semantics: an existing Failure setting is preserved
      (No Auditing -> Success, Failure -> Success and Failure).
    - Short-circuits if Success is already included.
    - Verifies after apply by re-reading auditpol, since the exit code alone is not trusted.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\
             Advanced Audit Policy Configuration\Audit Policies\Policy Change\
             Audit Authorization Policy Change
    Depends: CIS 2.3.2.1 (SCENoApplyLegacyAuditPolicy = 1). Without it, legacy
             category-level audit policy can override subcategory settings.
#>

$script:Guid1773 = '{0CCE9231-69AE-11D9-BED3-505054503030}'   # Authorization Policy Change

function Get-AuditInclusion1773 {
    # /r returns CSV: Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
    $raw = & auditpol.exe /get "/subcategory:$($script:Guid1773)" /r 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
    }
    $row = $raw | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv | Select-Object -First 1
    if (-not $row) { throw "auditpol /get returned no data for subcategory $($script:Guid1773)" }
    return $row.'Inclusion Setting'
}

function Invoke-Control1773 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID 17.7.3: Ensure 'Audit Authorization Policy Change' is set to include 'Success'"

    # auditpol requires elevation
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        $msg = "FAIL Control ID 17.7.3: Must run elevated (auditpol requires Administrator)."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # Dependency warning: legacy audit policy can override subcategory settings
    $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
        -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
    if ($null -eq $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
        $msg = "WARNING Control ID 17.7.3: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy audit policy may override this subcategory."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
    }

    # Current state / short-circuit
    try {
        $current = Get-AuditInclusion1773
    } catch {
        Write-Log "ERROR reading current state for Control ID 17.7.3: $_"
        Write-Host "ERROR: $_" -ForegroundColor Red
        return
    }

    Write-Host "Current setting: $current"
    Write-Log "Control ID 17.7.3 current inclusion setting: $current"

    if ($current -match 'Success') {
        $msg = "Control ID 17.7.3 already compliant ($current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 17.7.3"
            return
        }
    }
    Write-Log "User approved remediation for Control ID 17.7.3: Audit Authorization Policy Change"

    try {
        # Enable Success only; leave Failure as-is (include semantics)
        $out = & auditpol.exe /set "/subcategory:$($script:Guid1773)" /success:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($out -join ' ')"
        }

        # Verify
        $after = Get-AuditInclusion1773
        if ($after -match 'Success') {
            $msg = "PASS Control ID 17.7.3: Audit Authorization Policy Change set to '$after' (was '$current')."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "FAIL Control ID 17.7.3: auditpol reported success but verification shows '$after'."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: on domain-joined hosts, a GPO Advanced Audit Policy may override this at the next GP refresh."
    } catch {
        Write-Log "ERROR applying remediation for Control ID 17.7.3: $_"
        Write-Host "ERROR: $_" -ForegroundColor Red
    }
}
