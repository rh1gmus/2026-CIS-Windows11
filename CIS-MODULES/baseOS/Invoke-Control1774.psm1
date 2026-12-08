<#
.SYNOPSIS
    CIS 17.7.4 - Ensure 'Audit MPSSVC Rule-Level Policy Change' is set to 'Success and Failure'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory "MPSSVC Rule-Level Policy Change"
    (Windows Firewall rule/policy change events 4944-4958) for Success and Failure auditing
    using auditpol.exe. The subcategory is addressed by GUID so the module works on
    non-English OS builds.

    Behaviour:
      - Reads the current effective setting; skips (short-circuits) if already compliant.
      - Prompts for confirmation unless -Apply $true is passed.
      - Applies via auditpol, checks $LASTEXITCODE explicitly (auditpol does not throw).
      - Re-reads the setting after apply to verify.
      - Warns if 2.3.2.1 (SCENoApplyLegacyAuditPolicy) is not enforced, since legacy
        category-level audit policy can override subcategory settings without it.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    GPO path: Computer Configuration\Policies\Windows Settings\Security Settings\
              Advanced Audit Policy Configuration\Audit Policies\Policy Change\
              Audit MPSSVC Rule-Level Policy Change
    On domain-joined machines, a GPO-delivered Advanced Audit Policy will overwrite this
    local setting at the next Group Policy refresh.
#>

function Invoke-Control1774 {
    param([bool]$Apply = $false)

    $controlId  = '17.7.4'
    $title      = "Ensure 'Audit MPSSVC Rule-Level Policy Change' is set to 'Success and Failure'"
    $subcatGuid = '{0CCE9232-69AE-11D9-BED3-505054503030}'   # MPSSVC Rule-Level Policy Change
    $target     = 'Success and Failure'

    # Reads the effective inclusion setting for an audit subcategory (by GUID)
    $getSetting = {
        param([string]$Guid)
        $raw = & auditpol.exe /get "/subcategory:$Guid" /r 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
        }
        $row = $raw | Where-Object { $_ -and $_.ToString().Trim() } |
               ConvertFrom-Csv | Select-Object -First 1
        if (-not $row) { throw "auditpol returned no data for subcategory $Guid" }
        return $row.'Inclusion Setting'
    }

    Write-Host "`nControl ID ${controlId}: $title"

    try {
        # --- Dependency check: 2.3.2.1 Force audit policy subcategory settings ---
        $lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $sceNoLegacy = (Get-ItemProperty -Path $lsaKey -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
        if ($sceNoLegacy -ne 1) {
            $warn = "WARNING Control ID ${controlId}: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy audit categories may override this subcategory setting."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log $warn
        }

        # --- Current state / short-circuit ---
        $current = & $getSetting $subcatGuid
        Write-Host "Current setting: $current"
        Write-Log "Control ID ${controlId}: current setting is '$current'"

        if ($current -eq $target) {
            $msg = "Control ID ${controlId}: already compliant ('$target'). No change made."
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
        Write-Log "User approved remediation for Control ID ${controlId}: $title"

        # --- Apply ---
        $setOut = & auditpol.exe /set "/subcategory:$subcatGuid" /success:enable /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($setOut -join ' ')"
        }

        # --- Verify ---
        $after = & $getSetting $subcatGuid
        if ($after -eq $target) {
            $cmdOutput = "Set 'Audit MPSSVC Rule-Level Policy Change' to '$target' (was '$current'). Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log "Control ID ${controlId}: $cmdOutput"
        } else {
            $fail = "FAIL Control ID ${controlId}: verification mismatch. Expected '$target', found '$after'."
            Write-Host $fail -ForegroundColor Red
            Write-Log $fail
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}