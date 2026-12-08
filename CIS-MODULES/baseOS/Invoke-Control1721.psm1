<#
.SYNOPSIS
    CIS 17.2.1 - Ensure 'Audit Application Group Management' is set to 'Success and Failure'.

.DESCRIPTION
    Configures the Advanced Audit Policy subcategory 'Application Group Management'
    (Account Management category) to audit Success and Failure using auditpol.exe.

    The subcategory is addressed by GUID rather than name so the /set call is
    locale-independent. The module short-circuits if the system is already compliant,
    verifies the result after applying, and warns if legacy category-level audit
    policy could override subcategory settings (see CIS 2.3.2.1).

    GPO path:
      Computer Configuration\Policies\Windows Settings\Security Settings\
      Advanced Audit Policy Configuration\Audit Policies\Account Management\
      Audit Application Group Management

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Requires elevation. On domain-joined systems, a GPO with Advanced Audit Policy
    configured will overwrite this setting at the next Group Policy refresh.
#>

function Invoke-Control1721 {
    param([bool]$Apply = $false)

    $controlId   = '17.2.1'
    $subcategory = 'Application Group Management'
    $subGuid     = '{0CCE9239-69AE-11D9-BED3-505054503030}'
    $desired     = 'Success and Failure'

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit $subcategory' is set to '$desired'"

    # --- Elevation check (auditpol requires admin) ---
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $msg = "FAIL Control ID ${controlId}: session is not elevated; auditpol requires administrator rights."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # --- Helper: read current Inclusion Setting via auditpol CSV (/r) output ---
    function Get-AuditSubcategorySetting {
        param([string]$Guid)
        $raw = & auditpol.exe /get "/subcategory:$Guid" /r 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /get failed (exit $LASTEXITCODE): $($raw -join ' ')"
        }
        $row = $raw | Where-Object { $_ -match '\S' } | ConvertFrom-Csv | Select-Object -First 1
        if (-not $row) { throw "auditpol /get returned no data for $Guid" }
        return $row.'Inclusion Setting'
    }

    try {
        # --- Legacy audit override check (CIS 2.3.2.1 dependency; warn only) ---
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
        if (-not $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
            $warn = "WARN Control ID ${controlId}: SCENoApplyLegacyAuditPolicy is not 1. Legacy category audit policy may override subcategory settings. Remediate CIS 2.3.2.1."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log $warn
        }

        # --- Current state / short-circuit ---
        $current = Get-AuditSubcategorySetting -Guid $subGuid
        Write-Log "Control ID ${controlId}: current setting for '$subcategory' = '$current'"

        if ($current -eq $desired) {
            $msg = "PASS Control ID ${controlId}: '$subcategory' already set to '$desired'. No change made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        Write-Host "Current setting: '$current' (expected '$desired')"

        # --- Confirmation ---
        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne 'y') {
                Write-Log "User skipped remediation for Control ID ${controlId}"
                return
            }
        }
        Write-Log "Remediation approved for Control ID ${controlId}: Audit $subcategory"

        # --- Apply ---
        $setOut = & auditpol.exe /set "/subcategory:$subGuid" /success:enable /failure:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed (exit $LASTEXITCODE): $($setOut -join ' ')"
        }

        # --- Verify ---
        $after = Get-AuditSubcategorySetting -Guid $subGuid
        if ($after -eq $desired) {
            $msg = "PASS Control ID ${controlId}: set '$subcategory' to '$desired' (was '$current')."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "FAIL Control ID ${controlId}: verification mismatch. Expected '$desired', found '$after'."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    }
    catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}