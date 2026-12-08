<#
.SYNOPSIS
    CIS 1.2.3 - Ensure 'Allow Administrator account lockout' is set to 'Enabled'.

.DESCRIPTION
    Sets [System Access] AllowAdministratorLockout = 1 via secedit so the built-in
    Administrator account (RID 500) is subject to the Account Lockout Policy
    (1.2.1 duration, 1.2.2 threshold, 1.2.4 reset counter).

    Requires an OS patched as of 2022-10-11 (KB5020282). If the setting is not present
    in the secedit export, the OS is likely unpatched; the module still attempts the
    write and post-apply verification reports the outcome.

    Applies a minimal INF containing only this value rather than re-importing the full
    export, so no other security policy values are rewritten.

.NOTES
    Author: Rob Stark
    Date: 2026-10-19
    Project: CIS Compliance Automation for Windows Systems
    Level: L1
#>

function Invoke-Control123 {
    param([bool]$Apply = $false)

    $controlId   = '1.2.3'
    $controlName = "Ensure 'Allow Administrator account lockout' is set to 'Enabled'"
    $workDir     = 'C:\Temp'
    $exportCfg   = Join-Path $workDir 'secpol_123.cfg'
    $applyCfg    = Join-Path $workDir 'secpol_123_apply.inf'
    $verifyCfg   = Join-Path $workDir 'secpol_123_verify.cfg'
    $sdbPath     = Join-Path $workDir 'secedit_123.sdb'

    Write-Host "`nControl ID ${controlId}: $controlName"

    # Returns the integer value of a [System Access] key from a secedit export, or $null if absent
    function Get-SecValue([string]$Path, [string]$Key) {
        $line = Get-Content -Path $Path | Where-Object { $_ -match "^\s*$Key\s*=" } | Select-Object -First 1
        if ($line) { return [int](($line -split '=', 2)[1].Trim()) }
        return $null
    }

    try {
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null

        # --- Current state ---
        secedit /export /cfg $exportCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /export failed (exit code $LASTEXITCODE)" }

        $current   = Get-SecValue -Path $exportCfg -Key 'AllowAdministratorLockout'
        $threshold = Get-SecValue -Path $exportCfg -Key 'LockoutBadCount'

        if ($current -eq 1) {
            $msg = "Control ID ${controlId}: Already compliant (AllowAdministratorLockout = 1). No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        $currentDisplay = if ($null -eq $current) { 'NOT PRESENT (OS may predate KB5020282)' } else { $current }
        Write-Host "Current AllowAdministratorLockout: $currentDisplay"
        Write-Log  "Control ID ${controlId}: Current AllowAdministratorLockout = $currentDisplay"

        if ($null -eq $current) {
            Write-Warning "AllowAdministratorLockout not found in export. Verify the OS is patched for KB5020282."
        }

        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne 'y') {
                Write-Log "User skipped remediation for Control ID $controlId"
                return
            }
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $controlName"

        # Operational awareness: no practical effect until a lockout threshold exists (1.2.2)
        if ($null -eq $threshold -or $threshold -eq 0) {
            $msg = "Control ID ${controlId}: NOTE - Account lockout threshold is 0. Setting will apply but has no effect until 1.2.2 is remediated."
            Write-Warning $msg
            Write-Log $msg
        }

        # --- Apply (minimal INF, UTF-16LE required by secedit) ---
        $inf = @(
            '[Unicode]'
            'Unicode=yes'
            '[System Access]'
            'AllowAdministratorLockout = 1'
            '[Version]'
            'signature="$CHICAGO$"'
            'Revision=1'
        )
        Set-Content -Path $applyCfg -Value $inf -Encoding Unicode

        if (Test-Path $sdbPath) { Remove-Item $sdbPath -Force }
        secedit /configure /db $sdbPath /cfg $applyCfg /areas SECURITYPOLICY /quiet | Out-Null
        $applyExit = $LASTEXITCODE
        if ($applyExit -eq 3) {
            Write-Log "Control ID ${controlId}: secedit /configure returned 3 (completed with warnings) - verifying."
        } elseif ($applyExit -ne 0) {
            throw "secedit /configure failed (exit code $applyExit)"
        }

        # --- Verify (secedit can exit 0 without applying) ---
        secedit /export /cfg $verifyCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit verification export failed (exit code $LASTEXITCODE)" }

        $after = Get-SecValue -Path $verifyCfg -Key 'AllowAdministratorLockout'
        if ($after -eq 1) {
            $cmdOutput = "Control ID ${controlId}: PASS - Allow Administrator account lockout set to Enabled."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
            Write-Log  "Control ID ${controlId}: On domain-joined hosts, a GPO may override local policy at next refresh."
        } else {
            $afterDisplay = if ($null -eq $after) { 'NOT PRESENT' } else { $after }
            $cmdOutput = "Control ID ${controlId}: FAIL - Post-apply value is $afterDisplay. Check KB5020282 patch level and GPO precedence."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
    finally {
        foreach ($f in @($exportCfg, $applyCfg, $verifyCfg, $sdbPath, "$sdbPath.jfm")) {
            if (Test-Path $f) { Remove-Item $f -Force -ErrorAction SilentlyContinue }
        }
    }
}