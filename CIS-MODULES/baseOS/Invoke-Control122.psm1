<#
.SYNOPSIS
    CIS 1.2.2 - Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0'.

.DESCRIPTION
    Sets the local security policy value LockoutBadCount via secedit using a minimal, control-scoped
    INF template (only [System Access] LockoutBadCount is applied, so no other policy is re-written).
    Short-circuits if the current value is already compliant (1-5). Verifies the result by re-export.

    Note: On domain-joined machines, account lockout policy for DOMAIN accounts comes from the
    Default Domain Policy GPO. This module only affects the local SAM (local accounts), and a
    GPO-sourced value may override it at the next Group Policy refresh.

.NOTES
    Author: Rob Stark
    Control: 1.2.2 (L1) - GRID MS-00000009
    Project: CIS Compliance Automation for Windows Systems
#>

# Operator-configurable. CIS requires 1-5 (0 disables lockout and is non-compliant).
$script:LockoutThreshold122 = 5

function Get-SeceditValue122 {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Key
    )
    # secedit exports are UTF-16LE with BOM; Get-Content detects this automatically.
    $line = Get-Content -Path $Path | Where-Object { $_ -match "^\s*$Key\s*=\s*(-?\d+)\s*$" } | Select-Object -First 1
    if ($line -and $line -match "=\s*(-?\d+)") { return [int]$matches[1] }
    return $null
}

function Invoke-Control122 {
    param([bool]$Apply = $false)

    $workDir   = 'C:\Temp'
    $exportCfg = Join-Path $workDir 'secpol_122_export.cfg'
    $applyInf  = Join-Path $workDir 'secpol_122.inf'
    $sdb       = Join-Path $workDir 'secedit_122.sdb'
    $verifyCfg = Join-Path $workDir 'secpol_122_verify.cfg'
    $desired   = $script:LockoutThreshold122

    Write-Host "`nControl ID 1.2.2: Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0'"

    # Guard against a bad operator-supplied value
    if ($desired -lt 1 -or $desired -gt 5) {
        $msg = "FAIL Control ID 1.2.2: configured threshold '$desired' is outside the compliant range (1-5). No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    New-Item -ItemType Directory -Path $workDir -Force | Out-Null

    try {
        # Clean any leftovers from a previous interrupted run
        Remove-Item $exportCfg, $applyInf, $sdb, $verifyCfg -Force -ErrorAction SilentlyContinue

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $warn = "Control ID 1.2.2: Machine is domain-joined. This sets LOCAL account lockout only; domain accounts follow the Default Domain Policy, and GPO may override this value."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log "WARNING $warn"
        }

        # --- Current state ---
        secedit /export /cfg $exportCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /export failed with exit code $LASTEXITCODE" }

        $current = Get-SeceditValue122 -Path $exportCfg -Key 'LockoutBadCount'
        Write-Log "Control ID 1.2.2: Current LockoutBadCount = $current"

        if ($null -ne $current -and $current -ge 1 -and $current -le 5) {
            $msg = "Control ID 1.2.2: Already compliant (LockoutBadCount = $current). Skipping."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        Write-Host "Current value: $current  ->  Target value: $desired"

        # --- Confirmation ---
        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne "y") {
                Write-Log "User skipped remediation for Control ID 1.2.2"
                return
            }
        }
        Write-Log "User approved remediation for Control ID 1.2.2: Account lockout threshold"

        # --- Apply (minimal INF, UTF-16LE required by secedit) ---
        $inf = @"
[Unicode]
Unicode=yes
[System Access]
LockoutBadCount = $desired
[Version]
signature="`$CHICAGO`$"
Revision=1
"@
        Set-Content -Path $applyInf -Value $inf -Encoding Unicode

        secedit /configure /db $sdb /cfg $applyInf /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /configure failed with exit code $LASTEXITCODE" }

        # --- Verify (secedit can return 0 without applying) ---
        secedit /export /cfg $verifyCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit verification export failed with exit code $LASTEXITCODE" }

        $after = Get-SeceditValue122 -Path $verifyCfg -Key 'LockoutBadCount'
        if ($after -ne $desired) {
            throw "Verification failed: expected LockoutBadCount = $desired, found '$after'"
        }

        $cmdOutput = "Set Account lockout threshold to $desired invalid logon attempts (verified)."
        Write-Host $cmdOutput -ForegroundColor Green
        Write-Log $cmdOutput
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID 1.2.2: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID 1.2.2: $_"
    }
    finally {
        Remove-Item $exportCfg, $applyInf, $sdb, $verifyCfg -Force -ErrorAction SilentlyContinue
    }
}