<#
.SYNOPSIS
    CIS 1.1.3 - Ensure 'Minimum password age' is set to '1 or more day(s)'.

.DESCRIPTION
    Sets the local security policy MinimumPasswordAge to 1 day using a minimal secedit INF
    (only this setting is touched). Skips if already compliant, verifies after apply by
    re-exporting policy.

    Profile: Level 1 (L1)   GRID: MS-00000003

    Domain note: on domain-joined machines this only affects LOCAL accounts. Domain account
    password policy comes from the Default Domain Policy GPO (or PSOs).

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control113 {
    param([bool]$Apply = $false)

    $controlId   = '1.1.3'
    $settingKey  = 'MinimumPasswordAge'
    $targetValue = 1
    $workDir     = 'C:\Temp'
    $exportCfg   = Join-Path $workDir 'secpol_113.cfg'
    $applyInf    = Join-Path $workDir 'secpol_113_apply.inf'
    $sdbPath     = Join-Path $workDir 'secedit_113.sdb'
    $sdbLog      = Join-Path $workDir 'secedit_113.log'

    Write-Host "`nControl ID ${controlId}: Ensure 'Minimum password age' is set to '$targetValue or more day(s)'"

    # Exports SECURITYPOLICY and returns all numeric key = value pairs as a hashtable.
    $getSystemAccess = {
        if (Test-Path $exportCfg) { Remove-Item $exportCfg -Force }
        secedit /export /cfg $exportCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /export failed (exit code $LASTEXITCODE)" }

        $values = @{}
        foreach ($line in Get-Content -Path $exportCfg -Encoding Unicode) {
            if ($line -match '^\s*(\w+)\s*=\s*(-?\d+)\s*$') {
                $values[$matches[1]] = [int]$matches[2]
            }
        }
        return $values
    }

    try {
        if (-not (Test-Path $workDir)) { New-Item -ItemType Directory -Path $workDir -Force | Out-Null }

        $policy  = & $getSystemAccess
        $current = $policy[$settingKey]
        $maxAge  = $policy['MaximumPasswordAge']

        Write-Host "Current ${settingKey}: $current day(s)"
        Write-Log  "Control ID ${controlId}: current $settingKey = $current"

        # Short-circuit if already compliant
        if ($null -ne $current -and $current -ge $targetValue) {
            $msg = "Control ID ${controlId}: already compliant ($settingKey = $current). No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
            return
        }

        # Windows rejects a minimum age that is >= a non-zero maximum age
        if ($null -ne $maxAge -and $maxAge -gt 0 -and $maxAge -le $targetValue) {
            $msg = "Control ID ${controlId}: FAIL - MaximumPasswordAge ($maxAge) must be greater than $targetValue. Remediate 1.1.2 first."
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
            return
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $msg = "Control ID ${controlId}: host is domain-joined - this change affects local accounts only; domain password policy comes from the Default Domain Policy."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log  $msg
        }

        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne 'y') {
                Write-Log "User skipped remediation for Control ID $controlId"
                return
            }
            Write-Log "User approved remediation for Control ID $controlId"
        }
        else {
            Write-Log "Applying remediation for Control ID $controlId (-Apply)"
        }

        # Minimal INF: only MinimumPasswordAge is configured. Must be UTF-16LE for secedit.
        $inf = @'
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = {0}
[Version]
signature="$CHICAGO$"
Revision=1
'@ -f $targetValue

        Set-Content -Path $applyInf -Value $inf -Encoding Unicode
        foreach ($f in $sdbPath, $sdbLog) { if (Test-Path $f) { Remove-Item $f -Force } }

        secedit /configure /db $sdbPath /cfg $applyInf /areas SECURITYPOLICY /log $sdbLog /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /configure failed (exit code $LASTEXITCODE)" }

        # Verify - secedit can return 0 without applying
        $after = (& $getSystemAccess)[$settingKey]
        if ($null -ne $after -and $after -ge $targetValue) {
            $msg = "Control ID ${controlId}: set $settingKey to $after day(s). Verified."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        }
        else {
            throw "Verification failed: $settingKey is '$after' after apply (expected >= $targetValue)"
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
        if (Test-Path $sdbLog) {
            Write-Log "secedit log for ${controlId}:`n$(Get-Content -Path $sdbLog -Raw)"
        }
    }
    finally {
        foreach ($f in $exportCfg, $applyInf, $sdbPath, $sdbLog) {
            if (Test-Path $f) { Remove-Item $f -Force -ErrorAction SilentlyContinue }
        }
    }
}