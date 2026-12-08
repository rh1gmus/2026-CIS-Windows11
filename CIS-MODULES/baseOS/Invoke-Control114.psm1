<#
.SYNOPSIS
    CIS 1.1.4 - Ensure 'Minimum password length' is set to '14 or more character(s)'.

.DESCRIPTION
    Reads the current local MinimumPasswordLength via secedit export. If already >= 14 the control
    short-circuits (an intentionally higher value is never lowered). Otherwise it applies a minimal
    Unicode INF containing only [System Access] MinimumPasswordLength, then re-exports to verify.

    Values above 14 require CIS 1.1.6 ('Relax minimum password length limits') to be enabled first,
    otherwise the OS will reject/ignore them.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GRID: MS-00000004
#>

# Target length. CIS minimum is 14; raise only if 1.1.6 (RelaxMinimumPasswordLengthLimits) is applied.
$script:MinPasswordLength114 = 14

function Get-MinPasswordLength114 {
    param([string]$CfgPath)
    $line = Get-Content -Path $CfgPath -Encoding Unicode |
        Where-Object { $_ -match '^\s*MinimumPasswordLength\s*=' } |
        Select-Object -First 1
    if ($line -and $line -match '=\s*(\d+)') { return [int]$matches[1] }
    return $null
}

function Invoke-Control114 {
    param([bool]$Apply = $false)

    $target    = $script:MinPasswordLength114
    $workDir   = 'C:\Temp'
    $exportCfg = Join-Path $workDir 'secpol_114.cfg'
    $applyCfg  = Join-Path $workDir 'secpol_114_apply.cfg'
    $verifyCfg = Join-Path $workDir 'secpol_114_verify.cfg'
    $sdb       = Join-Path $workDir 'secedit_114.sdb'

    Write-Host "`nControl ID 1.1.4: Ensure 'Minimum password length' is set to '14 or more character(s)'"

    if ($target -lt 14) {
        Write-Host "FAIL: Configured target ($target) is below the CIS minimum of 14. No changes made." -ForegroundColor Red
        Write-Log  "FAIL Control ID 1.1.4: configured target $target is below CIS minimum 14. No changes made."
        return
    }
    if ($target -gt 14) {
        Write-Host "NOTE: Target $target exceeds 14 - requires control 1.1.6 (Relax minimum password length limits)." -ForegroundColor Yellow
        Write-Log  "Control ID 1.1.4: target $target > 14, dependent on 1.1.6 being applied."
    }

    try {
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null

        # Domain awareness: local policy only governs local accounts on domain members
        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $msg = "NOTE: Host is domain-joined. Domain account password length is governed by the Default Domain Policy; this sets local accounts only."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log  "Control ID 1.1.4: $msg"
        }

        # --- Audit current state ---
        secedit /export /cfg $exportCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /export failed with exit code $LASTEXITCODE" }

        $current = Get-MinPasswordLength114 -CfgPath $exportCfg
        $currentText = if ($null -eq $current) { 'not defined' } else { $current }
        Write-Host "Current MinimumPasswordLength: $currentText"
        Write-Log  "Control ID 1.1.4: current MinimumPasswordLength = $currentText"

        if ($null -ne $current -and $current -ge 14) {
            Write-Host "PASS: Already compliant ($current >= 14). No changes made." -ForegroundColor Green
            Write-Log  "PASS Control ID 1.1.4: already compliant ($current). Skipped."
            return
        }

        # --- Confirm ---
        if (-not $Apply) {
            $confirm = Read-Host "Set minimum password length from $currentText to $target? (y/n)"
            if ($confirm -ne 'y') {
                Write-Log "User skipped remediation for Control ID 1.1.4"
                return
            }
        }
        Write-Log "User approved remediation for Control ID 1.1.4: Minimum password length -> $target"

        # --- Apply minimal INF (only this setting) ---
        $inf = @(
            '[Unicode]'
            'Unicode=yes'
            '[System Access]'
            "MinimumPasswordLength = $target"
            '[Version]'
            'signature="$CHICAGO$"'
            'Revision=1'
        )
        Set-Content -Path $applyCfg -Value $inf -Encoding Unicode

        if (Test-Path $sdb) { Remove-Item $sdb -Force }
        secedit /configure /db $sdb /cfg $applyCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /configure failed with exit code $LASTEXITCODE" }

        # --- Verify (secedit can exit 0 without applying) ---
        secedit /export /cfg $verifyCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit verification export failed with exit code $LASTEXITCODE" }

        $after = Get-MinPasswordLength114 -CfgPath $verifyCfg
        if ($after -eq $target) {
            $cmdOutput = "PASS: Minimum password length set to $target characters (verified)."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  "Control ID 1.1.4: $cmdOutput"
        } else {
            $cmdOutput = "FAIL: Verification mismatch. Expected $target, found '$after'."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  "Control ID 1.1.4: $cmdOutput"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID 1.1.4: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID 1.1.4: $_"
    } finally {
        foreach ($f in @($exportCfg, $applyCfg, $verifyCfg)) {
            if (Test-Path $f) { Remove-Item $f -Force -ErrorAction SilentlyContinue }
        }
        Get-ChildItem -Path $workDir -Filter 'secedit_114.*' -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
}