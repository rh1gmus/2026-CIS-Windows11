<#
.SYNOPSIS
    CIS 1.1.5 - Ensure 'Password must meet complexity requirements' is set to 'Enabled'.

.DESCRIPTION
    Sets the local security policy value PasswordComplexity = 1 under [System Access].
    Workflow:
      1. Export current policy and short-circuit if already compliant.
      2. Prompt for confirmation unless -Apply is $true.
      3. Apply a minimal UTF-16LE INF containing only PasswordComplexity, so no other
         policy values are rewritten.
      4. Re-export and verify the value actually landed (secedit can return 0 on failure).

    Default value: Enabled on domain members, Disabled on stand-alone workstations.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GRID: MS-00000005
    Domain note: on domain-joined machines, domain account password policy comes from the
    Default Domain Policy GPO. Local policy set here only governs local accounts and may be
    overwritten at the next Group Policy refresh.
#>

function Invoke-Control115 {
    param([bool]$Apply = $false)

    $controlId = '1.1.5'
    $title     = "Ensure 'Password must meet complexity requirements' is set to 'Enabled'"
    $key       = 'PasswordComplexity'
    $desired   = 1

    $tempDir   = 'C:\Temp'
    $exportCfg = Join-Path $tempDir 'secpol_115.cfg'
    $applyInf  = Join-Path $tempDir 'secpol_115_apply.inf'
    $verifyCfg = Join-Path $tempDir 'secpol_115_verify.cfg'
    $sdbPath   = Join-Path $tempDir 'secedit_115.sdb'

    # Reads an integer value from a secedit export; returns $null if the key is absent
    function Get-SecPolInt {
        param([string]$Path, [string]$Name)
        $line = Get-Content -Path $Path -Encoding Unicode |
            Where-Object { $_ -match "^\s*$Name\s*=" } |
            Select-Object -First 1
        if ($line) { return [int](($line -split '=', 2)[1].Trim()) }
        return $null
    }

    Write-Host "`nControl ID ${controlId}: $title"

    try {
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $msg = "WARNING Control ID ${controlId}: Host is domain-joined. Local setting affects local accounts only; Default Domain Policy governs domain accounts and GPO may override at next refresh."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }

        # --- Pre-check ---
        secedit /export /cfg $exportCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /export failed with exit code $LASTEXITCODE"
        }

        $current = Get-SecPolInt -Path $exportCfg -Name $key
        $currentText = if ($null -eq $current) { 'not defined' } else { $current }
        Write-Log "Control ID ${controlId}: Current $key = $currentText"

        if ($current -eq $desired) {
            $msg = "PASS Control ID ${controlId}: $key already set to $desired (Enabled). No change made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        # --- Confirmation ---
        if (-not $Apply) {
            $confirm = Read-Host "Current value is '$currentText'. Apply this remediation? (y/n)"
            if ($confirm -ne 'y') {
                Write-Log "User skipped remediation for Control ID $controlId"
                return
            }
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $title"

        # --- Apply (minimal INF, UTF-16LE) ---
        $inf = @(
            '[Unicode]'
            'Unicode=yes'
            '[System Access]'
            "$key = $desired"
            '[Version]'
            'signature="$CHICAGO$"'
            'Revision=1'
        )
        Set-Content -Path $applyInf -Value $inf -Encoding Unicode

        secedit /configure /db $sdbPath /cfg $applyInf /areas SECURITYPOLICY /overwrite /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /configure failed with exit code $LASTEXITCODE"
        }

        # --- Verify (exit code 0 is not proof of success) ---
        secedit /export /cfg $verifyCfg /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit verification export failed with exit code $LASTEXITCODE"
        }

        $after = Get-SecPolInt -Path $verifyCfg -Name $key
        if ($after -eq $desired) {
            $msg = "PASS Control ID ${controlId}: Set 'Password must meet complexity requirements' to Enabled ($key = $after)."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        }
        else {
            $afterText = if ($null -eq $after) { 'not defined' } else { $after }
            $msg = "FAIL Control ID ${controlId}: secedit reported success but $key = $afterText after apply."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
    finally {
        foreach ($f in @($exportCfg, $applyInf, $verifyCfg, $sdbPath, "$sdbPath.jfm")) {
            if (Test-Path $f) { Remove-Item -Path $f -Force -ErrorAction SilentlyContinue }
        }
    }
}