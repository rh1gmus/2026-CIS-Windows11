<#
.SYNOPSIS
    CIS Control 1.1.1 - Ensure 'Enforce password history' is set to '24 or more password(s)'.

.DESCRIPTION
    Reads the current local PasswordHistorySize via secedit export. If already compliant (>= 24),
    the control is skipped. Otherwise a minimal security template containing only
    [System Access] PasswordHistorySize is applied with secedit /configure against a fresh,
    control-scoped database, then the setting is re-exported and verified.

    Applying a minimal template (rather than patching and re-importing the full export) means
    only this one setting is touched, and it works whether the line exists in the export or not.

.PARAMETER Apply
    If $true, applies without prompting. If $false, prompts for confirmation.

.NOTES
    Author:   Rob Stark
    GRID:     MS-00000001
    Profile:  Level 1 (L1)
    Scope:    Local SAM accounts. On domain-joined systems, domain account password history is
              governed by the Default Domain Policy GPO / PSOs, not local policy.
    Related:  1.1.3 (Minimum password age) should also be applied, otherwise users can cycle
              through 24 passwords immediately to reuse an old one.
#>

$script:Control111Target = 24

function Get-Control111HistorySize {
    param([Parameter(Mandatory)][string]$CfgPath)

    if (Test-Path $CfgPath) { Remove-Item $CfgPath -Force }

    & secedit.exe /export /cfg $CfgPath /areas SECURITYPOLICY | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "secedit /export failed with exit code $LASTEXITCODE"
    }

    # Get-Content honors the UTF-16LE BOM that secedit writes
    foreach ($line in Get-Content -Path $CfgPath) {
        if ($line -match '^\s*PasswordHistorySize\s*=\s*(\d+)\s*$') {
            return [int]$Matches[1]
        }
    }
    return $null
}

function Invoke-Control111 {
    param([bool]$Apply = $false)

    $controlId  = '1.1.1'
    $target     = $script:Control111Target
    $workDir    = 'C:\Temp'
    $currentCfg = Join-Path $workDir 'secpol_111_current.cfg'
    $applyCfg   = Join-Path $workDir 'secpol_111_apply.inf'
    $verifyCfg  = Join-Path $workDir 'secpol_111_verify.cfg'
    $sdb        = Join-Path $workDir 'secedit_111.sdb'
    $jfm        = Join-Path $workDir 'secedit_111.jfm'
    $seceditLog = Join-Path $workDir 'secedit_111.log'
    $keepLog    = $false

    Write-Host "`nControl ID ${controlId}: Ensure 'Enforce password history' is set to '$target or more password(s)'"

    try {
        if (-not (Test-Path $workDir)) {
            New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $note = "NOTE ${controlId}: System is domain-joined. This sets LOCAL account policy only; domain accounts follow the Default Domain Policy / PSOs."
            Write-Host $note -ForegroundColor Yellow
            Write-Log $note
        }

        # --- Current state ---
        $current     = Get-Control111HistorySize -CfgPath $currentCfg
        $currentText = if ($null -eq $current) { 'not defined' } else { "$current" }
        Write-Host "Current PasswordHistorySize: $currentText"
        Write-Log  "Control ID ${controlId}: current PasswordHistorySize = $currentText"

        if ($null -ne $current -and $current -ge $target) {
            $msg = "Control ID ${controlId}: PASS - already compliant ($current >= $target). No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
            return
        }

        # --- Confirmation ---
        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne 'y') {
                Write-Log "User skipped remediation for Control ID $controlId"
                return
            }
            Write-Log "User approved remediation for Control ID ${controlId}: Enforce password history"
        }
        else {
            Write-Log "Remediation auto-approved (Apply=`$true) for Control ID ${controlId}: Enforce password history"
        }

        # --- Apply: minimal template, UTF-16LE (required by secedit) ---
        $template = @(
            '[Unicode]'
            'Unicode=yes'
            '[System Access]'
            "PasswordHistorySize = $target"
            '[Version]'
            'signature="$CHICAGO$"'
            'Revision=1'
        )
        $template | Set-Content -Path $applyCfg -Encoding Unicode

        foreach ($f in @($sdb, $jfm)) { if (Test-Path $f) { Remove-Item $f -Force } }

        & secedit.exe /configure /db $sdb /cfg $applyCfg /areas SECURITYPOLICY /log $seceditLog /quiet | Out-Null
        $exit = $LASTEXITCODE
        Write-Log "Control ID ${controlId}: secedit /configure exit code $exit"
        if ($exit -ne 0) {
            Write-Host "secedit /configure returned exit code $exit - verifying actual state..." -ForegroundColor Yellow
        }

        # --- Verify (exit codes are not trusted) ---
        $after = Get-Control111HistorySize -CfgPath $verifyCfg
        if ($null -ne $after -and $after -ge $target) {
            $msg = "Control ID ${controlId}: PASS - Enforce password history set to $after passwords remembered (was $currentText)."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        }
        else {
            $afterText = if ($null -eq $after) { 'not defined' } else { "$after" }
            $keepLog   = $true
            $msg = "Control ID ${controlId}: FAIL - verification read PasswordHistorySize = $afterText (expected >= $target). See $seceditLog"
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }
    }
    catch {
        $keepLog = $true
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
    finally {
        $cleanup = @($currentCfg, $applyCfg, $verifyCfg, $sdb, $jfm)
        if (-not $keepLog) { $cleanup += $seceditLog }
        foreach ($f in $cleanup) {
            if (Test-Path $f) { Remove-Item $f -Force -ErrorAction SilentlyContinue }
        }
    }
}