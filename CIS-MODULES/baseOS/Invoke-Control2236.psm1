function Invoke-Control2236 {
<#
.SYNOPSIS
    CIS 2.2.36 - Ensure 'Restore files and directories' is set to 'Administrators'.

.DESCRIPTION
    Sets the SeRestorePrivilege user right assignment to contain only the built-in
    Administrators group (S-1-5-32-544), removing any other trustees such as
    Backup Operators (S-1-5-32-551).

    This is a restrictive control: unlike the deny-* rights, the SID list is
    replaced rather than merged, because any extra trustee causes the control to fail.

.PARAMETER Apply
    When $true, applies the remediation without prompting.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems

    IMPACT: Removing this right from Backup Operators or delegated service accounts
    may break backup/restore software. Validate before applying to production.

    DOMAIN NOTE: On domain-joined machines a GPO defining this user right will
    overwrite the local setting at the next policy refresh.
#>
    param([bool]$Apply = $false)

    $controlId  = '2.2.36'
    $rightName  = 'SeRestorePrivilege'
    $targetSids = '*S-1-5-32-544'   # BUILTIN\Administrators

    Write-Host "`nControl ID 2.2.36: Ensure 'Restore files and directories' is set to 'Administrators'"
    Write-Host "WARNING: This removes SeRestorePrivilege from all trustees except Administrators."
    Write-Host "         Backup Operators and any backup service accounts holding this right will lose it."

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID 2.2.36"
            return
        }
    }

    Write-Log "User approved remediation for Control ID 2.2.36: Restore files and directories"

    $tempDir  = 'C:\Temp'
    $cfgPath  = Join-Path $tempDir 'secpol_2236.cfg'
    $dbPath   = Join-Path $tempDir 'secedit_2236.sdb'
    $seLog    = Join-Path $tempDir 'secedit_2236.log'
    $verifyPath = Join-Path $tempDir 'secpol_2236_verify.cfg'

    try {
        if (-not (Test-Path $tempDir)) {
            New-Item -Path $tempDir -ItemType Directory -Force | Out-Null
        }

        # --- Export current user rights policy ---
        secedit /export /areas USER_RIGHTS /cfg $cfgPath /quiet
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /export failed with exit code $LASTEXITCODE"
        }
        if (-not (Test-Path $cfgPath)) {
            throw "secedit /export reported success but $cfgPath was not created"
        }

        # secedit writes UTF-16LE; read it back as Unicode
        $content = Get-Content -Path $cfgPath -Encoding Unicode

        $currentLine = $content | Where-Object { $_ -match "^\s*$rightName\s*=" } | Select-Object -First 1
        if ($currentLine) {
            $currentValue = ($currentLine -split '=', 2)[1].Trim()
            Write-Log "Current 2.2.36 value: $rightName = $currentValue"
        } else {
            Write-Log "Current 2.2.36 value: $rightName not present in exported policy"
        }

        # --- Replace or insert the right ---
        $newLine = "$rightName = $targetSids"

        if ($currentLine) {
            $newContent = $content | ForEach-Object {
                if ($_ -match "^\s*$rightName\s*=") { $newLine } else { $_ }
            }
        } else {
            # Right absent from export - insert under [Privilege Rights]
            if ($content -match '^\[Privilege Rights\]') {
                $newContent = $content | ForEach-Object {
                    if ($_ -match '^\[Privilege Rights\]') { $_; $newLine } else { $_ }
                }
            } else {
                $newContent = $content + @('[Privilege Rights]', $newLine)
            }
        }

        Set-Content -Path $cfgPath -Value $newContent -Encoding Unicode

        # --- Apply ---
        secedit /configure /db $dbPath /cfg $cfgPath /areas USER_RIGHTS /log $seLog /quiet
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /configure failed with exit code $LASTEXITCODE. See $seLog"
        }

        # --- Verify ---
        secedit /export /areas USER_RIGHTS /cfg $verifyPath /quiet
        if ($LASTEXITCODE -eq 0 -and (Test-Path $verifyPath)) {
            $verifyLine = Get-Content -Path $verifyPath -Encoding Unicode |
                          Where-Object { $_ -match "^\s*$rightName\s*=" } |
                          Select-Object -First 1

            if ($verifyLine) {
                $verifyValue = ($verifyLine -split '=', 2)[1].Trim()
                if ($verifyValue -eq $targetSids) {
                    $cmdOutput = "Set 'Restore files and directories' (SeRestorePrivilege) to Administrators only"
                } else {
                    $cmdOutput = "WARNING: 2.2.36 post-apply value is '$verifyValue', expected '$targetSids'"
                }
            } else {
                $cmdOutput = "WARNING: 2.2.36 - $rightName not found in policy after apply"
            }
        } else {
            $cmdOutput = "Applied 2.2.36 remediation, but verification export failed (exit code $LASTEXITCODE)"
        }

        Write-Host $cmdOutput
        Write-Log $cmdOutput
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID 2.2.36: $_"
        Write-Log "ERROR applying remediation for Control ID 2.2.36: $_"
    }
    finally {
        foreach ($f in @($cfgPath, $verifyPath, $dbPath, $seLog)) {
            if (Test-Path $f) { Remove-Item -Path $f -Force -ErrorAction SilentlyContinue }
        }
    }
}