function Invoke-Control227 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID 2.2.7: Ensure 'Back up files and directories' is set to 'Administrators'"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 2.2.7"
            return
        }
    }

    Write-Log "User approved remediation for Control ID 2.2.7: Back up files and directories"

    try {
        $workDir = "C:\Temp"
        if (-not (Test-Path $workDir)) {
            New-Item -Path $workDir -ItemType Directory -Force | Out-Null
        }

        $cfgPath = Join-Path $workDir "secpol_227.cfg"
        $dbPath  = Join-Path $workDir "secedit_227.sdb"
        $desired = "SeBackupPrivilege = *S-1-5-32-544"

        # Export the current user rights assignments
        secedit /export /areas USER_RIGHTS /cfg $cfgPath | Out-Null

        $content = Get-Content -Path $cfgPath

        # Log what the privilege currently looks like before we change it
        $current = $content | Where-Object { $_ -match '^\s*SeBackupPrivilege\s*=' }
        if ($current) {
            Write-Log "Current value for Control ID 2.2.7: $($current.Trim())"
        } else {
            Write-Log "SeBackupPrivilege not currently defined in local policy for Control ID 2.2.7"
        }

        if ($current) {
            # Overwrite the existing assignment with Administrators only
            $content = $content -replace '^\s*SeBackupPrivilege\s*=.*', $desired
        } else {
            # Privilege line is absent, insert it under [Privilege Rights]
            $rebuilt = New-Object System.Collections.Generic.List[string]
            $inserted = $false
            foreach ($line in $content) {
                $rebuilt.Add($line)
                if (-not $inserted -and $line -match '^\[Privilege Rights\]') {
                    $rebuilt.Add($desired)
                    $inserted = $true
                }
            }
            if (-not $inserted) {
                $rebuilt.Add("[Privilege Rights]")
                $rebuilt.Add($desired)
            }
            $content = $rebuilt
        }

        # secedit templates must be Unicode
        Set-Content -Path $cfgPath -Value $content -Encoding Unicode

        secedit /configure /db $dbPath /cfg $cfgPath /areas USER_RIGHTS | Out-Null

        $cmdOutput = "Set 'Back up files and directories' (SeBackupPrivilege) to Administrators (S-1-5-32-544) only"
        Write-Host $cmdOutput
        Write-Log $cmdOutput

        # Verify the applied state
        $verifyPath = Join-Path $workDir "secpol_227_verify.cfg"
        secedit /export /areas USER_RIGHTS /cfg $verifyPath | Out-Null
        $applied = (Get-Content -Path $verifyPath | Where-Object { $_ -match '^\s*SeBackupPrivilege\s*=' })
        if ($applied) {
            Write-Log "Verified value for Control ID 2.2.7: $($applied.Trim())"
        } else {
            Write-Log "WARNING: SeBackupPrivilege not found after remediation for Control ID 2.2.7"
        }

        Remove-Item -Path $cfgPath, $verifyPath, $dbPath -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Log "ERROR applying remediation for Control ID 2.2.7: $_"
    }
}