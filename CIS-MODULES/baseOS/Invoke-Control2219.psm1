function Invoke-Control2219 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID 2.2.19: Status of the 'Deny log on through Remote Desktop Services' setting"
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 2.2.19"
            return
        }
    }
        Write-Log "User approved remediation for Control ID 2.2.19: Deny log on through Remote Desktop Services"
        try {
            # Well-known SIDs required by the benchmark
            #   S-1-5-32-546 = Guests (built-in group)
            #   S-1-5-113    = Local account
            $requiredSids = @('*S-1-5-32-546', '*S-1-5-113')

            $tempDir = "C:\Temp"
            $cfgPath = Join-Path $tempDir "secpol_2219.cfg"
            $dbPath  = Join-Path $tempDir "secedit_2219.sdb"

            if (-not (Test-Path $tempDir)) {
                New-Item -Path $tempDir -ItemType Directory -Force | Out-Null
            }

            # Export only the user rights area
            secedit /export /areas USER_RIGHTS /cfg $cfgPath /quiet
            if (-not (Test-Path $cfgPath)) {
                throw "secedit failed to export the current security policy to $cfgPath"
            }

            # secedit writes Unicode; read/write with matching encoding or the import will fail
            $content = Get-Content -Path $cfgPath -Encoding Unicode

            # Pull any SIDs already assigned to the right so we add to it rather than overwrite it
            $existingSids = @()
            $lineFound = $false
            foreach ($line in $content) {
                if ($line -match '^\s*SeDenyRemoteInteractiveLogonRight\s*=\s*(.*)$') {
                    $lineFound = $true
                    $existingSids = ($matches[1] -split ',') |
                        ForEach-Object { $_.Trim() } |
                        Where-Object { $_ -ne '' }
                }
            }

            $mergedSids = @($existingSids + $requiredSids | Select-Object -Unique)
            $newLine = "SeDenyRemoteInteractiveLogonRight = " + ($mergedSids -join ',')

            if ($lineFound) {
                $content = $content -replace '^\s*SeDenyRemoteInteractiveLogonRight\s*=.*$', $newLine
            }
            else {
                # Right is currently unassigned - add it under [Privilege Rights]
                $updated = New-Object System.Collections.Generic.List[string]
                $sectionFound = $false
                foreach ($line in $content) {
                    $updated.Add($line)
                    if ($line -match '^\s*\[Privilege Rights\]\s*$') {
                        $updated.Add($newLine)
                        $sectionFound = $true
                    }
                }
                if (-not $sectionFound) {
                    $updated.Add("[Privilege Rights]")
                    $updated.Add($newLine)
                }
                $content = $updated.ToArray()
            }

            Set-Content -Path $cfgPath -Value $content -Encoding Unicode -Force

            secedit /configure /db $dbPath /cfg $cfgPath /areas USER_RIGHTS /quiet
            if ($LASTEXITCODE -ne 0) {
                throw "secedit /configure returned exit code $LASTEXITCODE"
            }

            gpupdate /force /target:computer | Out-Null

            Remove-Item $cfgPath -Force -ErrorAction SilentlyContinue

            $cmdOutput = "Set 'Deny log on through Remote Desktop Services' to include: $($mergedSids -join ', ')"
            Write-Host $cmdOutput
            Write-Log $cmdOutput

            # 2.2.19 operational warning - see CIS impact statement for this control
            $warning = "WARNING (2.2.19): S-1-5-113 (Local account) blocks RDP for ALL local accounts. On a non-domain-joined or cloud-hosted system this will end remote administration via local credentials."
            Write-Host $warning -ForegroundColor Yellow
            Write-Log $warning
        } catch {
            Write-Log "ERROR applying remediation for Control ID 2.2.19: $_"
}
}