function Invoke-Control222 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID 2.2.2: Status of the 'Access this computer from the network' user right assignment"
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 2.2.2"
            return
        }
    }
        Write-Log "User approved remediation for Control ID 2.2.2: Access this computer from the network"
        try {
            $tempDir = "C:\Temp"
            if (-not (Test-Path $tempDir)) {
                New-Item -Path $tempDir -ItemType Directory -Force | Out-Null
            }

            $cfgPath = "$tempDir\secpol_222.cfg"
            $dbPath  = "$tempDir\secedit_222.sdb"

            # Administrators = S-1-5-32-544 | Remote Desktop Users = S-1-5-32-555
            $desired = "SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-32-555"

            secedit /export /cfg $cfgPath /areas USER_RIGHTS | Out-Null

            $content = Get-Content $cfgPath
            if ($content -match '^SeNetworkLogonRight') {
                $content = $content -replace '^SeNetworkLogonRight\s*=.*', $desired
            } else {
                $content = $content -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$desired"
            }
            $content | Set-Content -Path $cfgPath -Encoding Unicode

            secedit /configure /db $dbPath /cfg $cfgPath /areas USER_RIGHTS | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "secedit /configure returned exit code $LASTEXITCODE"
            }

            gpupdate /force | Out-Null
            Remove-Item $cfgPath -Force -ErrorAction SilentlyContinue
            Remove-Item $dbPath -Force -ErrorAction SilentlyContinue

            $cmdOutput = "Set 'Access this computer from the network' to Administrators, Remote Desktop Users"
            Write-Host $cmdOutput
            Write-Log $cmdOutput
        } catch {
            Write-Log "ERROR applying remediation for Control ID 2.2.2: $_"
    }
}