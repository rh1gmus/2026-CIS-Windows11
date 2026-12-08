<#
.SYNOPSIS
    CIS 2.3.11.5 - Ensure 'Network security: Force logoff when logon hours expire' is set to 'Enabled'.

.DESCRIPTION
    Sets the local security policy [System Access] ForceLogoffWhenHourExpire = 1 via secedit.
    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\
             Security Options\Network security: Force logoff when logon hours expire
    This is a security template (secedit) setting, not a direct registry value.
    Short-circuits if already compliant. Verifies the value after applying.
    Related: CIS 2.3.9.4 (Microsoft network server: Disconnect clients when logon hours expire).

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: None - this is the default behavior. SMB sessions are disconnected when a user's logon hours expire.
#>

function Get-Control23115Value {
    $exportFile = Join-Path $env:TEMP ("cis_2.3.11.5_export_{0}.inf" -f [guid]::NewGuid())
    try {
        & secedit.exe /export /cfg $exportFile /areas SECURITYPOLICY /quiet | Out-Null
        if (-not (Test-Path $exportFile)) { return $null }
        $line = Get-Content -Path $exportFile -ErrorAction Stop |
            Where-Object { $_ -match '^\s*ForceLogoffWhenHourExpire\s*=' } |
            Select-Object -First 1
        if ($null -eq $line) { return $null }
        return [int](($line -split '=', 2)[1].Trim())
    } catch {
        return $null
    } finally {
        if (Test-Path $exportFile) { Remove-Item -Path $exportFile -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-Control23115 {
    param([bool]$Apply = $false)

    $controlId   = '2.3.11.5'
    $title       = "Ensure 'Network security: Force logoff when logon hours expire' is set to 'Enabled'"
    $settingName = 'ForceLogoffWhenHourExpire'
    $targetValue = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    $current = Get-Control23115Value

    if ($current -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($settingName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current: $settingName = $currentDisplay | Target: $targetValue"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $settingName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $title"
    } else {
        Write-Log "Auto-applying remediation for Control ID ${controlId} (-Apply)"
    }

    # --- Apply ---
    $guid    = [guid]::NewGuid()
    $infFile = Join-Path $env:TEMP "cis_2.3.11.5_apply_$guid.inf"
    $sdbFile = Join-Path $env:TEMP "cis_2.3.11.5_apply_$guid.sdb"
    $logFile = Join-Path $env:TEMP "cis_2.3.11.5_apply_$guid.log"

    try {
        $inf = @(
            '[Unicode]'
            'Unicode=yes'
            '[System Access]'
            "$settingName = $targetValue"
            '[Version]'
            'signature="$CHICAGO$"'
            'Revision=1'
        )
        Set-Content -Path $infFile -Value $inf -Encoding Unicode -ErrorAction Stop

        & secedit.exe /configure /db $sdbFile /cfg $infFile /areas SECURITYPOLICY /log $logFile /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Log "Control ID ${controlId}: secedit /configure returned exit code $LASTEXITCODE"
        }

        # --- Verify ---
        $verified = Get-Control23115Value

        if ($verified -eq $targetValue) {
            $msg = "Control ID ${controlId}: Set $settingName = $verified (Enabled). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $verifiedDisplay = if ($null -eq $verified) { '<not set>' } else { $verified }
            $msg = "Control ID ${controlId}: Verification FAILED. $settingName = $verifiedDisplay"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    } finally {
        foreach ($f in @($infFile, $sdbFile, $logFile)) {
            if (Test-Path $f) { Remove-Item -Path $f -Force -ErrorAction SilentlyContinue }
        }
        $jfm = [System.IO.Path]::ChangeExtension($sdbFile, '.jfm')
        if (Test-Path $jfm) { Remove-Item -Path $jfm -Force -ErrorAction SilentlyContinue }
    }
}

Export-ModuleMember -Function Invoke-Control23115
