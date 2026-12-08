<#
.SYNOPSIS
    CIS 18.10.29.4 - Ensure 'Do not apply the Mark of the Web tag to files copied from
    insecure sources' is set to 'Disabled'.

.DESCRIPTION
    Configures the local policy registry value backing the Explorer.admx setting
    "Do not apply the Mark of the Web tag to files copied from insecure sources".

        Key   : HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer
        Value : DisableMotWOnInsecurePathCopy
        Type  : REG_DWORD
        Data  : 0  (Disabled - MOTW continues to be applied)

    Absence of the value is functionally the default (MOTW applied), but CIS-CAT's OVAL
    check requires the value to exist and equal 0, so it is written explicitly.

    The setting is honored by Windows 11 24H2 (build 26100) and newer. On earlier builds
    the value is written for scan compliance but has no functional effect.

.PARAMETER Apply
    If $true, applies without prompting. If $false, prompts for confirmation.

.NOTES
    Author : Rob Stark
    Control: 18.10.29.4 (L1)
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control1810294 {
    param([bool]$Apply = $false)

    $controlId    = '18.10.29.4'
    $controlTitle = "Ensure 'Do not apply the Mark of the Web tag to files copied from insecure sources' is set to 'Disabled'"
    $regPath      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
    $valueName    = 'DisableMotWOnInsecurePathCopy'
    $desiredValue = 0

    Write-Host "`nControl ID ${controlId}: $controlTitle"

    # --- Pre-check / short-circuit ---------------------------------------------------
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    }

    if ($current -eq $desiredValue -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    $displayCurrent = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current: $valueName = $displayCurrent  |  Target: $desiredValue (REG_DWORD)"
    Write-Log  "Control ID ${controlId}: Pre-check $valueName = $displayCurrent"

    # Informational OS build note
    $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    if ($build -lt 26100) {
        $note = "Control ID ${controlId}: OS build $build is pre-24H2; value will be set for scan compliance but is not enforced by this OS."
        Write-Host $note -ForegroundColor Yellow
        Write-Log  $note
    }

    # --- Confirmation ------------------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $controlTitle"

    # --- Apply ---------------------------------------------------------------------------
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if an existing value is the wrong type, so the type is corrected
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type ($currentKind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $desiredValue -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---------------------------------------------------
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desiredValue -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $verify (REG_DWORD). Mark of the Web will be applied to files copied from insecure sources."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch. Read back $valueName = $verify ($verifyKind)."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        Write-Host "Note: On domain-joined systems a GPO may override this local value at the next policy refresh." -ForegroundColor DarkGray
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log  $err
    }
}