<#
.SYNOPSIS
    CIS 18.6.7.6 - Ensure 'Mandate the minimum version of SMB' is set to 'Enabled: 3.1.1'

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\MinSmb2Dialect
    to 785 (0x311 = SMB 3.1.1) as REG_DWORD. This is the value the CIS-CAT OVAL check evaluates.

    Scope: SMB *server* side only (inbound connections to this host's shares). Outbound
    client connections are governed by the separate LanmanWorkstation policy.

    Notes:
      - The setting is honored by Windows 11 24H2 (build 26100) and newer. On older builds
        the value is written (so the scan passes) but the OS ignores it; a warning is logged.
      - Takes effect for new connections after the LanmanServer service restarts or the
        system reboots. This module does NOT restart the service, because doing so drops
        all active SMB sessions.
      - Clients that cannot negotiate SMB 3.1.1 (Win 8.1 / Server 2012 R2 and older,
        some NAS/scanner/third-party clients) will no longer be able to connect to this host.
      - On domain-joined machines a GPO may overwrite this value at the next refresh.

.NOTES
    Author: Rob Stark
    Date: 2026-10-01
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control18676 {
    param([bool]$Apply = $false)

    $controlId   = '18.6.7.6'
    $regPath     = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $valueName   = 'MinSmb2Dialect'
    $targetValue = 785      # 0x311 = SMB 3.1.1
    $minBuild    = 26100    # Windows 11 24H2

    Write-Host "`nControl ID ${controlId}: Mandate the minimum version of SMB (Enabled: 3.1.1)"

    # --- OS applicability check (warn only; scanner checks the registry value regardless) ---
    try {
        $build = [int](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).CurrentBuildNumber
        if ($build -lt $minBuild) {
            $msg = "WARNING Control ID ${controlId}: OS build $build is older than $minBuild (24H2). Value will be written but is not enforced by this OS."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }
    } catch {
        Write-Log "WARNING Control ID ${controlId}: Unable to determine OS build: $_"
    }

    # --- Short-circuit if already compliant (correct value AND correct type) ---
    $current     = $null
    $currentKind = $null
    if (Test-Path $regPath) {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
        if ($null -ne $current) {
            $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
        }
    }

    if ($current -eq $targetValue -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $targetValue, REG_DWORD). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current ${valueName}: $currentDisplay  ->  Target: $targetValue (REG_DWORD)"
    Write-Host "Impact: SMB clients that cannot negotiate 3.1.1 will be unable to connect to shares on this host." -ForegroundColor Yellow

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}: Mandate the minimum version of SMB"
    } else {
        Write-Log "Remediation auto-approved (ApplyAll) for Control ID ${controlId}: Mandate the minimum version of SMB"
    }

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
        }

        # -Force overwrites an existing value, including one of the wrong type
        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $targetValue -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $targetValue -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Set $valueName to $targetValue (SMB 3.1.1). Takes effect after LanmanServer restart or reboot."
            Write-Host $cmdOutput
            Write-Log "Control ID ${controlId}: $cmdOutput"
        } else {
            $msg = "FAIL Control ID ${controlId}: Verification mismatch. Read back '$verify' ($verifyKind)."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}