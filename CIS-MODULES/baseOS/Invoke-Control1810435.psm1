<#
.SYNOPSIS
    CIS 18.10.43.5 - Configure Microsoft Defender Application Guard clipboard settings:
    Clipboard behavior setting = Enabled: Enable clipboard operation from an isolated session to the host

.DESCRIPTION
    GPO path:
      Computer Configuration\Policies\Administrative Templates\Windows Components\
      Microsoft Defender Application Guard\Configure Microsoft Defender Application Guard clipboard settings
    Registry:
      HKLM\SOFTWARE\Policies\Microsoft\AppHVSI\AppHVSIClipboardSettings (REG_DWORD) = 1
        0 = Disable clipboard functionality completely
        1 = Isolated session -> host only   (CIS recommended)
        2 = Host -> isolated session only
        3 = Both directions

    Notes:
      - Policy-only. Does not require MDAG to be installed; CIS-CAT checks the registry value.
      - Microsoft Defender Application Guard is deprecated and is not available on Windows 11 24H2+.
        Setting the value is harmless there and still satisfies the benchmark check.
      - On domain-joined machines a GPO may overwrite this value at the next refresh.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1 (Windows 11 only)
#>

function Invoke-Control1810435 {
    param([bool]$Apply = $false)

    $controlId = '18.10.43.5'
    $title     = "Configure Microsoft Defender Application Guard clipboard settings: Clipboard behavior setting"
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\AppHVSI'
    $valueName = 'AppHVSIClipboardSettings'
    $desired   = 1

    Write-Host "`nControl ID $($controlId): $title"

    # --- Short-circuit if already compliant (value AND type) ---
    $current     = $null
    $currentKind = $null
    if (Test-Path $regPath) {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
        if ($null -ne $current) {
            $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
        }
    }

    if ($current -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID $($controlId) already compliant ($valueName = $current, REG_DWORD). No changes made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current value: $currentDisplay  |  Desired: $desired (REG_DWORD)"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $($controlId)"
            return
        }
    }

    Write-Log "User approved remediation for Control ID $($controlId): $title (current: $currentDisplay)"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Created registry key $regPath"
        }

        # -Force overwrites an existing value even if it was the wrong type
        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "PASS: Set $valueName = $desired (REG_DWORD) - clipboard allowed from isolated session to host only"
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        }
        else {
            $cmdOutput = "FAIL: Verification mismatch for Control ID $($controlId). Read back '$verify' ($verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) {
            $gpoNote = "NOTE: Domain-joined host - a GPO may override $valueName at next refresh. Confirm with gpresult /h."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  $gpoNote
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID $($controlId): $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID $($controlId): $_"
    }
}