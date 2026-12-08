function Invoke-Control1810434 {
    <#
    .SYNOPSIS
        CIS 18.10.43.4 - Ensure 'Allow files to download and save to the host operating system
        from Microsoft Defender Application Guard' is set to 'Disabled'.

    .DESCRIPTION
        Sets HKLM\SOFTWARE\Policies\Microsoft\AppHVSI\SaveFilesToHost = 0 (REG_DWORD).
        GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
                 Microsoft Defender Application Guard\Allow files to download and save to the host...
        Short-circuits if already compliant. Verifies after write.

    .NOTES
        Author: Rob Stark
        Project: CIS Compliance Automation for Windows Systems
        Level: L1 (Windows 11). Default behavior is already 'not allowed'; this makes it explicit
        so CIS-CAT sees the policy value. The value is honored regardless of whether the MDAG
        feature is installed (MDAG is deprecated in Windows 11 24H2+), so it is safe to apply.
        On domain-joined hosts, a conflicting GPO will overwrite this at the next GP refresh.
    #>
    param([bool]$Apply = $false)

    $controlId   = '18.10.43.4'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\AppHVSI'
    $valueName   = 'SaveFilesToHost'
    $desired     = 0

    Write-Host "`nControl ID ${controlId}: Allow files to download and save to the host OS from Microsoft Defender Application Guard = Disabled"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    }

    if ($current -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "PASS: Control ID $controlId already compliant ($valueName = $desired, REG_DWORD). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current value: $valueName = $currentDisplay"
    Write-Log  "Control ID $controlId current state: $valueName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID $controlId"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Created registry key $regPath"
        }

        # Remove first if it exists with the wrong type, so the DWORD is written cleanly
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Removed $valueName with incorrect type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "PASS: Set $regPath\$valueName = $desired (REG_DWORD) - MDAG file save to host disabled"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $cmdOutput = "FAIL: Verification failed for Control ID $controlId - read back $verify ($verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log $cmdOutput
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "NOTE: Host is domain-joined. A conflicting GPO may override this at next GP refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}