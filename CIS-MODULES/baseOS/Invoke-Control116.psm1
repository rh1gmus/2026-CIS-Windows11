<#
.SYNOPSIS
    CIS 1.1.6 - Ensure 'Relax minimum password length limits' is set to 'Enabled'

.DESCRIPTION
    Sets HKLM\System\CurrentControlSet\Control\SAM\RelaxMinimumPasswordLengthLimits
    to REG_DWORD 1, allowing Minimum password length (1.1.4) to exceed the legacy
    14-character limit. Affects local accounts only.

    Short-circuits if the value is already compliant. Verifies by read-back after apply.

.NOTES
    Author:  Rob Stark
    Control: 1.1.6 (L1) - GRID MS-00000006
    Requires Windows 10 2004 (build 19041) / Server 2022 or newer.
#>

function Invoke-Control116 {
    param([bool]$Apply = $false)

    $controlId = '1.1.6'
    $regPath   = 'HKLM:\System\CurrentControlSet\Control\SAM'
    $valueName = 'RelaxMinimumPasswordLengthLimits'
    $desired   = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Relax minimum password length limits' is set to 'Enabled'"

    # --- OS support check ---
    $build = [Environment]::OSVersion.Version.Build
    if ($build -lt 19041) {
        $msg = "FAIL Control ID ${controlId}: OS build $build does not support this setting (requires 19041+). No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # --- Current state ---
    $current     = $null
    $currentKind = $null
    try {
        $key = Get-Item -Path $regPath -ErrorAction Stop
        if ($key.GetValueNames() -contains $valueName) {
            $current     = $key.GetValue($valueName)
            $currentKind = $key.GetValueKind($valueName)
        }
    } catch {
        Write-Log "WARN Control ID ${controlId}: Unable to read $regPath - $_"
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current value: $currentDisplay"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentDisplay"

    if ($current -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "PASS Control ID ${controlId}: Already compliant ($valueName = $desired). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Relax minimum password length limits"

    # --- Apply ---
    try {
        # -Force overwrites an existing value of the wrong type (e.g. REG_SZ) with REG_DWORD
        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $key      = Get-Item -Path $regPath -ErrorAction Stop
        $verify   = $key.GetValue($valueName)
        $verifyKd = $key.GetValueKind($valueName)

        if ($verify -eq $desired -and $verifyKd -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $msg = "PASS Control ID ${controlId}: Set $valueName to $desired (REG_DWORD)"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "FAIL Control ID ${controlId}: Verification mismatch - read back '$verify' ($verifyKd)"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $note = "NOTE Control ID ${controlId}: Domain-joined - a GPO may override this local setting at next refresh."
            Write-Host $note -ForegroundColor Yellow
            Write-Log $note
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}