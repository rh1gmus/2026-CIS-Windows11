<#
.SYNOPSIS
    CIS 18.7.2 - Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled'

.DESCRIPTION
    Sets HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RedirectionguardPolicy = 1 (REG_DWORD).
    Prevents non-administrators from redirecting files within the print spooler process.
    Equivalent GPO: Computer Configuration\Policies\Administrative Templates\Printers\Configure Redirection Guard
    Impact: None - this is default OS behavior; the policy value makes it explicit for CIS-CAT.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
#>

function Invoke-Control1872 {
    param([bool]$Apply = $false)

    $controlId = '18.7.2'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers'
    $valueName = 'RedirectionguardPolicy'
    $desired   = 1

    Write-Host "`nControl ID ${controlId}: Configure Redirection Guard (RedirectionguardPolicy = 1)"

    # --- Short-circuit if already compliant (correct value AND correct type) ---
    $currentValue = $null
    $currentKind  = $null
    try {
        $key = Get-Item -Path $regPath -ErrorAction Stop
        if ($key.GetValueNames() -contains $valueName) {
            $currentValue = $key.GetValue($valueName)
            $currentKind  = $key.GetValueKind($valueName)
        }
    } catch {
        # Key does not exist - non-compliant, fall through
    }

    if ($currentValue -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $currentValue, DWord). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $stateMsg = if ($null -eq $currentValue) { 'not present' } else { "$currentValue ($currentKind)" }
    Write-Host "Current state: $valueName is $stateMsg"
    Write-Log  "Control ID ${controlId}: Current state - $valueName is $stateMsg"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Configure Redirection Guard"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if an existing value has the wrong type (e.g. REG_SZ) so it is recreated as DWORD
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---
        $verifyKey   = Get-Item -Path $regPath -ErrorAction Stop
        $verifyValue = $verifyKey.GetValue($valueName)
        $verifyKind  = $verifyKey.GetValueKind($valueName)

        if ($verifyValue -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: Set $valueName to $desired (DWord). Verified."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
            Write-Host "Note: on domain-joined hosts, a conflicting GPO will overwrite this at next gpupdate."
        } else {
            $failMsg = "Control ID ${controlId}: FAIL - verification read back $verifyValue ($verifyKind)"
            Write-Host $failMsg -ForegroundColor Red
            Write-Log  $failMsg
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}