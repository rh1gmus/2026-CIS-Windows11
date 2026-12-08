<#
.SYNOPSIS
    CIS 18.10.41.1 - Ensure 'Block all consumer Microsoft account user authentication' is set to 'Enabled'

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\MicrosoftAccount\DisableUserAuth = 1 (REG_DWORD).
    Blocks new consumer Microsoft account authentication via the Windows OnlineID and
    WebAccountManager APIs. Entra ID (work/school) accounts are not affected. Browser and
    OAuth-based sign-ins performed directly by the user are not affected.

    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Microsoft accounts\Block all consumer Microsoft account user authentication

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level:   L1
    Impact:  Consumer MSA sign-in to Store, Settings > Accounts, and apps using
             WebAccountManager will fail for new authentications. Existing cached
             tokens may persist until expiry.
#>

function Invoke-Control1810411 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.41.1'
    $title       = "Block all consumer Microsoft account user authentication"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftAccount'
    $valueName   = 'DisableUserAuth'
    $desired     = 1

    Write-Host "`nControl ID ${controlId}: Ensure '$title' is set to 'Enabled'"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $item = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
        $current = $item.$valueName
        $kind = (Get-Item -Path $regPath).GetValueKind($valueName)
    } catch {
        $kind = $null
    }

    if ($current -eq $desired -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $stateText = if ($null -eq $current) { 'not set' } else { "$current ($kind)" }
    Write-Host "Current value: $valueName = $stateText. Desired: $desired (REG_DWORD)"
    Write-Log  "Control ID ${controlId}: Current $valueName = $stateText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created key $regPath"
        }

        # Remove first if an existing value is the wrong type (e.g. REG_SZ) so the OVAL check sees REG_DWORD
        if ($null -ne $kind -and $kind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed existing $valueName of type $kind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $desired (REG_DWORD)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch ($valueName = $verify, $verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        Write-Host "Note: On domain-joined or Intune-managed devices, GPO/MDM may override this value at next refresh." -ForegroundColor Yellow
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log  $err
    }
}