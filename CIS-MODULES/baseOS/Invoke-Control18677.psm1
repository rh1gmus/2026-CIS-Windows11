<#
.SYNOPSIS
    CIS 18.6.7.7 - Ensure 'Set authentication rate limiter delay (milliseconds)' is set to 'Enabled: 2000' or more

.DESCRIPTION
    Configures the SMB server invalid-authentication delay via the policy registry value:
        HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer
        InvalidAuthenticationDelayTimeInMs (REG_DWORD) = 2000

    Short-circuits if the value already exists and is >= 2000.
    Pairs with the 'Enable authentication rate limiter' control (EnableAuthRateLimiter = 1).
    Effective on Windows 11 24H2+; on earlier builds the value is written but ignored by the OS.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control18677 {
    param([bool]$Apply = $false)

    $controlId  = '18.6.7.7'
    $regPath    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer'
    $valueName  = 'InvalidAuthenticationDelayTimeInMs'
    $target     = 2000

    Write-Host "`nControl ID ${controlId}: Set authentication rate limiter delay (milliseconds) - Enabled: $target or more"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        # Value or key not present
    }

    if ($null -ne $current -and [int]$current -ge $target) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentText = if ($null -eq $current) { 'not set' } else { $current }
    Write-Host "Current value: $currentText"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Set authentication rate limiter delay"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Control ID ${controlId}: Created key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $target -PropertyType DWord -Force | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ([int]$verify -ge $target) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName to $verify ms"
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification read back $verify (expected >= $target)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        # --- Context notes ---
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
        if ($build -lt 26100) {
            $note = "Control ID ${controlId}: NOTE - OS build $build is pre-24H2; value is set for scan compliance but not enforced by SMB server."
            Write-Host $note -ForegroundColor Yellow
            Write-Log  $note
        }

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $note = "Control ID ${controlId}: NOTE - Domain-joined; a conflicting GPO may override this at next refresh."
            Write-Host $note -ForegroundColor Yellow
            Write-Log  $note
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}