<#
.SYNOPSIS
    CIS 18.6.7.4 - Ensure 'Enable authentication rate limiter' is set to 'Enabled'

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer\EnableAuthRateLimiter = 1 (REG_DWORD).
    Enables the SMB server authentication rate limiter, which inserts a delay (2s default) between
    failed NTLM/PKU2U authentication attempts to blunt brute-force attacks.

    Pair with 18.6.7.5 'Set authentication rate limiter delay (milliseconds)'.

    GP path: Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\
             Enable authentication rate limiter (LanmanServer.admx, Win11 24H2+ templates)

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Impact: None - matches Windows default behavior.
#>

function Invoke-Control18674 {
    param([bool]$Apply = $false)

    $controlId = '18.6.7.4'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer'
    $valueName = 'EnableAuthRateLimiter'
    $expected  = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Enable authentication rate limiter' is set to 'Enabled'"

    # --- Current state / short-circuit ---------------------------------------
    $current = $null
    $kind    = $null
    $key = Get-Item -Path $regPath -ErrorAction SilentlyContinue
    if ($key -and ($key.GetValueNames() -contains $valueName)) {
        $current = $key.GetValue($valueName)
        $kind    = $key.GetValueKind($valueName)
    }

    if ($current -eq $expected -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $priorState = if ($null -eq $current) { 'not present' } else { "$current ($kind)" }
    Write-Host "Current value: $priorState"
    Write-Log "Control ID ${controlId}: Non-compliant. $valueName is $priorState"

    # --- Confirmation --------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Enable authentication rate limiter"

    # --- Apply + verify ------------------------------------------------------
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $expected -Force -ErrorAction Stop | Out-Null

        $verifyKey   = Get-Item -Path $regPath -ErrorAction Stop
        $verifyValue = $verifyKey.GetValue($valueName)
        $verifyKind  = $verifyKey.GetValueKind($valueName)
        if ($verifyValue -ne $expected -or $verifyKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            throw "Verification failed: read back '$verifyValue' ($verifyKind), expected $expected (DWord)"
        }

        $cmdOutput = "Set $valueName to $expected (REG_DWORD). Previous: $priorState"
        Write-Host $cmdOutput -ForegroundColor Green
        Write-Log "Control ID ${controlId}: $cmdOutput"

        if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) {
            $gpoNote = "NOTE: Domain-joined host - a GPO may override this value at next Group Policy refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: $gpoNote"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}