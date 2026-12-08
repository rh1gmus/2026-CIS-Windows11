<#
.SYNOPSIS
    CIS 18.6.8.7 - Ensure 'Require Encryption' is set to 'Enabled' (SMB client / Lanman Workstation).

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\RequireEncryption = 1 (REG_DWORD),
    the registry equivalent of:
        Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Require Encryption

    OPERATIONAL RISK:
        Once enabled, the SMB client refuses to connect to any server that cannot encrypt (SMB < 3.0).
        Common casualties: older NAS/SAN appliances, MFP scan-to-folder targets, legacy Samba,
        Windows 7 / Server 2008 R2 and older. The module lists current SMB connections below 3.0
        before applying so the operator can see what would break.

    Notes:
        - The policy is honored by Windows 11 24H2 (build 26100) and newer. On older builds the value
          is still written (CIS-CAT checks the registry) but the client will not enforce it.
        - Affects new SMB sessions; a reboot is recommended to guarantee enforcement.
        - On domain-joined machines a GPO may override this at the next Group Policy refresh.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control18687 {
    param([bool]$Apply = $false)

    $controlId = '18.6.8.7'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
    $valueName = 'RequireEncryption'
    $desired   = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Require Encryption' (SMB client) is set to 'Enabled'"

    # --- Current state / short-circuit -------------------------------------------------------
    $currentValue = $null
    $currentKind  = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $currentValue = $key.GetValue($valueName)
            $currentKind  = $key.GetValueKind($valueName)
        }
    }

    if ($currentValue -eq $desired -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = 1, REG_DWORD). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $stateText = if ($null -eq $currentValue) { 'not set' } else { "$currentValue ($currentKind)" }
    Write-Host "Current state: $valueName is $stateText"
    Write-Log  "Control ID ${controlId}: current state $valueName is $stateText"

    # --- OS build check (informational) ------------------------------------------------------
    try {
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).CurrentBuild
        if ($build -lt 26100) {
            $msg = "WARNING: OS build $build is older than 24H2 (26100). Value will be written for scan compliance but is not enforced by this client."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: $msg"
        }
    } catch {
        Write-Log "Control ID ${controlId}: unable to read OS build: $_"
    }

    # --- Impact preview: active SMB connections below 3.0 ------------------------------------
    try {
        $legacy = Get-SmbConnection -ErrorAction Stop |
            Where-Object { $_.Dialect -and ([version]$_.Dialect -lt [version]'3.0') }
        if ($legacy) {
            Write-Host "WARNING: Active SMB connections below 3.0 (these will FAIL once enforced):" -ForegroundColor Yellow
            foreach ($c in $legacy) {
                $line = "  \\$($c.ServerName)\$($c.ShareName)  Dialect=$($c.Dialect)"
                Write-Host $line -ForegroundColor Yellow
                Write-Log  "Control ID ${controlId}: legacy SMB connection $line"
            }
        } else {
            Write-Host "No active SMB connections below 3.0 detected."
        }
    } catch {
        Write-Log "Control ID ${controlId}: unable to enumerate SMB connections: $_"
    }

    # --- Confirmation ------------------------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: SMB client Require Encryption"

    # --- Apply + verify ----------------------------------------------------------------------
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        $verifyKey   = Get-Item -Path $regPath
        $verifyValue = $verifyKey.GetValue($valueName)
        $verifyKind  = $verifyKey.GetValueKind($valueName)

        if ($verifyValue -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $msg = "PASS: Set $valueName = 1 (REG_DWORD). Reboot recommended; GPO may override on domain-joined hosts."
            Write-Host $msg -ForegroundColor Green
            Write-Log  "Control ID ${controlId}: $msg"
        } else {
            $msg = "FAIL: Verification mismatch. Found '$verifyValue' ($verifyKind), expected 1 (DWord)."
            Write-Host $msg -ForegroundColor Red
            Write-Log  "Control ID ${controlId}: $msg"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}