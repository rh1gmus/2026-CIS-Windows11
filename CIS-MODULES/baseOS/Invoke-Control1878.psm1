<#
.SYNOPSIS
    CIS 18.7.8 - Ensure 'Configure RPC packet level privacy setting for incoming connections' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Control\Print\RpcAuthnLevelPrivacyEnabled = 1 (REG_DWORD).
    Mitigates CVE-2021-1678 (Print Spooler RPC binding spoofing, KB4599464).

    Windows enforces this behaviour by default, but CIS-CAT's OVAL check requires the value to
    physically exist ("At Least One Exists"), so an absent value scans as FAIL.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GPO equivalent: Computer Configuration\Policies\Administrative Templates\MS Security Guide\
                    Configure RPC packet level privacy setting for incoming connections
    Impact: None - matches default behaviour. Print Spooler restart (or reboot) is needed for the
            running service to pick up the change; the scan passes immediately once the value exists.
#>

function Invoke-Control1878 {
    param([bool]$Apply = $false)

    $controlId   = '18.7.8'
    $regPath     = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print'
    $valueName   = 'RpcAuthnLevelPrivacyEnabled'
    $desiredData = 1

    Write-Host "`nControl ID ${controlId}: Configure RPC packet level privacy setting for incoming connections"

    # --- Short-circuit if already compliant ---
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $valueName
        $kind    = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($current -eq $desiredData -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, $kind). No change made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }
        Write-Log "Control ID ${controlId}: Current state $valueName = $current ($kind) - non-compliant"
    } catch {
        Write-Log "Control ID ${controlId}: $valueName not present - non-compliant"
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: RPC packet level privacy (incoming)"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredData `
                         -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                      Select-Object -ExpandProperty $valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $desiredData -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: Set $valueName = $verify ($verifyKind). Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = $verify, $verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log $cmdOutput
            return
        }

        $note = "Control ID ${controlId}: Restart the Print Spooler (or reboot) for the running service to enforce. " +
                "On domain-joined hosts a GPO may override this at next refresh."
        Write-Host $note -ForegroundColor Yellow
        Write-Log $note
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}