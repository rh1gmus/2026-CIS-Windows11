<#
.SYNOPSIS
    CIS 18.6.7.2 - Ensure 'Audit client does not support signing' is set to 'Enabled'

.DESCRIPTION
    Sets the policy-backed registry value read by CIS-CAT:
      HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer
      AuditClientDoesNotSupportSigning = 1 (REG_DWORD)

    When enabled, the SMB server logs Event ID 31999 to
    Applications and Services Logs\Microsoft\Windows\SMBClient\Audit
    whenever a client does not support signing.

    Requires Windows 11 24H2+ for the setting to take effect (LanmanServer.admx).
    On domain-joined machines a GPO may override this at next refresh.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control18672 {
    param([bool]$Apply = $false)

    $controlId = '18.6.7.2'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer'
    $valueName = 'AuditClientDoesNotSupportSigning'
    $expected  = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit client does not support signing' is set to 'Enabled'"

    # Short-circuit if already compliant
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($null -ne $current -and [int]$current -eq $expected) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }
    Write-Log "Control ID ${controlId}: Current value of $valueName = $(if ($null -eq $current) { '<not set>' } else { $current })"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit client does not support signing"

    try {
        # Version gate: warn (but still apply) on builds older than 24H2 (26100)
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
        if ($build -lt 26100) {
            $warn = "Control ID ${controlId}: OS build $build is older than 24H2 (26100). Value will be set for scan compliance but SMB auditing may not be honored by the OS."
            Write-Warning $warn
            Write-Log "WARNING: $warn"
        }

        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $expected -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ([int]$verify -ne $expected) {
            throw "Verification failed: $valueName = $verify (expected $expected)"
        }

        $cmdOutput = "Control ID ${controlId}: Set $valueName to $expected (Enabled). Verified."
        Write-Host $cmdOutput
        Write-Log $cmdOutput

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: Host is domain-joined; a conflicting GPO may override this at next gpupdate."
            Write-Host $gpoNote
            Write-Log $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}