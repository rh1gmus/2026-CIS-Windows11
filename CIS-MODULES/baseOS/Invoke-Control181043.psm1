<#
.SYNOPSIS
    CIS 18.10.4.3 - Ensure 'Prevent non-admin users from installing packaged Windows apps' is set to 'Enabled'

.DESCRIPTION
    Sets HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx\BlockNonAdminUserInstall = 1 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             App Package Deployment\Prevent non-admin users from installing packaged Windows apps

    IMPACT: Standard users cannot install Microsoft Store / MSIX app packages. CIS notes this can
    prevent standard users from launching some O365 (Click-to-Run/Store) apps with
    "Windows cannot access the specified device, path, or file." Pilot before broad rollout.

    On domain-joined or Intune-managed devices, local policy may be overwritten at the next
    Group Policy / MDM refresh.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level:   L1
#>

function Invoke-Control181043 {
    param([bool]$Apply = $false)

    $controlId = '18.10.4.3'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx'
    $valueName = 'BlockNonAdminUserInstall'
    $expected  = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Prevent non-admin users from installing packaged Windows apps' is set to 'Enabled'"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($current -eq $expected) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $displayCurrent = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $displayCurrent (expected $expected)"
    Write-Host "WARNING: Non-admin users will be blocked from installing packaged (Store/MSIX) apps. Some O365 deployments may be affected." -ForegroundColor Yellow

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Prevent non-admin users from installing packaged Windows apps"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $expected -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if ($verified -eq $expected -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - $valueName set to $verified (REG_DWORD)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
            Write-Host "Note: on domain-joined/MDM-managed devices, GPO/Intune may override this at next refresh."
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification mismatch (value=$verified, type=$kind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log $cmdOutput
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}