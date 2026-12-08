<#
.SYNOPSIS
    CIS 18.10.4.2 - Ensure 'Not allow per-user unsigned packages to install by default
    (requires explicitly allow per install)' is set to 'Enabled'.

.DESCRIPTION
    GPO path:  Computer Configuration\Policies\Administrative Templates\Windows Components\
               App Package Deployment\Not allow per-user unsigned packages to install by default
    Template:  AppxPackageManager.admx (Windows 11 24H2 Administrative Templates or newer)
    Registry:  HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx
               DisablePerUserUnsignedPackagesByDefault = 1 (REG_DWORD)

    Impact: Standard users cannot install unsigned packaged (MSIX/AppX) apps unless
    explicitly permitted by other policy.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level:   L1
#>

function Invoke-Control181042 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.4.2'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx'
    $valueName   = 'DisablePerUserUnsignedPackagesByDefault'
    $desired     = 1

    Write-Host "`nControl ID ${controlId}: Not allow per-user unsigned packages to install by default = Enabled"

    # Short-circuit if already compliant
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch { }

    if ($current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    Write-Host "Current value: $(if ($null -eq $current) { '<not set>' } else { $current })  |  Desired: $desired"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Not allow per-user unsigned packages to install by default"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ($verify -eq $desired) {
            $cmdOutput = "Control ID ${controlId}: SUCCESS - $valueName set to $verify"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification read $verify, expected $desired"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log $cmdOutput
        }

        $note = "Control ID ${controlId}: NOTE - on domain-joined hosts a conflicting GPO will override this at next refresh."
        Write-Host $note -ForegroundColor Yellow
        Write-Log $note
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}