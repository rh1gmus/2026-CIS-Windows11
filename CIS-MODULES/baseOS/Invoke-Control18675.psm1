<#
.SYNOPSIS
    CIS 18.6.7.5 - Ensure 'Enable remote mailslots' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\Bowser\EnableMailslots = 0 (REG_DWORD).
    GP equivalent: Computer Configuration\Policies\Administrative Templates\Network\
                   Lanman Server\Enable remote mailslots = Disabled
    CIS-CAT OVAL check requires the value to EXIST and equal 0 - absence fails the scan.

    A reboot is required for the setting to take effect.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control18675 {
    param([bool]$Apply = $false)

    $controlId   = "18.6.7.5"
    $regPath     = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Bowser"
    $valueName   = "EnableMailslots"
    $desiredValue = 0

    Write-Host "`nControl ID ${controlId}: Ensure 'Enable remote mailslots' is set to 'Disabled'"

    # Short-circuit if already compliant
    $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue
    if ($null -ne $current -and $current.$valueName -eq $desiredValue) {
        $kind = (Get-Item -Path $regPath).GetValueKind($valueName)
        if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $msg = "Control ID ${controlId}: Already compliant ($valueName = $desiredValue, REG_DWORD). No changes made."
            Write-Host $msg
            Write-Log $msg
            return
        }
        Write-Log "Control ID ${controlId}: $valueName exists with correct data but wrong type ($kind). Will rewrite as REG_DWORD."
    }
    else {
        $found = if ($null -eq $current) { "<not present>" } else { $current.$valueName }
        Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $found"
    }

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Disable remote mailslots"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if wrong type exists, so -PropertyType is honored
        Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue
        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $kind   = (Get-Item -Path $regPath).GetValueKind($valueName)
        if ($verify -ne $desiredValue -or $kind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            throw "Verification failed: $valueName = $verify ($kind)"
        }

        $cmdOutput = "Set $valueName = $desiredValue (REG_DWORD). Remote mailslots disabled. REBOOT REQUIRED."
        Write-Host $cmdOutput -ForegroundColor Green
        Write-Log "Control ID ${controlId}: $cmdOutput"

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Host is domain-joined - a domain GPO configuring Lanman Server may override this local value at next refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log "Control ID ${controlId}: $gpoNote"
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}