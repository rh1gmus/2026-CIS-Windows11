<#
.SYNOPSIS
    CIS 18.7.10 - Ensure 'Limits print driver installation to Administrators' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint\
    RestrictDriverInstallationToAdministrators = 1 (REG_DWORD).
    Mitigates PrintNightmare (CVE-2021-34527) / CVE-2021-34481 driver-install abuse.

    CIS-CAT OVAL check: value must EXIST and equal 1. Windows' built-in default
    behavior (post-KB5005652) is equivalent, but an absent value fails the scan.

.PARAMETER Apply
    If $true, applies without prompting.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GP path: Computer Configuration\Policies\Administrative Templates\Printers\
             Limits print driver installation to Administrators
    Domain-joined hosts: a conflicting GPO will overwrite this at next refresh.
#>

function Invoke-Control18710 {
    param([bool]$Apply = $false)

    $controlId   = '18.7.10'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
    $valueName   = 'RestrictDriverInstallationToAdministrators'
    $targetValue = 1

    Write-Host "`nControl ID ${controlId}: Limits print driver installation to Administrators"

    # --- Short-circuit if already compliant ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        # Key or value absent - non-compliant
    }

    if ($null -ne $current -and [int]$current -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $currentDisplay  |  Target: $targetValue"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentDisplay"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }

    Write-Log "User approved remediation for Control ID ${controlId}: Limits print driver installation to Administrators"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Explicit DWORD - OVAL check expects 'Windows: Registry Value' = 1
        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---
        $verify = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
        $kind   = (Get-Item $regPath).GetValueKind($valueName)

        if ([int]$verify.$valueName -eq $targetValue -and $kind -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $targetValue (REG_DWORD)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch (value=$($verify.$valueName), type=$kind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: Host is domain-joined - a conflicting GPO may override this at next gpupdate."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}