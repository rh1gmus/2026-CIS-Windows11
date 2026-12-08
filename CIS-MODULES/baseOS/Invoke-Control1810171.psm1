<#
.SYNOPSIS
    CIS 18.10.17.1 (L1) - Ensure 'Download Mode' is NOT set to 'Enabled: Internet'.

.DESCRIPTION
    Sets the Delivery Optimization DODownloadMode policy value to a value other than 3 (Internet peering).
    Compliant values: 0 (HTTP only), 1 (LAN / same NAT), 2 (private group), 99 (Simple).
    Value 100 (Bypass) is deprecated on Windows 11 and can break content downloads, so it is rejected here.

    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization
    Value:    DODownloadMode (REG_DWORD)

    GP path:  Computer Configuration\Policies\Administrative Templates\Windows Components\
              Delivery Optimization\Download Mode

.NOTES
    Author:  Rob Stark
    Date:    2026-10-20
    Project: CIS Compliance Automation for Windows Systems
#>

# Target value. 1 = HTTP + peering behind the same NAT (keeps LAN bandwidth savings).
# Use 0 or 99 to disable peering entirely. 3 and 100 are not permitted.
$script:DODownloadModeTarget = 1

function Invoke-Control1810171 {
    param([bool]$Apply = $false)

    $controlId = '18.10.17.1'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'
    $mdmPath   = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\DeliveryOptimization'
    $valueName = 'DODownloadMode'
    $allowed   = @(0, 1, 2, 99)
    $target    = $script:DODownloadModeTarget

    Write-Host "`nControl ID ${controlId}: Ensure 'Download Mode' is NOT set to 'Enabled: Internet'"

    # Guard against a misconfigured target value
    if ($allowed -notcontains $target) {
        $msg = "FAIL Control ID ${controlId}: target value '$target' is not permitted (allowed: $($allowed -join ', ')). No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # Read current state (value + type)
    $current = $null
    $kind    = $null
    $key = Get-Item -Path $regPath -ErrorAction SilentlyContinue
    if ($key -and ($key.GetValueNames() -contains $valueName)) {
        $current = $key.GetValue($valueName)
        $kind    = $key.GetValueKind($valueName)
    }

    $currentText = if ($null -eq $current) { 'Not configured' } else { "$current ($kind)" }
    Write-Host "Current DODownloadMode: $currentText"
    Write-Log  "Control ID ${controlId}: current DODownloadMode = $currentText"

    # Short-circuit: an existing compliant DWORD value is left alone (it may be intentional)
    if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $allowed -contains [int]$current) {
        $msg = "Control ID ${controlId}: already compliant (DODownloadMode = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    if (-not $Apply) {
        $confirm = Read-Host "Set DODownloadMode to $target? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Delivery Optimization Download Mode"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
        }

        # -Force overwrites any existing value, including one of the wrong type
        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $target -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verifyKey  = Get-Item -Path $regPath -ErrorAction Stop
        $verifyVal  = $verifyKey.GetValue($valueName)
        $verifyKind = $verifyKey.GetValueKind($valueName)
        if ($verifyKind -ne [Microsoft.Win32.RegistryValueKind]::DWord -or [int]$verifyVal -ne $target) {
            throw "Verification failed: read back '$verifyVal' ($verifyKind), expected $target (DWord)"
        }

        $cmdOutput = "Set Delivery Optimization DODownloadMode to $target (verified)."
        Write-Host $cmdOutput -ForegroundColor Green
        Write-Log  $cmdOutput

        # Operational awareness: other policy sources that can override or conflict
        if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) {
            $gpoNote = "Control ID ${controlId}: machine is domain-joined; a GPO setting Download Mode may override this at next refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log  $gpoNote
        }

        $mdmKey = Get-Item -Path $mdmPath -ErrorAction SilentlyContinue
        if ($mdmKey -and ($mdmKey.GetValueNames() -contains $valueName)) {
            $mdmVal  = $mdmKey.GetValue($valueName)
            $mdmNote = "Control ID ${controlId}: MDM (Intune CSP) also sets DODownloadMode = $mdmVal."
            if ([int]$mdmVal -eq 3) { $mdmNote += " This is Internet peering - fix in the MDM profile." }
            Write-Host $mdmNote -ForegroundColor Yellow
            Write-Log  $mdmNote
        }
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log  $err
    }
}