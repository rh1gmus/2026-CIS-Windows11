<#
.SYNOPSIS
    CIS 18.10.16.1 - Ensure 'Allow Diagnostic Data' is set to 'Enabled: Diagnostic data off (not recommended)'
    or 'Enabled: Send required diagnostic data'.

.DESCRIPTION
    Sets HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry (REG_DWORD).
        0 = Diagnostic data off (Enterprise / Education / Server only - ignored by Pro/Home, treated as 1)
        1 = Send required diagnostic data (CIS-compliant, keeps Windows Update failure reporting)

    Default target is 1. Short-circuits if the value is already 0 or 1 (both compliant).

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Data Collection and Preview Builds\Allow Diagnostic Data
    On domain-joined machines a GPO may override this value at the next Group Policy refresh.
#>

# Operator-configurable target level. Valid: 0 or 1.
$script:DiagnosticDataLevel = 1

function Invoke-Control1810161 {
    param([bool]$Apply = $false)

    $controlId = '18.10.16.1'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'
    $valueName = 'AllowTelemetry'
    $target    = $script:DiagnosticDataLevel

    Write-Host "`nControl ID ${controlId}: Allow Diagnostic Data (AllowTelemetry = 0 or 1)"

    # Validate operator-supplied value
    if ($target -notin 0, 1) {
        $msg = "FAIL: Control ID $controlId - DiagnosticDataLevel '$target' is invalid. Must be 0 or 1. No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # Level 0 is only honored on Enterprise / Education / Server SKUs
    if ($target -eq 0) {
        $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).EditionID
        if ($edition -notmatch 'Enterprise|Education|Server') {
            $msg = "WARNING: Control ID $controlId - Edition '$edition' does not support level 0; Windows will treat it as 1."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }
    }

    # Short-circuit if already compliant
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($null -ne $current -and $current -in 0, 1) {
        $msg = "Control ID $controlId already compliant (AllowTelemetry = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }
    Write-Log "Control ID $controlId current AllowTelemetry value: $(if ($null -eq $current) { '<not set>' } else { $current })"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Allow Diagnostic Data"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -Path $regPath -Name $valueName -Value $target -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ($verify -eq $target) {
            $cmdOutput = "Set Allow Diagnostic Data (AllowTelemetry) to $target. Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $msg = "FAIL: Control ID $controlId verification mismatch. Expected $target, found $verify."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    } finally {
        Write-Log "Control ID $controlId processing complete."
    }
}