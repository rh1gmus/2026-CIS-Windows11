<#
.SYNOPSIS
    CIS Control 18.6.8.2 - Ensure 'Audit server does not support encryption' is set to 'Enabled'

.DESCRIPTION
    Configures the SMB client (Lanman Workstation) to log an event when it connects to an SMB
    server that does not support encryption. Events are written to:
        Applications and Services Logs\Microsoft\Windows\SMBServer\Audit (Event ID 3021)

    Registry (policy-backed):
        HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation
        AuditServerDoesNotSupportEncryption = 1 (REG_DWORD)

    GP path:
        Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\
        Audit server does not support encryption

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    - Setting is honored on Windows 11 24H2 or newer (LanmanWorkstation.admx 24H2+). On older
      builds the value is written but has no effect; CIS-CAT will still evaluate it as compliant.
    - Audit-only: no SMB traffic is blocked; expect additional event volume where legacy/NAS
      SMB servers without encryption are in use.
    - On domain-joined machines a GPO may override this local policy at the next refresh.
#>

function Invoke-Control18682 {
    param([bool]$Apply = $false)

    $controlId  = '18.6.8.2'
    $regPath    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
    $valueName  = 'AuditServerDoesNotSupportEncryption'
    $desired    = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Audit server does not support encryption' is set to 'Enabled'"

    # --- Short-circuit if already compliant ---
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $valueName
    } catch {
        $current = $null
    }

    if ($current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentText = if ($null -eq $current) { 'not set' } else { $current }
    Write-Host "Current value: $currentText | Desired value: $desired"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Audit server does not support encryption"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
                         -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                  Select-Object -ExpandProperty $valueName

        if ($verify -eq $desired) {
            $cmdOutput = "Control ID ${controlId}: Set $valueName = $desired (REG_DWORD). Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput

            $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
            if ($build -lt 26100) {
                $warn = "Control ID ${controlId}: OS build $build is older than 24H2 (26100). Value is set but will not be enforced by the OS."
                Write-Host $warn -ForegroundColor Yellow
                Write-Log  $warn
            }
        } else {
            $fail = "Control ID ${controlId}: FAIL - verification read back '$verify', expected '$desired'."
            Write-Host $fail -ForegroundColor Red
            Write-Log  $fail
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    } finally {
        # No temp files used by this control.
    }
}