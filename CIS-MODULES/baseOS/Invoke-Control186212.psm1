<#
.SYNOPSIS
    CIS 18.6.21.2 - Ensure 'Prohibit connection to non-domain networks when connected to
    domain authenticated network' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy\fBlockNonDomain = 1 (REG_DWORD).
    CIS-CAT OVAL check: value must exist and equal 1.

    Operational notes:
      - On a non-domain-joined (standalone) host there is no domain-authenticated network, so this
        setting is effectively inert; it is applied for scan compliance.
      - On domain-joined hosts, a laptop on domain Ethernet will have automatic Wi-Fi/cellular
        connections to non-domain networks blocked. Manual connections over non-Ethernet media
        drop the existing connection.
      - On domain-joined hosts, a GPO configuring this setting will override local policy at the
        next Group Policy refresh.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control186212 {
    param([bool]$Apply = $false)

    $controlId  = '18.6.21.2'
    $title      = "Prohibit connection to non-domain networks when connected to domain authenticated network"
    $regPath    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy'
    $valueName  = 'fBlockNonDomain'
    $desired    = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Short-circuit if already compliant ---
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $valueName
    } catch {
        $current = $null
    }

    if ($current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentDisplay (required: $desired)"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Created registry key: $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
                         -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                  Select-Object -ExpandProperty $valueName

        if ($verify -eq $desired) {
            $cmdOutput = "Control ID ${controlId}: Set $valueName to $desired (was $currentDisplay). Verified."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput

            if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
                $gpoNote = "Control ID ${controlId}: Host is domain-joined - a conflicting GPO may override this at next gpupdate."
                Write-Host $gpoNote -ForegroundColor Yellow
                Write-Log  $gpoNote
            }
        } else {
            $failMsg = "Control ID ${controlId}: FAIL - verification read back '$verify', expected $desired."
            Write-Host $failMsg -ForegroundColor Red
            Write-Log  $failMsg
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}