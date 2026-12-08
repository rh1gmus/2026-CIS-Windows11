<#
.SYNOPSIS
    CIS 18.10.26.4.2 - Ensure 'System: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

.DESCRIPTION
    Sets the Event Log Service policy value for the System log:
        HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System
        MaxSize (REG_DWORD) = 32768 (KB)

    Short-circuits if the value already exists as REG_DWORD and is >= 32768, so an
    intentionally larger size (e.g. set for SIEM retention) is never reduced.
    A value stored with the wrong registry type is removed and rewritten as REG_DWORD.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GPO path: Computer Configuration\Policies\Administrative Templates\Windows Components\
              Event Log Service\System\Specify the maximum log file size (KB)
    On domain-joined hosts, a domain GPO may override this at the next Group Policy refresh.
#>

function Invoke-Control18102642 {
    param([bool]$Apply = $false)

    $ctl       = '18.10.26.4.2'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System'
    $valueName = 'MaxSize'
    $minimumKB = 32768
    $targetKB  = 32768

    Write-Host "`nControl ID ${ctl}: System: Specify the maximum log file size (KB) - Enabled: $minimumKB or greater"

    # --- Current state -------------------------------------------------------
    $current     = $null
    $currentKind = $null
    try {
        if (Test-Path $regPath) {
            $key = Get-Item -Path $regPath -ErrorAction Stop
            if ($key.GetValueNames() -contains $valueName) {
                $current     = $key.GetValue($valueName)
                $currentKind = $key.GetValueKind($valueName)
            }
        }
    } catch {
        Write-Log "WARN reading current state for Control ID ${ctl}: $_"
    }

    if ($null -eq $current) {
        Write-Host "Current: not configured"
        Write-Log  "Control ID ${ctl}: current state - $valueName not configured"
    } else {
        Write-Host "Current: $valueName = $current ($currentKind)"
        Write-Log  "Control ID ${ctl}: current state - $valueName = $current ($currentKind)"
    }

    # --- Short-circuit if already compliant ---------------------------------
    if ($currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and [int64]$current -ge $minimumKB) {
        $msg = "Control ID ${ctl}: already compliant ($valueName = $current KB). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    # --- Confirmation --------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $ctl"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${ctl}: System log maximum size"

    # --- Apply ---------------------------------------------------------------
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${ctl}: created key $regPath"
        }

        # Wrong value type (e.g. REG_SZ) fails OVAL checks - remove before rewriting
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${ctl}: removed $valueName with incorrect type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $targetKB -Force -ErrorAction Stop | Out-Null

        # --- Verify ----------------------------------------------------------
        $key         = Get-Item -Path $regPath -ErrorAction Stop
        $verifyValue = $key.GetValue($valueName)
        $verifyKind  = $key.GetValueKind($valueName)

        if ($verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and [int64]$verifyValue -ge $minimumKB) {
            $cmdOutput = "Set System log maximum size policy to $verifyValue KB ($verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  "Control ID ${ctl}: $cmdOutput - verified"
            Write-Host "Effective channel size applies after policy refresh/reboot. Check with: wevtutil gl System"
        } else {
            $msg = "Control ID ${ctl}: FAIL - verification read back $valueName = $verifyValue ($verifyKind)"
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${ctl}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${ctl}: $_"
    }
}