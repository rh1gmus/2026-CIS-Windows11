<#
.SYNOPSIS
    CIS 18.6.8.4 - Ensure 'Enable insecure guest logons' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\AllowInsecureGuestAuth
    to REG_DWORD 0 so the SMB client rejects unauthenticated guest access to SMB servers.

    GP path: Computer Configuration\Policies\Administrative Templates\Network\
             Lanman Workstation\Enable insecure guest logons = Disabled

    CIS-CAT OVAL check requires the value to EXIST and equal 0. Windows 10 1709+ defaults to
    disabled behavior, but an absent value still fails the scan - the value must be written.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
    Impact:  Breaks access to NAS/file servers that only offer guest (unauthenticated) SMB shares.
             On domain-joined machines, a GPO may override this at the next policy refresh.
#>

function Invoke-Control18684 {
    param([bool]$Apply = $false)

    $controlId   = '18.6.8.4'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
    $valueName   = 'AllowInsecureGuestAuth'
    $desired     = 0

    Write-Host "`nControl ID ${controlId}: Ensure 'Enable insecure guest logons' is set to 'Disabled'"

    # Short-circuit if already compliant (value exists, correct type, correct data)
    try {
        $key = Get-Item -Path $regPath -ErrorAction Stop
        $current = $key.GetValue($valueName, $null)
        $kind    = if ($null -ne $current) { $key.GetValueKind($valueName) } else { $null }
    } catch {
        $current = $null
        $kind    = $null
    }

    if ($null -ne $current -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and [int]$current -eq $desired) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $current, REG_DWORD). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not present>' } else { "$current ($kind)" }
    Write-Host "Current value: $currentDisplay  |  Desired: $desired (REG_DWORD)"
    Write-Log  "Control ID ${controlId}: current $valueName = $currentDisplay"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID $controlId"
    } else {
        Write-Log "Auto-applying remediation for Control ID $controlId (-Apply)"
    }

    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        # Remove first if a value of the wrong type exists, so the type is guaranteed DWORD
        if ($null -ne $current -and $kind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: removed existing $valueName of wrong type ($kind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $desired -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verifyKey  = Get-Item -Path $regPath -ErrorAction Stop
        $verifyVal  = $verifyKey.GetValue($valueName, $null)
        $verifyKind = $verifyKey.GetValueKind($valueName)

        if ($null -ne $verifyVal -and [int]$verifyVal -eq $desired -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - set $valueName = $desired (REG_DWORD). SMB client will reject insecure guest logons."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput

            if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
                $gpoNote = "Control ID ${controlId}: NOTE - machine is domain-joined; a GPO setting for 'Enable insecure guest logons' may override this at next refresh."
                Write-Host $gpoNote -ForegroundColor Yellow
                Write-Log  $gpoNote
            }
        } else {
            throw "Verification failed: read back '$verifyVal' ($verifyKind), expected $desired (DWord)"
        }
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log  $err
    }
}