<#
.SYNOPSIS
    CIS 18.4.2 - Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)'

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10\Start = 4 (REG_DWORD, Disabled).

    On Windows 11 the SMB1 client component is usually not installed, so the mrxsmb10 key
    does not exist. CIS-CAT's OVAL check uses "At Least One Exists", so a missing key is a
    FAIL ("No matching system items were found"). This module creates the key and value,
    which mirrors what the MS Security Guide ADMX does when applied via GPO.

    Per Microsoft's guidance for disabling the SMB1 client via policy, LanmanWorkstation must
    not depend on MRxSmb10 once the driver is disabled, or the Workstation service can fail to
    start. If MRxSmb10 is present in LanmanWorkstation\DependOnService, it is removed and all
    other dependencies are preserved (merge semantics, not a hardcoded list).

    NEVER set this policy to "Disabled" in GPO - that deletes the Start value entirely.

.NOTES
    Author: Rob Stark
    Control: 18.4.2 (CIS Windows 11 L1)
    Requires: Administrator, reboot to take effect
    Impact: Legacy systems/appliances that only speak SMBv1 (XP/2003-era, old NAS, scanners)
            will no longer be reachable from this host.
#>

function Invoke-Control1842 {
    param([bool]$Apply = $false)

    $controlId    = '18.4.2'
    $svcKey       = 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'
    $wksKey       = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation'
    $desiredStart = 4

    Write-Host "`nControl ID ${controlId}: Configure SMB v1 client driver = Enabled: Disable driver (recommended)"

    # --- Helper: read current state ---------------------------------------
    function Get-Smb1ClientState {
        $state = [ordered]@{
            KeyExists   = Test-Path $svcKey
            Start       = $null
            StartKind   = $null
            Deps        = @()
            DepHasSmb1  = $false
        }
        if ($state.KeyExists) {
            $item = Get-Item -Path $svcKey
            if ($item.GetValueNames() -contains 'Start') {
                $state.Start     = $item.GetValue('Start')
                $state.StartKind = $item.GetValueKind('Start')
            }
        }
        if (Test-Path $wksKey) {
            $wks = Get-Item -Path $wksKey
            if ($wks.GetValueNames() -contains 'DependOnService') {
                $state.Deps = @($wks.GetValue('DependOnService'))
            }
        }
        $state.DepHasSmb1 = [bool]($state.Deps | Where-Object { $_ -ieq 'MRxSmb10' })
        return [pscustomobject]$state
    }

    $before = Get-Smb1ClientState
    $stateMsg = "Control ID ${controlId} current state: mrxsmb10 key exists=$($before.KeyExists), " +
                "Start=$($before.Start) ($($before.StartKind)), " +
                "LanmanWorkstation DependOnService=[$($before.Deps -join ', ')]"
    Write-Host $stateMsg
    Write-Log  $stateMsg

    # --- Short-circuit if already compliant --------------------------------
    $isCompliant = $before.KeyExists -and
                   $before.Start -eq $desiredStart -and
                   $before.StartKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and
                   -not $before.DepHasSmb1

    if ($isCompliant) {
        $msg = "Control ID ${controlId} already compliant (mrxsmb10 Start=4 DWORD, no MRxSmb10 dependency). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    # --- Confirmation ------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Configure SMB v1 client driver"

    # --- Remediate ---------------------------------------------------------
    try {
        if (-not $before.KeyExists) {
            New-Item -Path $svcKey -Force -ErrorAction Stop | Out-Null
            Write-Log "Created $svcKey (SMB1 client not installed; key required for CIS-CAT existence check)"
        }

        # Remove first if the value exists with the wrong type, so the DWORD write is clean
        if ($null -ne $before.StartKind -and $before.StartKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $svcKey -Name Start -ErrorAction Stop
            Write-Log "Removed mrxsmb10\Start with incorrect type $($before.StartKind)"
        }

        New-ItemProperty -Path $svcKey -Name Start -PropertyType DWord -Value $desiredStart -Force -ErrorAction Stop | Out-Null
        Write-Log "Set mrxsmb10\Start = $desiredStart (REG_DWORD)"

        if ($before.DepHasSmb1) {
            $newDeps = [string[]]@($before.Deps | Where-Object { $_ -ine 'MRxSmb10' })
            New-ItemProperty -Path $wksKey -Name DependOnService -PropertyType MultiString -Value $newDeps -Force -ErrorAction Stop | Out-Null
            Write-Log "Updated LanmanWorkstation DependOnService: [$($before.Deps -join ', ')] -> [$($newDeps -join ', ')]"
        }

        # --- Verify --------------------------------------------------------
        $after = Get-Smb1ClientState
        $verified = $after.KeyExists -and
                    $after.Start -eq $desiredStart -and
                    $after.StartKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and
                    -not $after.DepHasSmb1

        if ($verified) {
            $cmdOutput = "Control ID ${controlId}: SMB v1 client driver disabled (Start=4). Reboot required to take effect."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $fail = "Control ID ${controlId} VERIFY FAIL: Start=$($after.Start) ($($after.StartKind)), " +
                    "DependOnService=[$($after.Deps -join ', ')]"
            Write-Host $fail -ForegroundColor Red
            Write-Log  $fail
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}