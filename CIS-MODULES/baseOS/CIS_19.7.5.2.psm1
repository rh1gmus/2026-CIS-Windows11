<#
.SYNOPSIS
    CIS 19.7.5.2 - Ensure 'Notify antivirus programs when opening attachments' is set to 'Enabled'.

.DESCRIPTION
    Sets HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments\ScanWithAntiVirus = 3 (REG_DWORD)
    for every local/domain user profile (S-1-5-21-*) on the machine.
    GP path: User Configuration\Policies\Administrative Templates\Windows Components\Attachment Manager\Notify antivirus programs when opening attachments
    This is a per-user (HKCU) setting. Hives already loaded under HKEY_USERS are processed directly;
    profiles that are not logged on have their NTUSER.DAT temporarily loaded, processed and unloaded.
    The Default User profile is not changed, so accounts created later are not covered until the GPO applies.

    Test-CIS_19_7_5_2 reports each profile's current vs. target value without making changes.
    Set-CIS_19_7_5_2 logs the before values, short-circuits if every profile is already compliant,
    applies the change (honours -WhatIf / -Confirm), then re-reads and logs the after value with PASS/FAIL.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Windows tells the registered antivirus program(s) to scan the file when a user opens a file
            attachment. If the antivirus program fails, the attachment is blocked from being opened.
#>

$script:ControlId   = '19.7.5.2'
$script:Title       = 'Ensure ''Notify antivirus programs when opening attachments'' is set to ''Enabled'''
$script:SubKey      = 'Software\Microsoft\Windows\CurrentVersion\Policies\Attachments'
$script:ValueName   = 'ScanWithAntiVirus'
$script:TargetValue = 3
$script:TempPrefix  = 'CIS_19_7_5_2_'

function Get-CIS_19_7_5_2_Profiles {
    $profiles = @()
    try {
        $profiles = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop |
            Where-Object { $_.PSChildName -like 'S-1-5-21-*' } |
            ForEach-Object {
                [pscustomobject]@{
                    Sid         = $_.PSChildName
                    ProfilePath = [Environment]::ExpandEnvironmentVariables((Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue).ProfileImagePath)
                }
            })
    } catch {
        Write-Log "Control ID $($script:ControlId): ERROR enumerating user profiles: $_"
    }

    # Include loaded user hives that are not listed in ProfileList
    $loaded = Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -like 'S-1-5-21-*' -and $_.PSChildName -notlike '*_Classes' } |
        ForEach-Object { $_.PSChildName }
    foreach ($sid in $loaded) {
        if ($profiles.Sid -notcontains $sid) {
            $profiles += [pscustomobject]@{ Sid = $sid; ProfilePath = $null }
        }
    }
    return $profiles
}

function Mount-CIS_19_7_5_2_Hive {
    param([Parameter(Mandatory)]$Profile)
    if (Test-Path -LiteralPath "Registry::HKEY_USERS\$($Profile.Sid)") {
        return [pscustomobject]@{ Root = "Registry::HKEY_USERS\$($Profile.Sid)"; Temp = $null }
    }
    if (-not $Profile.ProfilePath) { return $null }
    $ntuser = Join-Path $Profile.ProfilePath 'NTUSER.DAT'
    if (-not (Test-Path -LiteralPath $ntuser)) { return $null }
    $tempName = "$($script:TempPrefix)$($Profile.Sid)"
    & reg.exe load "HKU\$tempName" "$ntuser" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { return $null }
    return [pscustomobject]@{ Root = "Registry::HKEY_USERS\$tempName"; Temp = $tempName }
}

function Dismount-CIS_19_7_5_2_Hive {
    param($Mount)
    if ($Mount -and $Mount.Temp) {
        [gc]::Collect()
        [gc]::WaitForPendingFinalizers()
        & reg.exe unload "HKU\$($Mount.Temp)" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Log "Control ID $($script:ControlId): WARNING - failed to unload temporary hive HKU\$($Mount.Temp)"
        }
    }
}

function Get-CIS_19_7_5_2_State {
    # One entry per profile whose hive could be opened: Sid, Current ($null when unset).
    foreach ($p in (Get-CIS_19_7_5_2_Profiles)) {
        $m = Mount-CIS_19_7_5_2_Hive -Profile $p
        if (-not $m) {
            Write-Log "Control ID $($script:ControlId): Skipping $($p.Sid) - hive not loaded and NTUSER.DAT unavailable"
            continue
        }
        try {
            $current = try { (Get-ItemProperty -Path "$($m.Root)\$($script:SubKey)" -Name $script:ValueName -ErrorAction Stop).($script:ValueName) } catch { $null }
            [pscustomobject]@{ Profile = $p; Sid = $p.Sid; Current = $current }
        } finally {
            Dismount-CIS_19_7_5_2_Hive -Mount $m
        }
    }
}

function Test-CIS_19_7_5_2 {
    [CmdletBinding()]
    param()

    $state = @(Get-CIS_19_7_5_2_State)
    $bad   = @($state | Where-Object { $_.Current -ne $script:TargetValue -or $null -eq $_.Current })

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = "HKU\<SID>\$($script:SubKey)"
        ValueName = $script:ValueName
        Current   = ($state | ForEach-Object { "$($_.Sid)=$(if ($null -eq $_.Current) { '<not set>' } else { $_.Current })" }) -join '; '
        Target    = $script:TargetValue
        Compliant = ($state.Count -gt 0 -and $bad.Count -eq 0)
    }
}

function Set-CIS_19_7_5_2 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $target    = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = @(Get-CIS_19_7_5_2_State)
    if ($state.Count -eq 0) {
        $msg = "Control ID ${controlId}: No readable user profiles found. No changes made."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }
    foreach ($s in $state) {
        $disp = if ($null -eq $s.Current) { '<not set>' } else { $s.Current }
        Write-Log "Control ID ${controlId}: BEFORE [$($s.Sid)] $($script:ValueName) = $disp (Target: $target)"
    }
    $pending = @($state | Where-Object { $null -eq $_.Current -or $_.Current -ne $target })

    if ($pending.Count -eq 0) {
        $msg = "Control ID ${controlId}: Already compliant ($($script:ValueName) = $target for all user profiles). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    # --- Apply ---
    $applied = $false
    foreach ($s in $pending) {
        $disp = if ($null -eq $s.Current) { '<not set>' } else { $s.Current }
        Write-Host "Current: [$($s.Sid)] $($script:ValueName) = $disp | Target: $target"

        if (-not $PSCmdlet.ShouldProcess("HKU\$($s.Sid)\$($script:SubKey)\$($script:ValueName)", "Set REG_DWORD value to $target (was $disp)")) {
            $msg = "Control ID ${controlId}: WhatIf - would set [$($s.Sid)] $($script:ValueName) from $disp to $target (REG_DWORD)."
            Write-Host $msg -ForegroundColor Cyan
            Write-Log $msg
            continue
        }

        $applied = $true
        $m = Mount-CIS_19_7_5_2_Hive -Profile $s.Profile
        if (-not $m) {
            $msg = "Control ID ${controlId}: ERROR - could not load hive for $($s.Sid)"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            continue
        }
        try {
            $key = "$($m.Root)\$($script:SubKey)"
            if (-not (Test-Path -LiteralPath $key)) {
                New-Item -Path $key -Force -ErrorAction Stop | Out-Null
                Write-Log "Control ID ${controlId}: Created registry key HKU\$($s.Sid)\$($script:SubKey)"
            }
            New-ItemProperty -Path $key -Name $script:ValueName -Value $target -PropertyType DWord -Force -ErrorAction Stop | Out-Null

            # --- Verify / After state ---
            $item  = Get-Item -LiteralPath $key -ErrorAction Stop
            $after = $item.GetValue($script:ValueName)
            $kind  = $item.GetValueKind($script:ValueName)
            if ($after -eq $target -and "$kind" -eq 'DWord') {
                $msg = "Control ID ${controlId}: AFTER [$($s.Sid)] $($script:ValueName) = $after (REG_DWORD). PASS"
                Write-Host $msg -ForegroundColor Green
            } else {
                $msg = "Control ID ${controlId}: AFTER [$($s.Sid)] $($script:ValueName) = $after ($kind). FAIL"
                Write-Host $msg -ForegroundColor Red
            }
            Write-Log $msg
        } catch {
            $msg = "Control ID ${controlId}: ERROR applying remediation for $($s.Sid): $_"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        } finally {
            Dismount-CIS_19_7_5_2_Hive -Mount $m
        }
    }

    if ($applied) { Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow }
}

Export-ModuleMember -Function Test-CIS_19_7_5_2, Set-CIS_19_7_5_2
