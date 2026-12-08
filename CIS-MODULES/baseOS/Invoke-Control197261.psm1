<#
.SYNOPSIS
    CIS 19.7.26.1 - Ensure 'Prevent users from sharing files within their profile.' is set to 'Enabled'.

.DESCRIPTION
    Sets HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoInplaceSharing = 1 (REG_DWORD)
    for every local/domain user profile (S-1-5-21-*) on the machine.
    GP path: User Configuration\Policies\Administrative Templates\Windows Components\Network Sharing\
             Prevent users from sharing files within their profile.
    This is a per-user (HKCU) setting. Hives already loaded under HKEY_USERS are processed directly;
    profiles that are not logged on have their NTUSER.DAT temporarily loaded, remediated, and unloaded.
    Short-circuits if all profiles are already compliant. Verifies each value after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Users cannot share files within their profile using the sharing wizard. The sharing wizard
            cannot create a share at %root%\Users and can only be used to create SMB shares on folders.
#>

function Invoke-Control197261 {
    param([bool]$Apply = $false)

    $controlId   = '19.7.26.1'
    $title       = "Ensure 'Prevent users from sharing files within their profile.' is set to 'Enabled'"
    $subKey      = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $valueName   = 'NoInplaceSharing'
    $targetValue = 1
    $tempPrefix  = 'CIS_197261_'

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Enumerate user profiles ---
    $profiles = @()
    try {
        $profiles = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop |
            Where-Object { $_.PSChildName -like 'S-1-5-21-*' } |
            ForEach-Object {
                [pscustomobject]@{
                    Sid         = $_.PSChildName
                    ProfilePath = [Environment]::ExpandEnvironmentVariables((Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue).ProfileImagePath)
                }
            }
    } catch {
        $msg = "ERROR enumerating user profiles for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # Include any loaded user hives not listed in ProfileList
    $loadedSids = Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -like 'S-1-5-21-*' -and $_.PSChildName -notlike '*_Classes' } |
        ForEach-Object { $_.PSChildName }
    foreach ($sid in $loadedSids) {
        if ($profiles.Sid -notcontains $sid) {
            $profiles += [pscustomobject]@{ Sid = $sid; ProfilePath = $null }
        }
    }

    if (-not $profiles -or $profiles.Count -eq 0) {
        $msg = "Control ID ${controlId}: No user profiles found. No changes made."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    # --- Helpers: mount / unmount hive ---
    $mountHive = {
        param($p)
        if ($loadedSids -contains $p.Sid) {
            return [pscustomobject]@{ Root = "Registry::HKEY_USERS\$($p.Sid)"; Temp = $null }
        }
        if (-not $p.ProfilePath) { return $null }
        $ntuser = Join-Path $p.ProfilePath 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $ntuser)) { return $null }
        $tempName = "$tempPrefix$($p.Sid)"
        & reg.exe load "HKU\$tempName" "$ntuser" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { return $null }
        return [pscustomobject]@{ Root = "Registry::HKEY_USERS\$tempName"; Temp = $tempName }
    }

    $unmountHive = {
        param($m)
        if ($m -and $m.Temp) {
            [gc]::Collect()
            [gc]::WaitForPendingFinalizers()
            & reg.exe unload "HKU\$($m.Temp)" 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Log "Control ID ${controlId}: WARNING - failed to unload temporary hive HKU\$($m.Temp)"
            }
        }
    }

    # --- Current state check / short-circuit ---
    $nonCompliant = @()
    foreach ($p in $profiles) {
        $m = & $mountHive $p
        if (-not $m) {
            Write-Log "Control ID ${controlId}: Skipping $($p.Sid) - hive not loaded and NTUSER.DAT unavailable"
            continue
        }
        try {
            $current = $null
            try {
                $current = (Get-ItemProperty -Path "$($m.Root)\$subKey" -Name $valueName -ErrorAction Stop).$valueName
            } catch {
                $current = $null
            }
            if ($current -ne $targetValue) {
                $display = if ($null -eq $current) { '<not set>' } else { $current }
                $nonCompliant += [pscustomobject]@{ Profile = $p; Current = $display }
            }
        } finally {
            & $unmountHive $m
        }
    }

    if ($nonCompliant.Count -eq 0) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $targetValue for all user profiles). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    foreach ($nc in $nonCompliant) {
        Write-Host "Current: [$($nc.Profile.Sid)] $valueName = $($nc.Current) | Target: $targetValue"
        Write-Log "Control ID ${controlId}: Non-compliant. [$($nc.Profile.Sid)] $valueName = $($nc.Current)"
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation to $($nonCompliant.Count) user profile(s)? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $title"
    } else {
        Write-Log "Auto-applying remediation for Control ID ${controlId} (-Apply)"
    }

    # --- Apply ---
    foreach ($nc in $nonCompliant) {
        $p = $nc.Profile
        $m = & $mountHive $p
        if (-not $m) {
            $msg = "Control ID ${controlId}: ERROR - could not load hive for $($p.Sid)"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            continue
        }
        try {
            $regPath = "$($m.Root)\$subKey"
            if (-not (Test-Path $regPath)) {
                New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
                Write-Log "Control ID ${controlId}: Created registry key HKU\$($p.Sid)\$subKey"
            }

            New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
                -PropertyType DWord -Force -ErrorAction Stop | Out-Null

            # --- Verify ---
            $item     = Get-Item -Path $regPath -ErrorAction Stop
            $verified = $item.GetValue($valueName)
            $kind     = $item.GetValueKind($valueName)
            $item.Close()
            $item = $null

            if ($verified -eq $targetValue -and $kind -eq 'DWord') {
                $msg = "Control ID ${controlId}: [$($p.Sid)] Set $valueName = $verified (REG_DWORD). PASS"
                Write-Host $msg -ForegroundColor Green
                Write-Log $msg
            } else {
                $msg = "Control ID ${controlId}: [$($p.Sid)] Verification FAILED. $valueName = $verified ($kind)"
                Write-Host $msg -ForegroundColor Red
                Write-Log $msg
            }
        } catch {
            $msg = "ERROR applying remediation for Control ID ${controlId} [$($p.Sid)]: $_"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        } finally {
            & $unmountHive $m
        }
    }

    Write-Host "Note: This is a per-user setting. New profiles created later will not inherit it unless set via GPO or the Default User hive." -ForegroundColor Yellow
    Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
}
