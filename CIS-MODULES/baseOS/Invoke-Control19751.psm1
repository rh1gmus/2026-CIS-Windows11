<#
.SYNOPSIS
    CIS 19.7.5.1 - Ensure 'Do not preserve zone information in file attachments' is set to 'Disabled'.

.DESCRIPTION
    Sets HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments\SaveZoneInformation = 2 (REG_DWORD)
    for every local/domain user profile (S-1-5-21-*) on the system. 2 = Disabled (zone information is preserved).
    GP path: User Configuration\Policies\Administrative Templates\Windows Components\Attachment Manager\
             Do not preserve zone information in file attachments
    This is a per-user setting. Hives of logged-on users are already loaded under HKEY_USERS; hives of
    users who are not logged on are temporarily loaded from NTUSER.DAT, updated, and unloaded.
    Short-circuits if all profiles are already compliant. Verifies each value after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: None - this is the default behavior. Downloaded files keep their Mark-of-the-Web so Attachment
            Manager can warn users before opening files from untrusted zones.
#>

function Invoke-Control19751 {
    param([bool]$Apply = $false)

    $controlId   = '19.7.5.1'
    $title       = "Ensure 'Do not preserve zone information in file attachments' is set to 'Disabled'"
    $subKey      = 'Software\Microsoft\Windows\CurrentVersion\Policies\Attachments'
    $valueName   = 'SaveZoneInformation'
    $targetValue = 2
    $tempPrefix  = 'CIS19751_'

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Enumerate user profiles ---
    $profileListPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $userProfiles = @()
    try {
        $userProfiles = @(Get-ChildItem -Path $profileListPath -ErrorAction Stop |
            Where-Object { $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$' } |
            ForEach-Object {
                [PSCustomObject]@{
                    Sid         = $_.PSChildName
                    ProfilePath = [Environment]::ExpandEnvironmentVariables([string]$_.GetValue('ProfileImagePath'))
                }
            })
    } catch {
        $msg = "ERROR enumerating user profiles for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    if ($userProfiles.Count -eq 0) {
        $msg = "Control ID ${controlId}: No user profiles found. No changes made."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    # --- Helpers ---
    function Read-ZoneValue([string]$root) {
        try {
            return (Get-ItemProperty -Path "$root\$subKey" -Name $valueName -ErrorAction Stop).$valueName
        } catch {
            return $null
        }
    }

    function Mount-UserHive($userProfile) {
        $hiveName = "$tempPrefix$($userProfile.Sid)"
        $ntuser   = Join-Path $userProfile.ProfilePath 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $ntuser)) { return $null }
        $null = & reg.exe load "HKU\$hiveName" "$ntuser" 2>&1
        if ($LASTEXITCODE -ne 0) { return $null }
        return "Registry::HKEY_USERS\$hiveName"
    }

    function Dismount-UserHive([string]$sid) {
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        $null = & reg.exe unload "HKU\$tempPrefix$sid" 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Log "Control ID ${controlId}: WARNING - failed to unload temporary hive for $sid"
        }
    }

    # --- Current state check / short-circuit ---
    $nonCompliant = @()
    foreach ($p in $userProfiles) {
        $root    = "Registry::HKEY_USERS\$($p.Sid)"
        $mounted = $false
        if (-not (Test-Path $root)) {
            $root = Mount-UserHive $p
            if ($null -eq $root) {
                Write-Log "Control ID ${controlId}: Skipping $($p.Sid) - hive could not be loaded ($($p.ProfilePath))"
                continue
            }
            $mounted = $true
        }

        $current = Read-ZoneValue $root
        if ($mounted) { Dismount-UserHive $p.Sid }

        $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
        if ($current -ne $targetValue) {
            $nonCompliant += $p
            Write-Host "Current: [$($p.Sid)] $valueName = $currentDisplay | Target: $targetValue"
            Write-Log "Control ID ${controlId}: Non-compliant. [$($p.Sid)] $valueName = $currentDisplay"
        }
    }

    if ($nonCompliant.Count -eq 0) {
        $msg = "Control ID ${controlId}: Already compliant for all user profiles ($valueName = $targetValue). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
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
    foreach ($p in $nonCompliant) {
        $root    = "Registry::HKEY_USERS\$($p.Sid)"
        $mounted = $false
        try {
            if (-not (Test-Path $root)) {
                $root = Mount-UserHive $p
                if ($null -eq $root) { throw "Unable to load hive from $($p.ProfilePath)\NTUSER.DAT" }
                $mounted = $true
            }

            $keyPath = "$root\$subKey"
            if (-not (Test-Path $keyPath)) {
                New-Item -Path $keyPath -Force -ErrorAction Stop | Out-Null
                Write-Log "Control ID ${controlId}: Created registry key HKU\$($p.Sid)\$subKey"
            }

            New-ItemProperty -Path $keyPath -Name $valueName -Value $targetValue `
                -PropertyType DWord -Force -ErrorAction Stop | Out-Null

            # --- Verify ---
            $item     = Get-Item -Path $keyPath -ErrorAction Stop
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
            if ($mounted) { Dismount-UserHive $p.Sid }
        }
    }

    Write-Host "Note: On domain-joined systems, a user GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
}
