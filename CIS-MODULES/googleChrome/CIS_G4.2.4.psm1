<#
.SYNOPSIS
    CIS 4.2.4 (Google Chrome) - Ensure 'Block clipboard on these sites' Is Configured.

.DESCRIPTION
    Configures the Chrome list policy ClipboardBlockedForUrls:
        HKLM\SOFTWARE\Policies\Google\Chrome\ClipboardBlockedForUrls
            "1" = <url pattern> (REG_SZ)
            "2" = <url pattern> (REG_SZ)
            ...
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Content settings\Block clipboard on these sites
    Denies the listed URL patterns access to the clipboard site permission. Acts as a backup
    to DefaultClipboardSetting in case that policy is enabled, left at default, or removed.

    This control is organization-specific. Test-CIS_G4_2_4 reports compliant when the
    ClipboardBlockedForUrls subkey exists and contains at least one non-empty REG_SZ entry.
    Set-CIS_G4_2_4 requires the site patterns via -Sites and refuses (logs and returns) when
    none are supplied. Supplied patterns are merged into any existing list (existing entries
    are preserved; missing patterns are appended at the next free numeric index).
    Set logs before/after values, short-circuits if already compliant, supports -WhatIf,
    and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Clipboard functionality may not work identically for every site.
#>

$script:ControlId   = 'G4.2.4'
$script:Title       = "Ensure 'Block clipboard on these sites' Is Configured"
$script:BasePath    = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$script:ValueName   = 'ClipboardBlockedForUrls'
$script:RegPath     = "$($script:BasePath)\$($script:ValueName)"
$script:TargetValue = 'List of blocked URL patterns configured (>= 1 REG_SZ entry)'

function Get-CIS_G4_2_4_CurrentValue {
    # Returns an ordered list of the configured patterns (sorted by numeric value name), or $null.
    try {
        if (-not (Test-Path $script:RegPath)) { return $null }
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        $entries = foreach ($name in $item.GetValueNames()) {
            if ($name -notmatch '^\d+$') { continue }
            if ($item.GetValueKind($name) -ne 'String') { continue }
            $data = [string]$item.GetValue($name)
            if ([string]::IsNullOrWhiteSpace($data)) { continue }
            [pscustomobject]@{ Index = [int]$name; Value = $data }
        }
        $list = @($entries | Sort-Object Index | ForEach-Object { $_.Value })
        if ($list.Count -eq 0) { return $null }
        return ,$list
    } catch {
        return $null
    }
}

function Test-CIS_G4_2_4 {
    [CmdletBinding()]
    param()

    $current   = Get-CIS_G4_2_4_CurrentValue
    $compliant = ($null -ne $current) -and (@($current).Count -gt 0)

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = $script:TargetValue
        Compliant = $compliant
    }
}

function Set-CIS_G4_2_4 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Organization-specific URL patterns to block from the clipboard permission,
        # e.g. 'https://www.example.com', '[*.]example.edu'
        [string[]]$Sites
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    $requested = @($Sites | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                   ForEach-Object { $_.Trim() } | Select-Object -Unique)

    # --- Before state ---
    $state = Test-CIS_G4_2_4
    $beforeList    = @($state.Current | Where-Object { $_ })
    $beforeDisplay = if ($beforeList.Count -eq 0) { '<not set>' } else { $beforeList -join '; ' }
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $beforeDisplay (Target: $($script:TargetValue))"

    $missing = @($requested | Where-Object { $beforeList -notcontains $_ })

    if ($state.Compliant -and $missing.Count -eq 0) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    if ($requested.Count -eq 0) {
        $msg = "Control ID ${controlId}: Non-compliant ($valueName = $beforeDisplay) but no site patterns supplied. " +
               "This control is organization-specific; re-run Set-CIS_G4_2_4 -Sites <patterns>. No changes made."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Adding: $($missing -join '; ')"
    Write-Log "Control ID ${controlId}: Current $valueName = $beforeDisplay. Patterns to add: $($missing -join '; ')"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess($regPath, "Add REG_SZ list entries: $($missing -join '; ')")) {
        Write-Log "Control ID ${controlId}: WhatIf - would add to $regPath (REG_SZ): $($missing -join '; ') (existing: $beforeDisplay)"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        $item = Get-Item -Path $regPath -ErrorAction Stop
        $usedIdx = @($item.GetValueNames() | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
        $next = if ($usedIdx.Count -gt 0) { ($usedIdx | Measure-Object -Maximum).Maximum + 1 } else { 1 }

        foreach ($site in $missing) {
            New-ItemProperty -Path $regPath -Name ([string]$next) -Value $site `
                -PropertyType String -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Added $regPath\$next = $site (REG_SZ)"
            $next++
        }

        # --- Verify / after state ---
        $after        = @(Get-CIS_G4_2_4_CurrentValue | Where-Object { $_ })
        $afterDisplay = if ($after.Count -eq 0) { '<not set>' } else { $after -join '; ' }
        $stillMissing = @($requested | Where-Object { $after -notcontains $_ })

        if ($after.Count -gt 0 -and $stillMissing.Count -eq 0) {
            $msg = "Control ID ${controlId}: AFTER $valueName = $afterDisplay (REG_SZ list). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $afterDisplay. Verification FAIL (missing: $($stillMissing -join '; '))"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "Control ID ${controlId}: ERROR applying remediation: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_G4_2_4, Set-CIS_G4_2_4
