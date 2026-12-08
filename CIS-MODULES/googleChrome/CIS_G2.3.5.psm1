<#
.SYNOPSIS
    CIS 2.3.5 (Google Chrome) - Ensure 'Block third-party storage partitioning for these origins' Is Configured.

.DESCRIPTION
    Configures the Chrome list policy ThirdPartyStoragePartitioningBlockedForOrigins.
    Registry: HKLM\SOFTWARE\Policies\Google\Chrome\ThirdPartyStoragePartitioningBlockedForOrigins
              (subkey) containing REG_SZ values named "1", "2", ... each holding one origin.
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Content settings\Block third-party storage partitioning for these origins
    Blocks third-party storage partitioning for the listed top-level origins.

    This list is organization-specific. Test-CIS_G2_3_5 reports compliant when the subkey
    exists and holds at least one non-empty entry. Set-CIS_G2_3_5 requires -Origins and
    refuses (logs and returns) when none are supplied rather than guessing. When applied, the
    numbered entries are replaced with exactly the supplied list. Supports -WhatIf and logs
    before/after values.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: User experience may vary between allowed sites and blocked sites.

.EXAMPLE
    Set-CIS_G2_3_5 -Origins 'https://tracker.example.com','https://ads.example.net' -WhatIf
#>

$script:ControlId   = 'G2.3.5'
$script:Title       = "Ensure 'Block third-party storage partitioning for these origins' Is Configured"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome\ThirdPartyStoragePartitioningBlockedForOrigins'
$script:ValueName   = 'ThirdPartyStoragePartitioningBlockedForOrigins'
$script:TargetValue = '<organization-defined list of origins (at least one entry)>'

function Get-CIS_G2_3_5_CurrentValue {
    # Returns the list entries ordered by numeric value name, or $null if the subkey is missing/empty.
    try {
        if (-not (Test-Path $script:RegPath)) { return $null }
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        $names = @($item.GetValueNames() | Where-Object { $_ -match '^\d+$' } | Sort-Object { [int]$_ })
        if ($names.Count -eq 0) { return $null }
        $entries = @(foreach ($n in $names) {
            $v = $item.GetValue($n)
            if (-not [string]::IsNullOrWhiteSpace([string]$v)) { [string]$v }
        })
        if ($entries.Count -eq 0) { return $null }
        return ,$entries
    } catch {
        return $null
    }
}

function Test-CIS_G2_3_5 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G2_3_5_CurrentValue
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

function Set-CIS_G2_3_5 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Organization-approved origins to block third-party storage partitioning for.
        [string[]]$Origins
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_3_5
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { (@($state.Current) -join '; ') }
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $beforeDisplay (Target: $($script:TargetValue))"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName configured with $(@($state.Current).Count) entr(ies): $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $($script:TargetValue)"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"

    # --- Require organization-specific input ---
    $clean = @($Origins | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() } | Select-Object -Unique)
    if ($clean.Count -eq 0) {
        $msg = "Control ID ${controlId}: No origins supplied (-Origins). This list is organization-specific; refusing to guess. No changes made."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    $targetDisplay = $clean -join '; '

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess($regPath, "Set list entries 1..$($clean.Count) (REG_SZ) to: $targetDisplay (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath entries from $beforeDisplay to $targetDisplay (REG_SZ values 1..$($clean.Count))"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove existing numbered entries so the list matches exactly what was supplied.
        $existing = (Get-Item -Path $regPath -ErrorAction Stop).GetValueNames() | Where-Object { $_ -match '^\d+$' }
        foreach ($n in $existing) {
            Remove-ItemProperty -Path $regPath -Name $n -Force -ErrorAction Stop
        }

        for ($i = 0; $i -lt $clean.Count; $i++) {
            New-ItemProperty -Path $regPath -Name ([string]($i + 1)) -Value $clean[$i] `
                -PropertyType String -Force -ErrorAction Stop | Out-Null
        }

        # --- Verify / after state ---
        $after = @(Get-CIS_G2_3_5_CurrentValue)
        $afterDisplay = if ($after.Count -eq 0 -or $null -eq $after[0]) { '<not set>' } else { $after -join '; ' }
        $item = Get-Item -Path $regPath -ErrorAction Stop
        $kindsOk = -not (@($item.GetValueNames() | Where-Object { $_ -match '^\d+$' } |
            Where-Object { $item.GetValueKind($_) -ne 'String' }).Count)
        $match = ($after.Count -eq $clean.Count) -and (-not (Compare-Object -ReferenceObject $clean -DifferenceObject $after -SyncWindow 0))

        if ($match -and $kindsOk) {
            $msg = "Control ID ${controlId}: AFTER $valueName = $afterDisplay (REG_SZ list). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $afterDisplay. Verification FAIL"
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

Export-ModuleMember -Function Test-CIS_G2_3_5, Set-CIS_G2_3_5
