<#
.SYNOPSIS
    CIS 2.3.2 (Google Chrome) - Ensure 'Configure allowed app/extension types' is set to
    'Enabled: extension, hosted_app, platform_app, theme'.

.DESCRIPTION
    List policy ExtensionAllowedTypes. Writes REG_SZ values under the subkey
    HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionAllowedTypes:
        1 = extension
        2 = hosted_app
        3 = platform_app
        4 = theme
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Extensions\Configure allowed app/extension types

    Comparison semantics: this is an ALLOWLIST, so any extra type would widen what users can
    install. The control is therefore treated as requiring an EXACT list:
      - Test-CIS_G2_3_2 is compliant only when the set of entry values equals the target set
        (order-insensitive, case-insensitive).
      - Set-CIS_G2_3_2 writes entries "1".."4" and removes any other entries under the subkey.
        Use -PreserveExtraEntries to keep unrelated extra entries (the control will then still
        report non-compliant if extras remain).
    Set-CIS_G2_3_2 logs before/after values, short-circuits if already compliant, supports
    -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Extensions already installed will be removed if their type is not allowed and the
            extension itself is not allowlisted.
#>

$script:ControlId   = 'G2.3.2'
$script:Title       = "Ensure 'Configure allowed app/extension types' is set to 'Enabled: extension, hosted_app, platform_app, theme'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionAllowedTypes'
$script:ValueName   = 'ExtensionAllowedTypes'
$script:TargetValue = @('extension', 'hosted_app', 'platform_app', 'theme')

function Get-CIS_G2_3_2_Entries {
    # Returns an ordered hashtable of entry name -> value (REG_SZ entries under the list subkey).
    $entries = [ordered]@{}
    if (-not (Test-Path $script:RegPath)) { return $entries }
    try {
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        $names = $item.GetValueNames() | Where-Object { $_ -ne '' } |
            Sort-Object { $n = 0; if ([int]::TryParse($_, [ref]$n)) { $n } else { [int]::MaxValue } }, { $_ }
        foreach ($n in $names) { $entries[$n] = [string]$item.GetValue($n) }
    } catch { }
    return $entries
}

function Get-CIS_G2_3_2_CurrentValue {
    $entries = Get-CIS_G2_3_2_Entries
    if ($entries.Count -eq 0) { return $null }
    return @($entries.Values)
}

function Test-CIS_G2_3_2 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G2_3_2_CurrentValue
    $compliant = $false
    if ($null -ne $current) {
        $cur = @($current | ForEach-Object { $_.Trim().ToLowerInvariant() } | Sort-Object -Unique)
        $tgt = @($script:TargetValue | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
        $compliant = ($cur.Count -eq @($current).Count) -and
                     ($null -eq (Compare-Object -ReferenceObject $tgt -DifferenceObject $cur))
    }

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

function Set-CIS_G2_3_2 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Keep entries other than the required ones (not recommended for an allowlist).
        [switch]$PreserveExtraEntries
    )

    $controlId = $script:ControlId
    $regPath   = $script:RegPath
    $target    = $script:TargetValue
    $targetDisplay = $target -join '|'

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_3_2
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current -join '|' }
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $beforeDisplay (Target: $targetDisplay)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $beforeDisplay | Target: $targetDisplay"
    Write-Log "Control ID ${controlId}: Non-compliant. Current = $beforeDisplay"

    # --- Plan ---
    $desired = [ordered]@{}
    for ($i = 0; $i -lt $target.Count; $i++) { $desired[[string]($i + 1)] = $target[$i] }

    $existing = Get-CIS_G2_3_2_Entries
    $toRemove = @()
    if (-not $PreserveExtraEntries) {
        $toRemove = @($existing.Keys | Where-Object { -not $desired.Contains($_) })
    }

    $planText = "Write REG_SZ entries " + (($desired.Keys | ForEach-Object { "$_=$($desired[$_])" }) -join ', ')
    if ($toRemove.Count -gt 0) {
        $planText += "; remove extra entries " + (($toRemove | ForEach-Object { "$_=$($existing[$_])" }) -join ', ')
    }

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess($regPath, "$planText (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would update $regPath from $beforeDisplay : $planText"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        foreach ($name in $toRemove) {
            Remove-ItemProperty -Path $regPath -Name $name -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed extra entry $name = $($existing[$name])"
        }

        foreach ($name in $desired.Keys) {
            New-ItemProperty -Path $regPath -Name $name -Value $desired[$name] `
                -PropertyType String -Force -ErrorAction Stop | Out-Null
        }

        # --- Verify / after state ---
        $item = Get-Item -Path $regPath -ErrorAction Stop
        $kindsOk = $true
        foreach ($name in $desired.Keys) {
            if ($item.GetValueKind($name) -ne 'String' -or [string]$item.GetValue($name) -ne $desired[$name]) {
                $kindsOk = $false
            }
        }
        $after = Test-CIS_G2_3_2
        $afterDisplay = if ($null -eq $after.Current) { '<not set>' } else { $after.Current -join '|' }

        if ($after.Compliant -and $kindsOk) {
            $msg = "Control ID ${controlId}: AFTER $regPath = $afterDisplay (REG_SZ). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $regPath = $afterDisplay. Verification FAIL"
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

Export-ModuleMember -Function Test-CIS_G2_3_2, Set-CIS_G2_3_2
