<#
.SYNOPSIS
    CIS 4.2.3 (Google Chrome) - Ensure 'Allow clipboard for these sites' Is Configured.

.DESCRIPTION
    Configures the Chrome list policy ClipboardAllowedForUrls.
    Registry: HKLM\SOFTWARE\Policies\Google\Chrome\ClipboardAllowedForUrls (subkey)
              with REG_SZ values named "1", "2", ... each holding an approved URL pattern.
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Content settings\Allow clipboard on these sites
    The approved site list is organization-specific. Test-CIS_G4_2_3 reports compliant when
    the subkey exists and contains at least one non-empty REG_SZ entry. Set-CIS_G4_2_3
    requires -SitePatterns; when not supplied it logs and returns without making changes.
    Set logs before/after values, short-circuits if already compliant, supports -WhatIf,
    and verifies after applying. Pair with DefaultClipboardSetting = 2 (blocked) so that
    only listed sites have clipboard access.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Clipboard functionality may not work identically for every site.
#>

$script:ControlId   = 'G4.2.3'
$script:Title       = "Ensure 'Allow clipboard for these sites' Is Configured"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome\ClipboardAllowedForUrls'
$script:ValueName   = 'ClipboardAllowedForUrls'
$script:TargetValue = '<organization-approved URL list (one or more REG_SZ entries "1","2",...)>'

function Get-CIS_G4_2_3_CurrentValue {
    # Returns the configured URL patterns (ordered by numeric value name), or $null if the key is absent.
    try {
        if (-not (Test-Path -Path $script:RegPath)) { return $null }
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        $names = @($item.GetValueNames() | Where-Object { $_ -match '^\d+$' } | Sort-Object { [int]$_ })
        $values = foreach ($n in $names) {
            $v = $item.GetValue($n)
            if (-not [string]::IsNullOrWhiteSpace([string]$v)) { [string]$v }
        }
        return @($values)
    } catch {
        return $null
    }
}

function Test-CIS_G4_2_3 {
    [CmdletBinding()]
    param()

    $current   = Get-CIS_G4_2_3_CurrentValue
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

function Set-CIS_G4_2_3 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Organization-approved URL patterns, e.g. 'https://intranet.example.com', '[*.]example.com'
        [string[]]$SitePatterns
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G4_2_3
    $beforeDisplay = if ($null -eq $state.Current) { '<key not present>' }
                     elseif (@($state.Current).Count -eq 0) { '<empty list>' }
                     else { (@($state.Current) -join '; ') }
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $beforeDisplay (Target: $($script:TargetValue))"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $($script:TargetValue)"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"

    # --- Organization-specific input required ---
    $patterns = @($SitePatterns | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() } | Select-Object -Unique)
    if ($patterns.Count -eq 0) {
        $msg = "Control ID ${controlId}: No -SitePatterns supplied. The approved clipboard site list is organization-specific; skipping remediation (manual configuration required)."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    $targetDisplay = $patterns -join '; '

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess($regPath, "Write $($patterns.Count) REG_SZ entr(y/ies) [$targetDisplay] (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath from $beforeDisplay to [$targetDisplay] (REG_SZ values 1..$($patterns.Count))"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        } else {
            # Remove any existing (empty/stale) numeric entries so the list is exactly what was supplied
            $existing = (Get-Item -Path $regPath -ErrorAction Stop).GetValueNames() | Where-Object { $_ -match '^\d+$' }
            foreach ($n in $existing) {
                Remove-ItemProperty -Path $regPath -Name $n -Force -ErrorAction Stop
            }
        }

        for ($i = 0; $i -lt $patterns.Count; $i++) {
            New-ItemProperty -Path $regPath -Name ([string]($i + 1)) -Value $patterns[$i] `
                -PropertyType String -Force -ErrorAction Stop | Out-Null
        }

        # --- Verify / after state ---
        $after        = @(Get-CIS_G4_2_3_CurrentValue)
        $afterDisplay = if ($after.Count -eq 0) { '<empty list>' } else { $after -join '; ' }
        $item         = Get-Item -Path $regPath -ErrorAction Stop
        $kindsOk      = $true
        for ($i = 1; $i -le $patterns.Count; $i++) {
            if ($item.GetValueKind([string]$i) -ne 'String') { $kindsOk = $false }
        }

        if ($kindsOk -and $after.Count -eq $patterns.Count -and (($after -join "`n") -eq ($patterns -join "`n"))) {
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

Export-ModuleMember -Function Test-CIS_G4_2_3, Set-CIS_G4_2_3
