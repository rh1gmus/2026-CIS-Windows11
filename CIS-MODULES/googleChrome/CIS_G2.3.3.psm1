<#
.SYNOPSIS
    CIS 2.3.3 (Google Chrome) - Ensure 'Configure extension installation blocklist' is set to 'Enabled: *'.

.DESCRIPTION
    Ensures the list policy key HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist
    contains a REG_SZ entry with data '*' (numbered value names "1","2",...; default "1" = "*").
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Extensions\Configure extension installation blocklist
    A blocklist of '*' prevents users from installing any extension not explicitly allowlisted.
    Test-CIS_G2_3_3 reports state only. Set-CIS_G2_3_3 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.
    Existing blocklist entries are preserved; '*' is added at the next free numeric index.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Any installed extension will be REMOVED unless it is on the extension allowlist.
    WARNING: A blocklist of '*' blocks ALL extensions. Approved extensions (e.g. enterprise
             password managers) must be added to ExtensionInstallAllowlist
             (HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist, REG_SZ "1","2",...)
             or configured via ExtensionSettings before/alongside applying this control.
#>

$script:ControlId   = 'G2.3.3'
$script:Title       = "Ensure 'Configure extension installation blocklist' is set to 'Enabled: *'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist'
$script:ValueName   = 'ExtensionInstallBlocklist'
$script:TargetValue = '*'

function Get-CIS_G2_3_3_CurrentValue {
    # Returns an array of the list entries' data (ordered by numeric value name), or $null if the key is absent/empty.
    try {
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        $names = @($item.GetValueNames() | Where-Object { $_ -match '^\d+$' } | Sort-Object { [int]$_ })
        if ($names.Count -eq 0) { return $null }
        return @($names | ForEach-Object { [string]$item.GetValue($_) })
    } catch {
        return $null
    }
}

function Test-CIS_G2_3_3 {
    [CmdletBinding()]
    param()

    $current   = Get-CIS_G2_3_3_CurrentValue
    $compliant = ($null -ne $current) -and (@($current) -contains $script:TargetValue)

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

function Set-CIS_G2_3_3 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_3_3
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { "'" + (@($state.Current) -join "', '") + "'" }
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $beforeDisplay (Target: contains '$target')"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: '$target'"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"

    # --- Determine next free numeric index (preserve existing entries) ---
    $index = 1
    if (Test-Path $regPath) {
        $existing = @((Get-Item -Path $regPath).GetValueNames() | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
        while ($existing -contains $index) { $index++ }
    }
    $entryName = [string]$index

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("$regPath\$entryName", "Set REG_SZ value to '$target' (current list: $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath\$entryName = '$target' (REG_SZ). Current list: $beforeDisplay"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $entryName -Value $target `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # --- Verify / after state ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($entryName)
        $kind     = $item.GetValueKind($entryName)
        $after    = Test-CIS_G2_3_3
        $afterDisplay = if ($null -eq $after.Current) { '<not set>' } else { "'" + (@($after.Current) -join "', '") + "'" }

        if ($after.Compliant -and $verified -eq $target -and $kind -eq 'String') {
            $msg = "Control ID ${controlId}: AFTER $valueName = $afterDisplay ($entryName = '$verified' REG_SZ). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $afterDisplay ($entryName = '$verified' $kind). Verification FAIL"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Warning: '*' blocks ALL Chrome extensions. Add approved extensions to ExtensionInstallAllowlist." -ForegroundColor Yellow
        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "Control ID ${controlId}: ERROR applying remediation: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_G2_3_3, Set-CIS_G2_3_3
