<#
.SYNOPSIS
    CIS 2.27 (Google Chrome) - Ensure 'HTTP Allowlist' Is Properly Configured.

.DESCRIPTION
    Configures the Chrome list policy HttpAllowlist:
        HKLM\SOFTWARE\Policies\Google\Chrome\HttpAllowlist  (subkey)
            "1" = <url>  (REG_SZ)
            "2" = <url>  (REG_SZ)
            ...
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             HTTP Allowlist  (Enabled, Show = approved URLs)
    Lists hosts that will not be upgraded to HTTPS and will not show the HTTPS-First
    interstitial. Wildcards (*) are not allowed in entries.

    This is an organization-specific allowlist. Test-CIS_G2_27 reports compliant when the
    HttpAllowlist subkey exists and contains at least one non-empty entry. Set-CIS_G2_27
    requires the approved entries via -AllowedUrls and refuses (logs and returns) when they
    are not supplied; it never guesses hosts. When supplied, the existing list is replaced
    with exactly the supplied entries. Logs before/after values, short-circuits when the
    current list already matches, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: None expected - listed hosts may be reached over HTTP without an interstitial.
#>

$script:ControlId   = 'G2.27'
$script:Title       = "Ensure 'HTTP Allowlist' Is Properly Configured"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome\HttpAllowlist'
$script:ValueName   = 'HttpAllowlist'
$script:TargetValue = '<organization-approved URL list (at least one entry, no wildcards)>'

function Get-CIS_G2_27_CurrentValue {
    # Returns the list entries ordered by numeric value name, or $null if the subkey is absent.
    if (-not (Test-Path $script:RegPath)) { return $null }
    try {
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        $names = $item.GetValueNames() | Where-Object { $_ -match '^\d+$' } | Sort-Object { [int]$_ }
        $entries = @()
        foreach ($n in $names) {
            $v = [string]$item.GetValue($n)
            if (-not [string]::IsNullOrWhiteSpace($v)) { $entries += $v }
        }
        return ,$entries
    } catch {
        return $null
    }
}

function Test-CIS_G2_27 {
    [CmdletBinding()]
    param()

    $current   = Get-CIS_G2_27_CurrentValue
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

function Set-CIS_G2_27 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Organization-approved hosts/URLs that may load over HTTP (no wildcards).
        [string[]]$AllowedUrls
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_27
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' }
                     elseif (@($state.Current).Count -eq 0) { '<empty>' }
                     else { (@($state.Current) -join ', ') }
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $beforeDisplay (Target: $($script:TargetValue))"

    # --- Validate input ---
    $desired = @($AllowedUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                 ForEach-Object { $_.Trim() } | Select-Object -Unique)

    if ($desired.Count -eq 0) {
        if ($state.Compliant) {
            $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No -AllowedUrls supplied; no changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: Non-compliant ($valueName = $beforeDisplay). Organization-specific allowlist required - supply -AllowedUrls. No changes made."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }
        return
    }

    $wild = @($desired | Where-Object { $_ -match '\*' })
    if ($wild.Count -gt 0) {
        $msg = "Control ID ${controlId}: Wildcards are not allowed in HttpAllowlist entries: $($wild -join ', '). No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    $desiredDisplay = $desired -join ', '

    # --- Short-circuit if current list already matches the supplied list ---
    if ($state.Compliant -and ((@($state.Current) -join "`n") -ceq ($desired -join "`n"))) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $desiredDisplay"
    Write-Log "Control ID ${controlId}: Current $valueName = $beforeDisplay differs from requested list"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess($regPath, "Replace HttpAllowlist with REG_SZ list [$desiredDisplay] (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath from [$beforeDisplay] to [$desiredDisplay] (REG_SZ list values 1..$($desired.Count))"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        } else {
            # Remove existing numbered entries so the list matches exactly.
            $existing = (Get-Item -Path $regPath -ErrorAction Stop).GetValueNames() | Where-Object { $_ -match '^\d+$' }
            foreach ($n in $existing) {
                Remove-ItemProperty -Path $regPath -Name $n -Force -ErrorAction Stop
            }
        }

        for ($i = 0; $i -lt $desired.Count; $i++) {
            New-ItemProperty -Path $regPath -Name ([string]($i + 1)) -Value $desired[$i] `
                -PropertyType String -Force -ErrorAction Stop | Out-Null
        }

        # --- Verify / after state ---
        $after        = Get-CIS_G2_27_CurrentValue
        $afterDisplay = if ($null -eq $after) { '<not set>' } else { (@($after) -join ', ') }
        $item         = Get-Item -Path $regPath -ErrorAction Stop
        $kindsOk      = $true
        foreach ($n in ($item.GetValueNames() | Where-Object { $_ -match '^\d+$' })) {
            if ($item.GetValueKind($n) -ne 'String') { $kindsOk = $false }
        }

        if ($kindsOk -and $null -ne $after -and ((@($after) -join "`n") -ceq ($desired -join "`n"))) {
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

Export-ModuleMember -Function Test-CIS_G2_27, Set-CIS_G2_27
