<#
.SYNOPSIS
    CIS 2.17 (Google Chrome) - Ensure 'Proxy settings' is set to 'Enabled' and does not contain 'ProxyMode': 'auto_detect'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Google\Chrome\ProxySettings = <JSON string> (REG_SZ).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Proxy settings
    The ProxySettings policy is a JSON dictionary, e.g.
        {"ProxyMode":"fixed_servers","ProxyServer":"proxy.corp.local:8080","ProxyBypassList":"*.corp.local"}
    Compliance: the ProxySettings value exists, parses as JSON, contains a ProxyMode key, and
    ProxyMode is NOT 'auto_detect' (WPAD discovery can be abused to deliver a rogue PAC file).

    Proxy configuration is organization-specific. Test-CIS_G2_17 reports state only.
    Set-CIS_G2_17 requires the proxy configuration to be supplied (-ProxySettingsJson or
    -ProxyMode with its companion parameters); if nothing is supplied it logs and returns
    without making changes. It refuses 'auto_detect'. Logs before/after values, short-circuits
    if already compliant (unless -Force), supports -WhatIf, and verifies after applying.

    Valid ProxyMode values: direct, system, fixed_servers (requires -ProxyServer),
    pac_script (requires -ProxyPacUrl). 'auto_detect' is non-compliant.

.EXAMPLE
    Set-CIS_G2_17 -ProxyMode fixed_servers -ProxyServer 'proxy.corp.local:8080' -ProxyBypassList '*.corp.local;<local>' -WhatIf

.EXAMPLE
    Set-CIS_G2_17 -ProxyMode direct

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: If the policy is enabled, the proxy configuration will no longer be discovered using WPAD.
            Users can no longer change proxy settings in Chrome; command-line proxy options are ignored.
#>

$script:ControlId     = 'G2.17'
$script:Title         = "Ensure 'Proxy settings' is set to 'Enabled' and does not contain 'ProxyMode': 'auto_detect'"
$script:RegPath       = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$script:ValueName     = 'ProxySettings'
$script:ForbiddenMode = 'auto_detect'
$script:TargetValue   = "ProxySettings JSON present with ProxyMode <> '$($script:ForbiddenMode)'"
$script:ValidModes    = @('direct', 'system', 'fixed_servers', 'pac_script')

function Get-CIS_G2_17_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Get-CIS_G2_17_ProxyMode {
    param([string]$Json)

    if ([string]::IsNullOrWhiteSpace($Json)) { return $null }
    try {
        $obj = $Json | ConvertFrom-Json -ErrorAction Stop
        if ($null -ne $obj -and $obj.PSObject.Properties.Name -contains 'ProxyMode') {
            return [string]$obj.ProxyMode
        }
    } catch {
        return $null
    }
    return $null
}

function Test-CIS_G2_17 {
    [CmdletBinding()]
    param()

    $current   = Get-CIS_G2_17_CurrentValue
    $mode      = Get-CIS_G2_17_ProxyMode -Json $current
    $compliant = (-not [string]::IsNullOrWhiteSpace($mode)) -and
                 ($mode.Trim().ToLowerInvariant() -ne $script:ForbiddenMode)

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

function Set-CIS_G2_17 {
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Mode')]
    param(
        # Full ProxySettings JSON (organization-specific). Must contain ProxyMode <> 'auto_detect'.
        [Parameter(ParameterSetName = 'Json')]
        [string]$ProxySettingsJson,

        [Parameter(ParameterSetName = 'Mode')]
        [ValidateSet('direct', 'system', 'fixed_servers', 'pac_script')]
        [string]$ProxyMode,

        # Required when ProxyMode = fixed_servers, e.g. 'proxy.corp.local:8080'
        [Parameter(ParameterSetName = 'Mode')]
        [string]$ProxyServer,

        # Required when ProxyMode = pac_script, e.g. 'https://pac.corp.local/proxy.pac'
        [Parameter(ParameterSetName = 'Mode')]
        [string]$ProxyPacUrl,

        # Optional, e.g. '*.corp.local;<local>'
        [Parameter(ParameterSetName = 'Mode')]
        [string]$ProxyBypassList,

        # Overwrite even if the current value is already compliant.
        [switch]$Force
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_17
    $beforeDisplay = if ([string]::IsNullOrWhiteSpace($state.Current)) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $($script:TargetValue))"

    if ($state.Compliant -and -not $Force) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $($script:TargetValue)"
    if (-not $state.Compliant) {
        Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"
    }

    # --- Build target value (organization-specific; never guessed) ---
    $target = $null
    if ($PSCmdlet.ParameterSetName -eq 'Json' -and -not [string]::IsNullOrWhiteSpace($ProxySettingsJson)) {
        $mode = Get-CIS_G2_17_ProxyMode -Json $ProxySettingsJson
        if ([string]::IsNullOrWhiteSpace($mode)) {
            $msg = "Control ID ${controlId}: Supplied -ProxySettingsJson is not valid JSON or has no ProxyMode key. No changes made."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            return
        }
        if ($mode.Trim().ToLowerInvariant() -eq $script:ForbiddenMode) {
            $msg = "Control ID ${controlId}: Supplied ProxyMode '$mode' is non-compliant. No changes made."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            return
        }
        $target = $ProxySettingsJson
    } elseif (-not [string]::IsNullOrWhiteSpace($ProxyMode)) {
        $settings = [ordered]@{ ProxyMode = $ProxyMode }
        switch ($ProxyMode) {
            'fixed_servers' {
                if ([string]::IsNullOrWhiteSpace($ProxyServer)) {
                    $msg = "Control ID ${controlId}: ProxyMode 'fixed_servers' requires -ProxyServer. No changes made."
                    Write-Host $msg -ForegroundColor Red
                    Write-Log $msg
                    return
                }
                $settings['ProxyServer'] = $ProxyServer
            }
            'pac_script' {
                if ([string]::IsNullOrWhiteSpace($ProxyPacUrl)) {
                    $msg = "Control ID ${controlId}: ProxyMode 'pac_script' requires -ProxyPacUrl. No changes made."
                    Write-Host $msg -ForegroundColor Red
                    Write-Log $msg
                    return
                }
                $settings['ProxyPacUrl'] = $ProxyPacUrl
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($ProxyBypassList) -and $ProxyMode -in @('fixed_servers', 'pac_script')) {
            $settings['ProxyBypassList'] = $ProxyBypassList
        }
        $target = ([pscustomobject]$settings | ConvertTo-Json -Compress)
    }

    if ($null -eq $target) {
        $msg = "Control ID ${controlId}: Proxy configuration is organization-specific and was not supplied " +
               "(-ProxySettingsJson or -ProxyMode). Refusing to guess a proxy. No changes made."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("$regPath\$valueName", "Set REG_SZ value to $target (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath\$valueName from $beforeDisplay to $target (REG_SZ)"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $target `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # --- Verify / after state ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)
        $after    = Test-CIS_G2_17

        if ($verified -eq $target -and $kind -eq 'String' -and $after.Compliant) {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified (REG_SZ). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified ($kind). Verification FAIL"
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

Export-ModuleMember -Function Test-CIS_G2_17, Set-CIS_G2_17
