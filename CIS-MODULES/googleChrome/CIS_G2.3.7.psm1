<#
.SYNOPSIS
    CIS 2.3.7 (Google Chrome) - Ensure 'Control availability of extensions unpublished on the Chrome Web Store' is set to 'Enabled: Disable unpublished extensions'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionUnpublishedAvailability = 1 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Extensions\
             Control availability of extensions unpublished on the Chrome Web Store
    Values: 0 = Allow unpublished extensions (default when unset), 1 = Disable unpublished extensions.
    Disables Chrome Web Store extensions that have since been unpublished, so extensions that are
    no longer maintained or patched cannot run. Off-store, self-hosted force-installed and
    version-pinned extensions are not affected.
    Test-CIS_G2_3_7 reports state only. Set-CIS_G2_3_7 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Users may lose extensions they rely on if those extensions were unpublished from the Chrome Web Store.
#>

$script:ControlId   = 'G2.3.7'
$script:Title       = "Ensure 'Control availability of extensions unpublished on the Chrome Web Store' is set to 'Enabled: Disable unpublished extensions'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$script:ValueName   = 'ExtensionUnpublishedAvailability'
$script:TargetValue = 1

function Get-CIS_G2_3_7_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_G2_3_7 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G2_3_7_CurrentValue
    $compliant = ($null -ne $current) -and ([int]$current -eq $script:TargetValue)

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

function Set-CIS_G2_3_7 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_3_7
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $target)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $target"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("$regPath\$valueName", "Set REG_DWORD value to $target (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath\$valueName from $beforeDisplay to $target (REG_DWORD)"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $target `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify / after state ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if ($verified -eq $target -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified (REG_DWORD). PASS"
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

Export-ModuleMember -Function Test-CIS_G2_3_7, Set-CIS_G2_3_7
