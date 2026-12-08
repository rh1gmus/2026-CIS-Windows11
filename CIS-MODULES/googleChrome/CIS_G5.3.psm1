<#
.SYNOPSIS
    CIS 5.3 (Google Chrome) - Ensure 'Set disk cache size, in bytes' is set to 'Enabled: 250609664'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Google\Chrome\DiskCacheSize = 250609664 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             Set disk cache size, in bytes
    Recommended state is 'Enabled: 250609664 or greater'. Test-CIS_G5_3 treats any
    DWORD value >= 250609664 as compliant. Set-CIS_G5_3 applies 250609664 by default
    (override with -CacheSizeBytes, which must also be >= 250609664).
    Set-CIS_G5_3 logs before/after values, short-circuits if already compliant,
    supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Browser cache will take up to ~250MB of disk space.
#>

$script:ControlId   = 'G5.3'
$script:Title       = "Ensure 'Set disk cache size, in bytes' is set to 'Enabled: 250609664'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$script:ValueName   = 'DiskCacheSize'
$script:MinValue    = 250609664
$script:TargetValue = 250609664

function Get-CIS_G5_3_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_G5_3 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G5_3_CurrentValue
    $compliant = $false
    if ($null -ne $current) {
        try {
            $compliant = ([int64]$current -ge $script:MinValue)
        } catch {
            $compliant = $false
        }
    }

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = ">= $($script:MinValue)"
        Compliant = $compliant
    }
}

function Set-CIS_G5_3 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateRange(250609664, 2147483647)]
        [int]$CacheSizeBytes = $script:TargetValue
    )

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $CacheSizeBytes

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G5_3
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: >= $($script:MinValue))"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $target (>= $($script:MinValue))"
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

        if ($null -ne $verified -and [int64]$verified -ge $script:MinValue -and $kind -eq 'DWord') {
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

Export-ModuleMember -Function Test-CIS_G5_3, Set-CIS_G5_3
