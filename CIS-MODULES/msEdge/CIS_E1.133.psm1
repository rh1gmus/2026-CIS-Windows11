<#
.SYNOPSIS
    CIS 1.133 (Microsoft Edge) - Ensure 'Set disk cache size, in bytes' is set to 'Enabled: 250609664'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Edge\DiskCacheSize = 250609664 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\
             Set disk cache size, in bytes
    Ensures enough browser cache is retained on disk to support forensic investigations.
    Compliance range (per scan Policy Value): [250609664..4294967295]. Any existing DWORD
    value within that range is treated as compliant and is not changed.
    Test-CIS_E1_133 reports state only. Set-CIS_E1_133 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Browser cache will take up to ~250MB of disk space.
#>

$script:ControlId   = 'E1.133'
$script:Title       = "Ensure 'Set disk cache size, in bytes' is set to 'Enabled: 250609664'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$script:ValueName   = 'DiskCacheSize'
$script:TargetValue = 250609664
$script:MinValue    = [uint32]250609664
$script:MaxValue    = [uint32]4294967295

function Get-CIS_E1_133_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_E1_133_InRange {
    param($Value)
    if ($null -eq $Value) { return $false }
    try {
        # REG_DWORD values above 0x7FFFFFFF are returned as negative Int32; normalise to unsigned.
        $u = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$Value), 0)
    } catch {
        try { $u = [uint32]$Value } catch { return $false }
    }
    return ($u -ge $script:MinValue -and $u -le $script:MaxValue)
}

function Test-CIS_E1_133 {
    [CmdletBinding()]
    param()

    $current   = Get-CIS_E1_133_CurrentValue
    $compliant = Test-CIS_E1_133_InRange -Value $current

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

function Set-CIS_E1_133 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_E1_133
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $target, compliant range $($script:MinValue)..$($script:MaxValue))"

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

        if ((Test-CIS_E1_133_InRange -Value $verified) -and $kind -eq 'DWord') {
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

Export-ModuleMember -Function Test-CIS_E1_133, Set-CIS_E1_133
