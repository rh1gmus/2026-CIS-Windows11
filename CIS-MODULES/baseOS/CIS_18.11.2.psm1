<#
.SYNOPSIS
    CIS 18.11.2 - Ensure 'Disable HTTP proxy features: Disable proxy authentication' is set to
    'Enabled: Disable authentication over loopback interfaces' or higher.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\WinHttp\DisableProxyAuthenticationSchemes = 256 (0x100, REG_DWORD).
    Accepted compliant values (scan Policy Value "256 || 287"):
        256 (0x100) - Disable authentication over loopback interfaces (recommended / remediation target)
        287 (0x11F) - Disable all authentication protocols and loopback authentication
    GP path: Computer Configuration\Policies\Administrative Templates\Center for Internet Security (CIS)\
             Additional Benchmark Settings\Disable HTTP proxy features: Disable proxy authentication
    (GP template CIS.admx/adml ships with CIS Microsoft Windows Build Kits; not provided by Microsoft.)

    Test-CIS_18_11_2 reports current vs. target state without making changes.
    Set-CIS_18_11_2 logs the before value, short-circuits if already compliant (256 or 287), applies
    the change (honours -WhatIf / -Confirm), then re-reads and logs the after value with PASS/FAIL.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Windows will not be able to authenticate over a loopback interface.

    VERIFY: The control file does not state the registry path or value name. The key
    (HKLM\SOFTWARE\Policies\Microsoft\Windows\WinHttp, same as sibling 18.11.1 DisableWpad) and the
    value name 'DisableProxyAuthenticationSchemes' are inferred from the benchmark guidance and the
    scan Policy Values (256 = 0x100 loopback bit; 287 = 0x11F loopback + all WinHTTP auth scheme bits).
    Both must be verified against CIS.admx before production use.
#>

$script:ControlId       = '18.11.2'
$script:Title           = "Ensure 'Disable HTTP proxy features: Disable proxy authentication' is set to 'Enabled: Disable authentication over loopback interfaces' or higher"
$script:RegPath         = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinHttp'
$script:ValueName       = 'DisableProxyAuthenticationSchemes'   # VERIFY against CIS.admx
$script:TargetValue     = 256
$script:CompliantValues = @(256, 287)

function Get-CIS_18_11_2_Current {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_18_11_2_Value {
    param($Value)
    return ($null -ne $Value -and $script:CompliantValues -contains [int64]$Value)
}

function Test-CIS_18_11_2 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_18_11_2_Current

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = ($script:CompliantValues -join ' || ')
        Compliant = (Test-CIS_18_11_2_Value $current)
    }
}

function Set-CIS_18_11_2 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $regPath   = $script:RegPath
    $valueName = $script:ValueName
    $target    = $script:TargetValue
    $accepted  = $script:CompliantValues -join ' || '

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $before        = Get-CIS_18_11_2_Current
    $beforeDisplay = if ($null -eq $before) { '<not set>' } else { $before }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $target; accepted: $accepted)"

    if (Test-CIS_18_11_2_Value $before) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $before). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $target (accepted: $accepted)"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("$regPath\$valueName", "Set REG_DWORD value to $target (was $beforeDisplay)")) {
        $msg = "Control ID ${controlId}: WhatIf - would set $regPath\$valueName from $beforeDisplay to $target (REG_DWORD)."
        Write-Host $msg -ForegroundColor Cyan
        Write-Log $msg
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $target `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify / After state ---
        $item  = Get-Item -Path $regPath -ErrorAction Stop
        $after = $item.GetValue($valueName)
        $kind  = $item.GetValueKind($valueName)

        if ((Test-CIS_18_11_2_Value $after) -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: AFTER $valueName = $after (REG_DWORD). PASS"
            Write-Host $msg -ForegroundColor Green
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $after ($kind). FAIL"
            Write-Host $msg -ForegroundColor Red
        }
        Write-Log $msg

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "Control ID ${controlId}: ERROR applying remediation: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_18_11_2, Set-CIS_18_11_2
