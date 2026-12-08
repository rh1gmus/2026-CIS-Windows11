<#
.SYNOPSIS
    CIS 18.11.1 - Ensure 'Disable HTTP proxy features: Disable WPAD' is set to 'Enabled: Checked'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\WinHttp\DisableWpad = 1 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Center for Internet Security (CIS)\
             Additional Benchmark Settings\Disable HTTP proxy features: Disable WPAD
    (GP template CIS.admx/adml ships with CIS Microsoft Windows Build Kits; not provided by Microsoft.)

    Test-CIS_18_11_1 reports current vs. target state without making changes.
    Set-CIS_18_11_1 logs the before value, short-circuits if already compliant, applies the
    change (honours -WhatIf / -Confirm), then re-reads and logs the after value with PASS/FAIL.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: After WPAD is disabled, all proxies must be manually configured. WPAD detection stops for
            all proxy detection calls made through the WinHTTP API. Applications can still resolve
            the name WPAD via DNS directly.
#>

$script:ControlId   = '18.11.1'
$script:Title       = "Ensure 'Disable HTTP proxy features: Disable WPAD' is set to 'Enabled: Checked'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinHttp'
$script:ValueName   = 'DisableWpad'
$script:TargetValue = 1

function Get-CIS_18_11_1_Current {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_18_11_1 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_18_11_1_Current

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = $script:TargetValue
        Compliant = ($null -ne $current -and $current -eq $script:TargetValue)
    }
}

function Set-CIS_18_11_1 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $regPath   = $script:RegPath
    $valueName = $script:ValueName
    $target    = $script:TargetValue

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $before        = Get-CIS_18_11_1_Current
    $beforeDisplay = if ($null -eq $before) { '<not set>' } else { $before }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $target)"

    if ($null -ne $before -and $before -eq $target) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $before). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $target"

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

        if ($after -eq $target -and $kind -eq 'DWord') {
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

Export-ModuleMember -Function Test-CIS_18_11_1, Set-CIS_18_11_1
