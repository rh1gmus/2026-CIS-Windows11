<#
.SYNOPSIS
    CIS 1.79 (Microsoft Edge) - Ensure 'Configure the list of types that are excluded from synchronization' is set to 'Enabled' (passwords).

.DESCRIPTION
    Configures the Edge list policy SyncTypesListDisabled so that it contains the CASE SENSITIVE
    data type 'passwords'.
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Edge\SyncTypesListDisabled (subkey)
              values "1","2",... (REG_SZ), one of which must equal 'passwords'.
    GP path: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\
             Configure the list of types that are excluded from synchronization
    Test-CIS_E1_79 reports state only. Set-CIS_E1_79 logs before/after values, short-circuits if
    already compliant, supports -WhatIf, and verifies after applying. Existing list entries are
    preserved; missing required types are appended at the next free numeric index.
    Use -AdditionalTypes to add L2 types (settings, favorites, addressesAndMore, extensions, collections).

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Password data will not be synchronized with the Azure AD / Entra ID tenant.
#>

$script:ControlId   = 'E1.79'
$script:Title       = "Ensure 'Configure the list of types that are excluded from synchronization' is set to 'Enabled'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\SyncTypesListDisabled'
$script:ValueName   = 'SyncTypesListDisabled'
$script:TargetValue = @('passwords')

function Get-CIS_E1_79_CurrentValue {
    # Returns the list entries (ordered by numeric value name) or $null if the subkey is absent.
    try {
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        $names = $item.GetValueNames() | Where-Object { $_ -match '^\d+$' } | Sort-Object { [int]$_ }
        return @($names | ForEach-Object { [string]$item.GetValue($_) })
    } catch {
        return $null
    }
}

function Test-CIS_E1_79 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_E1_79_CurrentValue
    $compliant = $false
    if ($null -ne $current) {
        $compliant = $true
        foreach ($t in $script:TargetValue) {
            # Case-sensitive comparison per CIS guidance
            if (-not ($current -ccontains $t)) { $compliant = $false }
        }
    }

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = if ($null -eq $current) { $null } else { $current -join ',' }
        Target    = $script:TargetValue -join ','
        Compliant = $compliant
    }
}

function Set-CIS_E1_79 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Optional extra (L2) data types, e.g. settings, favorites, addressesAndMore, extensions, collections
        [ValidateSet('settings','favorites','addressesAndMore','extensions','collections','history','tabs','openTabs','passwords','paymentsIntegration','wallet','workspaces')]
        [string[]]$AdditionalTypes = @()
    )

    $controlId = $script:ControlId
    $regPath   = $script:RegPath
    $required  = @($script:TargetValue) + @($AdditionalTypes | Where-Object { $script:TargetValue -cnotcontains $_ })
    $targetDisplay = $required -join ','

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $current = Get-CIS_E1_79_CurrentValue
    $beforeDisplay = if ($null -eq $current -or $current.Count -eq 0) { '<not set>' } else { $current -join ',' }
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $beforeDisplay (Target contains: $targetDisplay)"

    $existing = if ($null -eq $current) { @() } else { @($current) }
    $missing  = @($required | Where-Object { $existing -cnotcontains $_ })

    if ($missing.Count -eq 0) {
        $msg = "Control ID ${controlId}: Already compliant ($($script:ValueName) = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $($script:ValueName) = $beforeDisplay | Target contains: $targetDisplay"
    Write-Log "Control ID ${controlId}: Non-compliant. Missing type(s): $($missing -join ',')"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess($regPath, "Add REG_SZ list entries '$($missing -join ',')' (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would add '$($missing -join ',')' to $regPath (REG_SZ list values); existing: $beforeDisplay"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        $item = Get-Item -Path $regPath -ErrorAction Stop
        $indices = @($item.GetValueNames() | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
        $next = if ($indices.Count -gt 0) { ($indices | Measure-Object -Maximum).Maximum + 1 } else { 1 }

        foreach ($type in $missing) {
            New-ItemProperty -Path $regPath -Name ([string]$next) -Value $type `
                -PropertyType String -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Set $regPath\$next = $type (REG_SZ)"
            $next++
        }

        # --- Verify / after state ---
        $after = @(Get-CIS_E1_79_CurrentValue)
        $afterDisplay = if ($after.Count -eq 0) { '<not set>' } else { $after -join ',' }
        $stillMissing = @($required | Where-Object { $after -cnotcontains $_ })

        if ($stillMissing.Count -eq 0) {
            $msg = "Control ID ${controlId}: AFTER $($script:ValueName) = $afterDisplay. PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $($script:ValueName) = $afterDisplay. Missing: $($stillMissing -join ','). Verification FAIL"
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

Export-ModuleMember -Function Test-CIS_E1_79, Set-CIS_E1_79
