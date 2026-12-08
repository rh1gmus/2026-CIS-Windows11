<#
.SYNOPSIS
    CIS 4.11 (Google Chrome) - Ensure 'List of types that should be excluded from synchronization' is set to 'Enabled: passwords'.

.DESCRIPTION
    List policy SyncTypesListDisabled. Entries are REG_SZ values named "1","2",... under the subkey
    HKLM\SOFTWARE\Policies\Google\Chrome\SyncTypesListDisabled
    The required entry is 'passwords' (case sensitive).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\
             List of types that should be excluded from synchronization
    Existing entries are kept. If 'passwords' is missing it is added at the next free numeric index.
    Test-CIS_G4_11 only reports state. Set-CIS_G4_11 logs the before and after values, returns early
    if already compliant, supports -WhatIf, and checks the result after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Password data will not be synchronized with the Google Chrome synchronization service.
#>

$script:ControlId   = 'G4.11'
$script:Title       = "Ensure 'List of types that should be excluded from synchronization' is set to 'Enabled: passwords'"
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Google\Chrome\SyncTypesListDisabled'
$script:ValueName   = 'SyncTypesListDisabled'
$script:TargetValue = @('passwords')

function Get-CIS_G4_11_CurrentEntries {
    # Returns an ordered list of @{ Name; Value } for numeric REG_SZ entries in the list subkey.
    $entries = @()
    try {
        $item = Get-Item -Path $script:RegPath -ErrorAction Stop
        foreach ($name in $item.GetValueNames()) {
            $n = 0
            if ([int]::TryParse($name, [ref]$n)) {
                $entries += [pscustomobject]@{ Index = $n; Name = $name; Value = [string]$item.GetValue($name) }
            }
        }
    } catch {
        return @()
    }
    return @($entries | Sort-Object Index)
}

function Test-CIS_G4_11 {
    [CmdletBinding()]
    param()

    $entries = @(Get-CIS_G4_11_CurrentEntries)
    $values  = @($entries | ForEach-Object { $_.Value })
    $current = if ($values.Count -eq 0) { $null } else { $values -join ',' }

    $missing = @($script:TargetValue | Where-Object { $values -cnotcontains $_ })
    $compliant = ($values.Count -gt 0) -and ($missing.Count -eq 0)

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = ($script:TargetValue -join ',')
        Compliant = $compliant
    }
}

function Set-CIS_G4_11 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $regPath   = $script:RegPath
    $target    = $script:TargetValue -join ','

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G4_11
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $beforeDisplay (Target includes: $target)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($($script:ValueName) = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $($script:ValueName) = $beforeDisplay | Target includes: $target"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $($script:ValueName) = $beforeDisplay"

    # --- Work out which entries to add ---
    $entries  = @(Get-CIS_G4_11_CurrentEntries)
    $values   = @($entries | ForEach-Object { $_.Value })
    $missing  = @($script:TargetValue | Where-Object { $values -cnotcontains $_ })
    $nextIdx  = if ($entries.Count -gt 0) { ($entries | Measure-Object -Property Index -Maximum).Maximum + 1 } else { 1 }

    $plan = @()
    foreach ($m in $missing) {
        $plan += [pscustomobject]@{ Name = [string]$nextIdx; Value = $m }
        $nextIdx++
    }
    $planDisplay = ($plan | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', '

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess($regPath, "Add REG_SZ list entries [$planDisplay] (existing: $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would add REG_SZ entries [$planDisplay] under $regPath (existing: $beforeDisplay)"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        foreach ($p in $plan) {
            New-ItemProperty -Path $regPath -Name $p.Name -Value $p.Value `
                -PropertyType String -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Added $regPath\$($p.Name) = $($p.Value) (REG_SZ)"
        }

        # --- Verify / after state ---
        $after = Test-CIS_G4_11
        $afterDisplay = if ($null -eq $after.Current) { '<not set>' } else { $after.Current }

        if ($after.Compliant) {
            $msg = "Control ID ${controlId}: AFTER $($script:ValueName) = $afterDisplay (REG_SZ list). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $($script:ValueName) = $afterDisplay. Verification FAIL"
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

Export-ModuleMember -Function Test-CIS_G4_11, Set-CIS_G4_11
