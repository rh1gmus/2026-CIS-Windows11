<#
.SYNOPSIS
    Executes one or more CIS benchmark control modules by invoking their corresponding functions.

.DESCRIPTION
    This script imports every CIS control module found under the CIS-MODULES folder and invokes the corresponding
    functions based on the provided parameters. It supports running all controls or a specific subset, excluding
    specific controls, with optional application of remediations via the -ApplyAll flag.

    Modules are organised by platform, one subfolder each under -ModulesPath:

        CIS-MODULES\baseOS\        Windows 11 controls    (Invoke-Control<digits>.psm1 and CIS_<id>.psm1)
        CIS-MODULES\googleChrome\  Google Chrome controls (CIS_G<id>.psm1)
        CIS-MODULES\msEdge\        Microsoft Edge controls (CIS_E<id>.psm1)

    Two module styles are supported in any of those folders:

        Legacy  Invoke-Control<digits>.psm1 exporting Invoke-Control<digits> [-Apply]
                Control ID = the digits, e.g. 18111 for Invoke-Control18111.
        CIS_    CIS_<id>.psm1 exporting Test-CIS_<id_> / Set-CIS_<id_> (Set supports -WhatIf)
                Control ID = the text after 'CIS_', e.g. 18.11.1, E1.10.1, G2.3.7.

.PARAMETER ApplyAll
    If specified, the script applies the remediation for each control without prompting for confirmation.
    Without it, legacy modules prompt (y/n) before each change and CIS_ modules run Set with -WhatIf (no changes).

.PARAMETER ControlIds
    A list of specific Control IDs to execute. If omitted, all available modules will be executed.
    IDs are matched case-insensitively, may include wildcards (E*, G2.*), and may carry an optional
    'CIS_' or 'Invoke-Control' prefix (CIS_E1.10.1 and E1.10.1 are equivalent).

.PARAMETER Exclude
    A list of Control IDs to skip. Same matching rules as -ControlIds: legacy IDs (18111), dotted Windows IDs
    (18.11.1), Edge IDs (E1.10.1), Chrome IDs (G1.1.1) and wildcards (E* skips every Edge control).
    Applied after -ControlIds, so exclusion always wins if an ID appears in both.

    Quote dotted IDs that look like a decimal number: -Exclude '1.10' (unquoted, PowerShell reads 1.10 as
    the number 1.1). IDs with a letter prefix or two or more dots (E1.10, 18.11.1) are safe unquoted.

.PARAMETER ModulesPath
    Optional. The root folder holding the platform subfolders (baseOS, googleChrome, msEdge).
    Defaults to 'CIS-MODULES' in the script's directory.

.EXAMPLE
    .\Invoke-Controls.ps1 -ApplyAll

    Executes all controls (Windows, Chrome and Edge) and applies their remediations without user confirmation.

.EXAMPLE
    .\Invoke-Controls.ps1 -ControlIds 1851,18.11.1 -ApplyAll

    Executes only legacy Windows control 1851 and Windows control 18.11.1, with automatic remediation.

.EXAMPLE
    .\Invoke-Controls.ps1 -ApplyAll -Exclude 1851,E1.10.1,G2.3.7

    Executes all controls except Windows 1851, Edge 1.10.1 and Chrome 2.3.7.

.EXAMPLE
    .\Invoke-Controls.ps1 -ApplyAll -Exclude 'E*'

    Executes every Windows and Chrome control, skipping all Microsoft Edge controls.

.EXAMPLE
    .\Invoke-Controls.ps1 -ControlIds E1.10.1,G1.1.1

    Runs only the Edge 1.10.1 and Chrome 1.1.1 controls in -WhatIf mode (reports, changes nothing).

.NOTES
    Author: Rob Stark
    Date: 2025-05-01
    Script Version: 1.3
    Project: CIS Compliance Automation for Windows Systems
#>

param (
    [switch]$ApplyAll,
    [string[]]$ControlIds,
    [string[]]$Exclude,
    [string]$ModulesPath = "$PSScriptRoot\CIS-MODULES"
)

# Platform subfolders under $ModulesPath, in the order they run.
$platformFolders = 'baseOS', 'googleChrome', 'msEdge'

# Import logger module
Import-Module -Name "$PSScriptRoot\Logger\Logger.psd1" -Force

Write-Host "Logging to: $(Get-LogPath)"
Write-Log "Starting remediation run. ApplyAll=$ApplyAll, ControlIds=$($ControlIds -join ', '), Exclude=$($Exclude -join ', ')"

# Reduce a user-supplied ID to the form stored in $controls.Id: trimmed, without a 'CIS_' / 'Invoke-Control'
# prefix or a '.psm1' suffix, so 'CIS_E1.10.1.psm1', 'cis_e1.10.1' and 'E1.10.1' all mean the same control.
function ConvertTo-ControlIdPattern {
    param([string]$Id)
    $Id.Trim() -replace '^(CIS_|Invoke-Control)', '' -replace '\.psm1$', ''
}

# True when $Id matches any of $Patterns. -like is case-insensitive and treats IDs without * ? [ ] as exact
# matches, so plain IDs behave as before while 'E*' or 'G2.*' select a whole group.
function Test-ControlIdMatch {
    param([string]$Id, [string[]]$Patterns)
    foreach ($p in $Patterns) { if ($Id -like $p) { return $true } }
    return $false
}

# Build one list of runnable controls from every platform folder and both module styles:
#   Legacy: Invoke-Control<digits>.psm1 -> Invoke-Control<digits> -Apply
#   CIS_:   CIS_<id>.psm1              -> Test-CIS_<id_> / Set-CIS_<id_> (-WhatIf)
$controls = @()

if (-not (Test-Path $ModulesPath)) {
    Write-Warning "Modules path not found: $ModulesPath"
    Write-Log "WARNING: Modules path not found: $ModulesPath"
}

foreach ($platform in $platformFolders) {
    $folder = Join-Path $ModulesPath $platform
    if (-not (Test-Path $folder)) {
        Write-Log "WARNING: Platform folder not found: $folder"
        continue
    }

    # Legacy Invoke-Control<ID> modules
    foreach ($mod in Get-ChildItem -Path $folder -Filter "Invoke-Control*.psm1") {
        Import-Module $mod.FullName -Force
        Write-Log "Imported module: $platform\$($mod.Name)"
        $exported = (Get-Module -Name $mod.BaseName).ExportedFunctions.Keys
        foreach ($fn in $exported) {
            if ($fn -match '^Invoke-Control(\d+)$') {
                $controls += [pscustomobject]@{ Id = $matches[1]; Platform = $platform; Kind = 'Legacy'; Invoke = $fn; Test = $null; Set = $null }
            }
        }
    }

    # CIS_<ID> modules (Test-/Set- pairs)
    foreach ($mod in Get-ChildItem -Path $folder -Filter "CIS_*.psm1") {
        $id     = $mod.BaseName -replace '^CIS_', ''
        $suffix = $id -replace '\.', '_'
        $testFn = "Test-CIS_$suffix"
        $setFn  = "Set-CIS_$suffix"

        Import-Module $mod.FullName -Force
        Write-Log "Imported module: $platform\$($mod.Name)"

        $exported = (Get-Module -Name $mod.BaseName).ExportedFunctions.Keys
        if (($exported -notcontains $testFn) -or ($exported -notcontains $setFn)) {
            Write-Warning "$platform\$($mod.Name) does not export $testFn and $setFn; skipping."
            Write-Log "WARNING: $platform\$($mod.Name) does not export $testFn and $setFn; skipped."
            continue
        }
        $controls += [pscustomobject]@{ Id = $id; Platform = $platform; Kind = 'CIS'; Invoke = $null; Test = $testFn; Set = $setFn }
    }
}

Write-Log "Discovered $($controls.Count) controls: $(($controls | Group-Object Platform | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')"

$availableIds = $controls.Id

# Filter based on specified ControlIds (if any)
if ($ControlIds) {
    $includePatterns = @($ControlIds | ForEach-Object { ConvertTo-ControlIdPattern $_ })
    foreach ($p in $includePatterns) {
        if (-not ($availableIds | Where-Object { $_ -like $p })) {
            Write-Warning "Control ID $p does not match any loaded control module."
            Write-Log "WARNING: Control ID $p does not match any loaded control module."
        }
    }
    $controls = @($controls | Where-Object { Test-ControlIdMatch $_.Id $includePatterns })
}

# Remove excluded ControlIds (if any)
if ($Exclude) {
    $excludePatterns = @($Exclude | ForEach-Object { ConvertTo-ControlIdPattern $_ })
    foreach ($p in $excludePatterns) {
        if (-not ($availableIds | Where-Object { $_ -like $p })) {
            Write-Warning "Exclude ID $p does not match any loaded control module."
            Write-Log "WARNING: Exclude ID $p does not match any loaded control module."
        }
    }

    $controls = @($controls | Where-Object {
        if (Test-ControlIdMatch $_.Id $excludePatterns) {
            Write-Host "Excluding control $($_.Platform)\$($_.Id)"
            Write-Log "Excluded control $($_.Platform)\$($_.Id) via -Exclude"
            $false
        } else {
            $true
        }
    })
}

if (-not $controls) {
    Write-Host "No controls selected to run."
    Write-Log "No controls selected to run."
}

# Execute selected controls
$results = @()
foreach ($c in $controls) {
    if ($c.Kind -eq 'Legacy') {
        Write-Host "`n--- [$($c.Platform)] Executing $($c.Invoke) ---"
        Write-Log "[$($c.Platform)] Executing $($c.Invoke) with Apply=$($ApplyAll.IsPresent)"
        & $c.Invoke -Apply:$ApplyAll.IsPresent
        continue
    }

    # CIS_ modules: without -ApplyAll, Set runs with -WhatIf (logs BEFORE + what would change, no writes).
    Write-Host "`n--- [$($c.Platform)] Executing $($c.Set) ---"
    Write-Log "[$($c.Platform)] Executing $($c.Set) with Apply=$($ApplyAll.IsPresent)"
    try {
        if ($ApplyAll) {
            & $c.Set -Confirm:$false
        } else {
            & $c.Set -WhatIf
        }
        $state = & $c.Test
        $results += $state
    } catch {
        Write-Host "Control ID $($c.Id): ERROR $_" -ForegroundColor Red
        Write-Log "Control ID $($c.Id): ERROR $_"
    }
}

if ($results) {
    $compliant = @($results | Where-Object Compliant).Count
    $summary   = "CIS_ module summary: $compliant of $($results.Count) compliant after run."
    Write-Host "`n$summary"
    Write-Log $summary
    foreach ($r in $results | Where-Object { -not $_.Compliant }) {
        Write-Log "NON-COMPLIANT: $($r.ControlId) $($r.ValueName) Current=$($r.Current) Target=$($r.Target)"
    }
}

Write-Log "Remediation run complete."
