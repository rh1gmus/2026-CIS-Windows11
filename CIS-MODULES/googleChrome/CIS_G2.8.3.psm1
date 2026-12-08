<#
.SYNOPSIS
    CIS 2.8.3 (Google Chrome) - Ensure 'Configure the required domain names for remote access clients'
    is set to 'Enabled' with a domain defined.

.DESCRIPTION
    Configures the Chrome list policy RemoteAccessHostClientDomainList:
        HKLM\SOFTWARE\Policies\Google\Chrome\RemoteAccessHostClientDomainList
            "1" = <domain1> (REG_SZ)
            "2" = <domain2> (REG_SZ) ...
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Remote access\
             Configure the required domain names for remote access clients
    Scan policy value: '.+' (at least one non-empty domain must be defined).

    The domain list is organization specific. Set-CIS_G2_8_3 requires -Domain and refuses to make
    changes when it is not supplied. When applied, the list is replaced so that it contains exactly the
    supplied domains (stale numbered entries are removed).
    Short-circuits if already compliant (and, when -Domain is supplied, the list already matches).
    Supports -WhatIf. Verifies the values after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Only remote access clients from the specified domains can connect to the user's system.
#>

$script:ControlId = 'G2.8.3'
$script:Title     = "Ensure 'Configure the required domain names for remote access clients' is set to 'Enabled' with a domain defined"
$script:RegPath   = 'HKLM:\SOFTWARE\Policies\Google\Chrome\RemoteAccessHostClientDomainList'
$script:ValueName = '1..n (list entries)'
$script:Target    = '.+'

function Get-CIS_G2_8_3_List {
    # Returns the numbered REG_SZ list entries, ordered by index.
    $entries = @()
    if (Test-Path $script:RegPath) {
        $item = Get-Item -Path $script:RegPath -ErrorAction SilentlyContinue
        if ($item) {
            $entries = @(
                $item.GetValueNames() |
                    Where-Object { $_ -match '^\d+$' } |
                    Sort-Object { [int]$_ } |
                    ForEach-Object { [string]$item.GetValue($_) }
            )
        }
    }
    return ,$entries
}

function Test-CIS_G2_8_3 {
    [CmdletBinding()]
    param()

    $list      = Get-CIS_G2_8_3_List
    $valid     = @($list | Where-Object { $_ -match '.+' -and $_.Trim() -ne '' })
    $compliant = $valid.Count -gt 0
    $current   = if ($list.Count -eq 0) { '<not set>' } else { $list -join ', ' }

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = $script:Target
        Compliant = $compliant
    }
}

function Set-CIS_G2_8_3 {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        # Organization-specific domain(s) allowed for remote access clients (e.g. 'corp.example.com').
        [string[]]$Domain
    )

    $controlId = $script:ControlId
    $regPath   = $script:RegPath

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $before = Test-CIS_G2_8_3
    Write-Host "Before: $regPath = $($before.Current) | Target: $($script:Target)"
    Write-Log "Control ID ${controlId}: BEFORE $regPath = $($before.Current) (Compliant=$($before.Compliant))"

    $wanted      = @($Domain | Where-Object { $_ -and $_.Trim() -ne '' } | ForEach-Object { $_.Trim() })
    $currentList = Get-CIS_G2_8_3_List

    # --- Short-circuit ---
    if ($before.Compliant -and ($wanted.Count -eq 0 -or (($currentList -join '|') -eq ($wanted -join '|')))) {
        $msg = "Control ID ${controlId}: Already compliant ($regPath = $($before.Current)). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    # --- Site-specific data required ---
    if ($wanted.Count -eq 0) {
        $msg = "Control ID ${controlId}: Non-compliant, but no -Domain supplied. The domain list is organization specific; refusing to guess. No changes made."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
        return
    }

    $targetDisplay = $wanted -join ', '

    if (-not $PSCmdlet.ShouldProcess($regPath, "Set RemoteAccessHostClientDomainList = $targetDisplay")) {
        $msg = "Control ID ${controlId}: WhatIf - would set $regPath to [$targetDisplay] (current: $($before.Current))"
        Write-Host $msg -ForegroundColor Cyan
        Write-Log $msg
        return
    }

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove existing numbered entries so the list matches exactly
        $item = Get-Item -Path $regPath -ErrorAction Stop
        foreach ($name in ($item.GetValueNames() | Where-Object { $_ -match '^\d+$' })) {
            Remove-ItemProperty -Path $regPath -Name $name -Force -ErrorAction Stop
        }

        for ($i = 0; $i -lt $wanted.Count; $i++) {
            New-ItemProperty -Path $regPath -Name ([string]($i + 1)) -Value $wanted[$i] `
                -PropertyType String -Force -ErrorAction Stop | Out-Null
        }

        # --- Verify ---
        $after     = Test-CIS_G2_8_3
        $afterList = Get-CIS_G2_8_3_List
        $item      = Get-Item -Path $regPath -ErrorAction Stop
        $kindsOk   = -not ($item.GetValueNames() | Where-Object { $_ -match '^\d+$' -and $item.GetValueKind($_) -ne 'String' })
        $listOk    = (($afterList -join '|') -eq ($wanted -join '|'))

        if ($after.Compliant -and $listOk -and $kindsOk) {
            $msg = "Control ID ${controlId}: AFTER $regPath = $($after.Current) (REG_SZ). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $regPath = $($after.Current). Verification FAILED"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_G2_8_3, Set-CIS_G2_8_3
