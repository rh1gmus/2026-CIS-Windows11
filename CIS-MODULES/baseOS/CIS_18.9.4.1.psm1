<#
.SYNOPSIS
    CIS 18.9.4.1 - Ensure 'Encryption Oracle Remediation' is set to 'Enabled: Force Updated Clients'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters\AllowEncryptionOracle = 0 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\System\Credentials Delegation\Encryption Oracle Remediation

    Test-CIS_18_9_4_1 reports current vs. target state without making changes.
    Set-CIS_18_9_4_1 logs the before value(s), short-circuits if already compliant, applies the
    change (honours -WhatIf / -Confirm), then re-reads and logs the after value(s) with PASS/FAIL.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Client applications which use CredSSP will not be able to fall back to the insecure versions and
            services using CredSSP will not accept unpatched clients. This setting should not be
            deployed until all remote hosts support the newest version, which is achieved by
            ensuring that all Microsoft security updates at least ...
#>

$script:ControlId = '18.9.4.1'
$script:Title     = 'Ensure ''Encryption Oracle Remediation'' is set to ''Enabled: Force Updated Clients'''
$script:Settings  = @(
    [pscustomobject]@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters'; Name = 'AllowEncryptionOracle'; Type = 'DWord'; Target = 0; Compare = 'Eq'; Accept = $null }
)

function Get-CIS_18_9_4_1_Current {
    param([Parameter(Mandatory)]$Setting)
    try {
        return (Get-ItemProperty -Path $Setting.Path -Name $Setting.Name -ErrorAction Stop).($Setting.Name)
    } catch {
        return $null
    }
}

function Test-CIS_18_9_4_1_Value {
    param([Parameter(Mandatory)]$Setting, $Value)
    if ($null -eq $Value) { return $false }
    switch ($Setting.Compare) {
        'Ge'    { return ([int64]$Value -ge [int64]$Setting.Target) }
        'In'    { return ($Setting.Accept -contains $Value) }
        default { return ($Value -eq $Setting.Target) }
    }
}

function Test-CIS_18_9_4_1 {
    [CmdletBinding()]
    param()

    $current = @(); $target = @(); $ok = $true
    foreach ($s in $script:Settings) {
        $v = Get-CIS_18_9_4_1_Current -Setting $s
        $current += $(if ($null -eq $v) { '<not set>' } else { "$v" })
        $target  += "$($s.Target)"
        if (-not (Test-CIS_18_9_4_1_Value -Setting $s -Value $v)) { $ok = $false }
    }

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = ($script:Settings.Path | Select-Object -Unique) -join '; '
        ValueName = ($script:Settings.Name) -join '; '
        Current   = $current -join '; '
        Target    = $target -join '; '
        Compliant = $ok
    }
}

function Set-CIS_18_9_4_1 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $pending = @()
    foreach ($s in $script:Settings) {
        $before        = Get-CIS_18_9_4_1_Current -Setting $s
        $beforeDisplay = if ($null -eq $before) { '<not set>' } else { $before }
        Write-Log "Control ID ${controlId}: BEFORE $($s.Path)\$($s.Name) = $beforeDisplay (Target: $($s.Target))"
        if (-not (Test-CIS_18_9_4_1_Value -Setting $s -Value $before)) {
            $pending += [pscustomobject]@{ Setting = $s; Before = $beforeDisplay }
            Write-Host "Current: $($s.Name) = $beforeDisplay | Target: $($s.Target)"
        }
    }

    if ($pending.Count -eq 0) {
        $msg = "Control ID ${controlId}: Already compliant. No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    # --- Apply ---
    $applied = $false
    foreach ($p in $pending) {
        $s = $p.Setting
        if (-not $PSCmdlet.ShouldProcess("$($s.Path)\$($s.Name)", "Set REG_$($s.Type.ToUpper()) value to $($s.Target) (was $($p.Before))")) {
            $msg = "Control ID ${controlId}: WhatIf - would set $($s.Path)\$($s.Name) from $($p.Before) to $($s.Target) ($($s.Type))."
            Write-Host $msg -ForegroundColor Cyan
            Write-Log $msg
            continue
        }

        $applied = $true
        try {
            if (-not (Test-Path -LiteralPath $s.Path)) {
                New-Item -Path $s.Path -Force -ErrorAction Stop | Out-Null
                Write-Log "Control ID ${controlId}: Created registry key $($s.Path)"
            }

            New-ItemProperty -Path $s.Path -Name $s.Name -Value $s.Target `
                -PropertyType $s.Type -Force -ErrorAction Stop | Out-Null

            # --- Verify / After state ---
            $item  = Get-Item -LiteralPath $s.Path -ErrorAction Stop
            $after = $item.GetValue($s.Name)
            $kind  = $item.GetValueKind($s.Name)

            if ((Test-CIS_18_9_4_1_Value -Setting $s -Value $after) -and "$kind" -eq $s.Type) {
                $msg = "Control ID ${controlId}: AFTER $($s.Name) = $after ($kind). PASS"
                Write-Host $msg -ForegroundColor Green
            } else {
                $msg = "Control ID ${controlId}: AFTER $($s.Name) = $after ($kind). FAIL"
                Write-Host $msg -ForegroundColor Red
            }
            Write-Log $msg
        } catch {
            $msg = "Control ID ${controlId}: ERROR applying remediation to $($s.Path)\$($s.Name): $_"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    }

    if ($applied) { Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow }
}

Export-ModuleMember -Function Test-CIS_18_9_4_1, Set-CIS_18_9_4_1
