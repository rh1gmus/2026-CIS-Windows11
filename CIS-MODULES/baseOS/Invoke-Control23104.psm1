<#
.SYNOPSIS
    CIS 2.3.10.4 - Ensure 'Network access: Do not allow storage of passwords and credentials
    for network authentication' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Control\Lsa\DisableDomainCreds = 1 (REG_DWORD).
    The CIS-CAT OVAL check evaluates both the value (1) and the type (reg_dword).

    Short-circuits when the host is already compliant. Before applying, surfaces
    operational-impact indicators (scheduled tasks using stored passwords, Credential
    Manager entries) so the operator can make an informed decision.

    A restart is required before the setting takes effect.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Control: 2.3.10.4 (L1)
    Impact:  Scheduled tasks configured with "Run whether user is logged on or not" plus a
             stored password cannot be created or edited, and some third-party backup
             agents that rely on stored credentials may stop working.
#>

$script:Control23104 = @{
    Id        = '2.3.10.4'
    Title     = "Network access: Do not allow storage of passwords and credentials for network authentication"
    KeyPath   = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    ValueName = 'DisableDomainCreds'
    Expected  = 1
}

function Get-Control23104State {
    $c = $script:Control23104
    $state = [pscustomobject]@{ Value = $null; Kind = $null }
    try {
        $state.Value = Get-ItemPropertyValue -Path $c.KeyPath -Name $c.ValueName -ErrorAction Stop
        $state.Kind  = (Get-Item -Path $c.KeyPath -ErrorAction Stop).GetValueKind($c.ValueName)
    } catch {
        # Value not present - leave nulls
    }
    return $state
}

function Invoke-Control23104 {
    param([bool]$Apply = $false)

    $c  = $script:Control23104
    $id = $c.Id
    Write-Host "`nControl ID ${id}: $($c.Title) -> Enabled"

    # --- Current state / short-circuit ---------------------------------------------------
    $before = Get-Control23104State
    $beforeText = if ($null -eq $before.Value) { '<not present>' } else { "$($before.Value) ($($before.Kind))" }
    Write-Host "Current DisableDomainCreds: $beforeText"
    Write-Log  "Control ID ${id}: current DisableDomainCreds = $beforeText"

    if ($before.Value -eq $c.Expected -and $before.Kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        Write-Host "PASS - already compliant. No changes made." -ForegroundColor Green
        Write-Log  "Control ID ${id}: PASS - already compliant, skipping"
        return
    }

    # --- Operational impact pre-check ---------------------------------------------------
    $pwTasks = @()
    try {
        $pwTasks = @(Get-ScheduledTask -ErrorAction Stop |
            Where-Object { $_.Principal.LogonType -eq 'Password' })
    } catch {
        Write-Log "Control ID ${id}: WARN - unable to enumerate scheduled tasks: $_"
    }

    $storedCreds = @((cmdkey /list 2>$null) | Where-Object { $_ -match '^\s*Target:' })

    if ($pwTasks.Count -gt 0) {
        Write-Host "WARNING: $($pwTasks.Count) scheduled task(s) use stored passwords:" -ForegroundColor Yellow
        foreach ($t in $pwTasks) {
            $line = "  $($t.TaskPath)$($t.TaskName)  (RunAs: $($t.Principal.UserId))"
            Write-Host $line -ForegroundColor Yellow
            Write-Log  "Control ID ${id}: WARN - password-based scheduled task: $line"
        }
        Write-Host "  Existing tasks generally keep running, but they cannot be edited or re-registered" -ForegroundColor Yellow
        Write-Host "  with a stored password after this setting is enabled. Verify backup agents." -ForegroundColor Yellow
    }

    if ($storedCreds.Count -gt 0) {
        Write-Host "INFO: $($storedCreds.Count) Credential Manager entr(y/ies) for the current user will no longer be usable/saved for network auth." -ForegroundColor Yellow
        Write-Log  "Control ID ${id}: INFO - $($storedCreds.Count) Credential Manager entries present for $env:USERNAME"
    }

    # --- Confirmation -------------------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $id"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${id}: $($c.Title)"

    # --- Apply + verify -----------------------------------------------------------------
    try {
        if (-not (Test-Path -Path $c.KeyPath)) {
            New-Item -Path $c.KeyPath -Force -ErrorAction Stop | Out-Null
        }

        # -Force overwrites an existing value, including one of the wrong type
        New-ItemProperty -Path $c.KeyPath -Name $c.ValueName -Value $c.Expected `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        $after = Get-Control23104State
        if ($after.Value -eq $c.Expected -and $after.Kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $msg = "Set DisableDomainCreds to 1 (REG_DWORD). Restart required for the setting to take effect."
            Write-Host $msg -ForegroundColor Green
            Write-Log  "Control ID ${id}: PASS - $msg"
        } else {
            $msg = "Verification failed - DisableDomainCreds is '$($after.Value)' ($($after.Kind)) after write"
            Write-Host "FAIL - $msg" -ForegroundColor Red
            Write-Log  "Control ID ${id}: FAIL - $msg"
            return
        }

        # GPO awareness
        try {
            if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain) {
                $gpoMsg = "Host is domain-joined; a conflicting GPO will override this local setting at next refresh."
                Write-Host "NOTE: $gpoMsg" -ForegroundColor Cyan
                Write-Log  "Control ID ${id}: NOTE - $gpoMsg"
            }
        } catch { }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${id}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${id}: $_"
    }
}