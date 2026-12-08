<#
.SYNOPSIS
    CIS 18.6.14.1 - Hardened UNC Paths for NETLOGON and SYSVOL.

.DESCRIPTION
    Ensures 'Hardened UNC Paths' is Enabled with RequireMutualAuthentication=1,
    RequireIntegrity=1 and RequirePrivacy=1 for \\*\NETLOGON and \\*\SYSVOL.

    Registry (REG_SZ, 64-bit view):
      HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths
        \\*\NETLOGON = RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1
        \\*\SYSVOL   = RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1

    Uses the .NET registry API rather than Get/Set-ItemProperty because the value
    names contain '*', which the PowerShell provider treats as a wildcard.
    Only the two CIS value names are touched; any other hardened paths are preserved.
    Short-circuits if both values are already compliant.

.NOTES
    Author: Rob Stark
    Date: 2026-10-01
    Control: 18.6.14.1 (L1)
    A reboot (or gpupdate + reconnect) may be required before the new requirements
    take effect for UNC access.
#>

function Invoke-Control186141 {
    param([bool]$Apply = $false)

    $controlId = '18.6.14.1'
    $subKey    = 'SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
    $required  = 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1'
    $paths     = @('\\*\NETLOGON', '\\*\SYSVOL')
    $flags     = @('RequireMutualAuthentication', 'RequireIntegrity', 'RequirePrivacy')

    Write-Host "`nControl ID ${controlId}: Hardened UNC Paths (NETLOGON / SYSVOL)"

    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64)

    # Each of the three flags must be present and = 1 (order-independent, case-insensitive)
    $testValue = {
        param([string]$Value)
        if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
        foreach ($f in $flags) {
            if ($Value -notmatch "(?i)\b$f\s*=\s*1\b") { return $false }
        }
        return $true
    }

    $getState = {
        $state = [ordered]@{}
        $key = $hklm.OpenSubKey($subKey, $false)
        try {
            foreach ($p in $paths) {
                $val = $null; $kind = $null
                if ($key -and ($key.GetValueNames() -contains $p)) {
                    $val  = $key.GetValue($p, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $kind = $key.GetValueKind($p)
                }
                $state[$p] = [pscustomobject]@{
                    Value     = $val
                    Kind      = $kind
                    Compliant = (($kind -eq [Microsoft.Win32.RegistryValueKind]::String) -and (& $testValue $val))
                }
            }
        } finally {
            if ($key) { $key.Close() }
        }
        $state
    }

    $writeKey = $null
    try {
        # --- Current state ---
        $before = & $getState
        foreach ($p in $paths) {
            $s = $before[$p]
            $msg = "Current {0}: [{1}] '{2}' -> {3}" -f $p, $s.Kind, $s.Value, $(if ($s.Compliant) { 'COMPLIANT' } else { 'NON-COMPLIANT' })
            Write-Host $msg
            Write-Log "Control ID ${controlId}: $msg"
        }

        if (($before.Values | Where-Object { -not $_.Compliant }).Count -eq 0) {
            $msg = "Control ID ${controlId}: already compliant, no changes made"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        # --- Domain / GPO awareness ---
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.PartOfDomain) {
            $warn = "Control ID ${controlId}: machine is domain-joined ($($cs.Domain)). A domain GPO may overwrite this at next refresh. RequirePrivacy needs SMB 3.x encryption on all DCs."
            Write-Host "WARNING: $warn" -ForegroundColor Yellow
            Write-Log "WARNING: $warn"
        }

        # --- Confirmation ---
        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne "y") {
                Write-Log "User skipped remediation for Control ID $controlId"
                return
            }
        }
        Write-Log "User approved remediation for Control ID ${controlId}: Hardened UNC Paths"

        # --- Apply (only non-compliant values) ---
        $writeKey = $hklm.CreateSubKey($subKey, $true)
        if (-not $writeKey) { throw "Unable to open or create HKLM\$subKey for writing" }

        foreach ($p in $paths) {
            if (-not $before[$p].Compliant) {
                $writeKey.SetValue($p, $required, [Microsoft.Win32.RegistryValueKind]::String)
                $msg = "Set $p = $required (REG_SZ)"
                Write-Host $msg
                Write-Log "Control ID ${controlId}: $msg"
            }
        }
        $writeKey.Close(); $writeKey = $null

        # --- Verify ---
        $after  = & $getState
        $failed = @($paths | Where-Object { -not $after[$_].Compliant })
        if ($failed.Count -eq 0) {
            $msg = "Control ID ${controlId}: PASS - NETLOGON and SYSVOL hardened (reboot may be required)"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification failed for: $($failed -join ', ')"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    } finally {
        if ($writeKey) { $writeKey.Close() }
        if ($hklm) { $hklm.Dispose() }
    }
}