<#
.SYNOPSIS
    CIS 2.3.11.3 - Ensure 'Network Security: Allow PKU2U authentication requests to this
    computer to use online identities' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Control\Lsa\pku2u\AllowOnlineID = 0 (REG_DWORD).
    The pku2u subkey does not exist by default, which is why CIS-CAT reports
    "No matching system items were found" - the OVAL check requires the value to exist.

    OPERATIONAL RISK:
    Disabling PKU2U breaks RDP using Entra ID credentials to Entra-joined and
    hybrid-joined hosts (the Web Account Manager / NLA path relies on PKU2U).
    The module detects Entra join state and warns. Set $script:SkipIfEntraJoined
    to $true to have the module skip (log FAIL) on joined devices instead of applying.

.NOTES
    Author:  Rob Stark
    Control: 2.3.11.3 (L1)
    Registry value is local; on domain-joined hosts a GPO may override at next refresh.
#>

# Set to $true to skip remediation on Entra-joined / hybrid-joined devices
$script:SkipIfEntraJoined = $false

function Invoke-Control23113 {
    param([bool]$Apply = $false)

    $controlId = '2.3.11.3'
    $regPath   = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\pku2u'
    $valueName = 'AllowOnlineID'
    $desired   = 0

    Write-Host "`nControl ID ${controlId}: Network Security: Allow PKU2U authentication requests to use online identities = Disabled"

    # --- Short-circuit if already compliant ---
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
        $kind    = (Get-Item -Path $regPath).GetValueKind($valueName)
        if ($current.$valueName -eq $desired -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: already compliant ($valueName = $desired, REG_DWORD). No change."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }
        Write-Log "Control ID ${controlId}: current $valueName = $($current.$valueName) ($kind)"
    } catch {
        Write-Log "Control ID ${controlId}: $valueName not present (key or value missing)"
    }

    # --- Entra join detection (operational risk) ---
    $entraJoined = $false
    try {
        $dsreg = dsregcmd /status 2>$null
        if ($dsreg -match '^\s*AzureAdJoined\s*:\s*YES') { $entraJoined = $true }
    } catch {
        Write-Log "Control ID ${controlId}: unable to query dsregcmd: $_"
    }

    if ($entraJoined) {
        $warn = "WARNING: Device is Entra/hybrid joined. Disabling PKU2U will break RDP with Entra ID credentials to this host."
        Write-Host $warn -ForegroundColor Yellow
        Write-Log "Control ID ${controlId}: $warn"
        if ($script:SkipIfEntraJoined) {
            $msg = "Control ID ${controlId}: FAIL - skipped because SkipIfEntraJoined is set. No changes made."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            return
        }
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID $controlId"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        # Remove first in case the value exists with the wrong type (e.g. REG_SZ)
        Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue
        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $desired -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $kind   = (Get-Item -Path $regPath).GetValueKind($valueName)
        if ($verify -eq $desired -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: Set $valueName = $desired (REG_DWORD). Verified."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = $verify, $kind)"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Log "Control ID ${controlId}: note - domain GPO may override this local setting at next refresh."
    } catch {
        $err = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $err -ForegroundColor Red
        Write-Log $err
    }
}