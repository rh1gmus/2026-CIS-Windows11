<#
.SYNOPSIS
    CIS 18.10.57.3.10.1 - Ensure 'Set time limit for active but idle Remote Desktop Services sessions'
    is set to 'Enabled: 15 minutes or less, but not Never (0)'.

.DESCRIPTION
    Writes the policy-backed registry value:
        HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services
        MaxIdleTime (REG_DWORD, milliseconds)
    Compliant range per CIS-CAT: 1 - 900000 (0 = Never, which fails).

    Short-circuits if an existing compliant value is already present, so a deliberately
    shorter timeout (e.g. 10 minutes) is not overwritten.

    Impact: idle sessions are DISCONNECTED (not logged off) after the limit; the user gets a
    2-minute warning. Console sessions are not affected. Applies to new sessions.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GPO path: Computer Configuration\Policies\Administrative Templates\Windows Components\
              Remote Desktop Services\Remote Desktop Session Host\Session Time Limits
#>

# Operator-tunable: idle limit in minutes (must be 1-15 to remain compliant)
$script:MaxIdleMinutes = 15

function Invoke-Control1810573101 {
    param([bool]$Apply = $false)

    $controlId    = '18.10.57.3.10.1'
    $title        = 'Set time limit for active but idle Remote Desktop Services sessions'
    $regPath      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $valueName    = 'MaxIdleTime'
    $maxAllowedMs = 900000   # 15 minutes

    Write-Host "`nControl ID ${controlId}: $title"

    # Self-fail guard on operator-supplied value
    if ($script:MaxIdleMinutes -lt 1 -or $script:MaxIdleMinutes -gt 15) {
        $msg = "FAIL Control ID ${controlId}: MaxIdleMinutes ($($script:MaxIdleMinutes)) must be 1-15. No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log  $msg
        return
    }
    $targetMs = [int]($script:MaxIdleMinutes * 60000)

    # --- Current state ---
    $current     = $null
    $currentKind = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $current     = $key.GetValue($valueName)
            $currentKind = $key.GetValueKind($valueName)
        }
    }

    if ($null -ne $current -and
        $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and
        $current -ge 1 -and $current -le $maxAllowedMs) {
        $msg = "Control ID ${controlId} already compliant: $valueName = $current ms ($([math]::Round($current / 60000, 2)) min). No change."
        Write-Host $msg -ForegroundColor Green
        Write-Log  $msg
        return
    }

    $stateText = if ($null -eq $current) { 'not configured' } else { "$current ($currentKind)" }
    Write-Host "Current $valueName : $stateText"
    Write-Host "Target  $valueName : $targetMs ms ($($script:MaxIdleMinutes) min)"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title (current: $stateText)"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            # Create only if missing; this key holds other 18.10.57.x settings, never recreate it
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
        }

        # New-ItemProperty -Force also corrects a wrong value type (e.g. REG_SZ)
        New-ItemProperty -Path $regPath -Name $valueName -Value $targetMs `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $key     = Get-Item -Path $regPath
        $newVal  = $key.GetValue($valueName)
        $newKind = $key.GetValueKind($valueName)

        if ($newKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $newVal -eq $targetMs) {
            $msg = "PASS Control ID ${controlId}: $valueName set to $targetMs ms ($($script:MaxIdleMinutes) min)."
            Write-Host $msg -ForegroundColor Green
            Write-Log  $msg
        }
        else {
            $msg = "FAIL Control ID ${controlId}: verification mismatch. Read back $newVal ($newKind), expected $targetMs (DWord)."
            Write-Host $msg -ForegroundColor Red
            Write-Log  $msg
        }

        $note = "NOTE Control ID ${controlId}: applies to new RDS sessions. On domain-joined hosts a GPO may overwrite this at next refresh."
        Write-Host $note -ForegroundColor Yellow
        Write-Log  $note
    }
    catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log  $msg
    }
}