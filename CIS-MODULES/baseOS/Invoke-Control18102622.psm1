<#
.SYNOPSIS
    CIS 18.10.26.2.2 - Ensure 'Security: Specify the maximum log file size (KB)' is set to 'Enabled: 196,608 or greater'

.DESCRIPTION
    Sets the Group Policy-backed registry value that defines the maximum size of the Security event log.
    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Event Log Service\Security\Specify the maximum log file size (KB)

    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security
    Value   : MaxSize (REG_DWORD), in KB

    Short-circuits if an existing value already meets or exceeds the threshold (the benchmark
    allows "or greater", so a larger intentional value is preserved rather than lowered).

.NOTES
    Author : Rob Stark
    Control: 18.10.26.2.2 (L1)
    On domain-joined hosts, a GPO may override this local value at the next policy refresh.
#>

function Invoke-Control18102622 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.26.2.2'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'
    $valueName   = 'MaxSize'
    $minimumKB   = 196608   # CIS minimum (192 MB)
    $targetKB    = 196608   # Value written if non-compliant; raise if you want headroom

    Write-Host "`nControl ID ${controlId}: Security: Specify the maximum log file size (KB) - Enabled: $minimumKB or greater"

    # --- Pre-check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int64]$current -ge $minimumKB) {
        $msg = "Control ID ${controlId}: Already compliant (MaxSize = $current KB). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { 'Not configured' } else { "$current KB" }
    Write-Host "Current value: $currentDisplay. Target: $targetKB KB."
    Write-Log  "Control ID ${controlId}: Non-compliant. Current MaxSize = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Security log maximum size"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $targetKB -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ([int64]$verify -ge $minimumKB -and $verifyKind -eq 'DWord') {
            $cmdOutput = "PASS: Set Security event log MaxSize to $verify KB (REG_DWORD)."
            Write-Host $cmdOutput
            Write-Log  "Control ID ${controlId}: $cmdOutput"
        } else {
            $cmdOutput = "FAIL: Verification mismatch. MaxSize = $verify ($verifyKind)."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  "Control ID ${controlId}: $cmdOutput"
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this setting at next refresh."
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}