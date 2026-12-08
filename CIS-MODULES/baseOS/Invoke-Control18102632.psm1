<#
.SYNOPSIS
    CIS 18.10.26.3.2 - Ensure 'Setup: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

.DESCRIPTION
    Sets the policy-backed registry value that controls the maximum size of the Setup event log.
      Key  : HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup
      Value: MaxSize (REG_DWORD), in KB
    If a compliant value (>= 32768) is already present it is left in place (short-circuit),
    so larger, intentionally configured sizes are not reduced.
    The live channel size is also updated via wevtutil so the change takes effect without a reboot.

.NOTES
    Author : Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GP Path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Event Log Service\Setup\Specify the maximum log file size (KB)
    On domain-joined machines a GPO may override this local value at the next policy refresh.
#>

function Invoke-Control18102632 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.26.3.2'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup'
    $valueName   = 'MaxSize'
    $requiredKB  = 32768
    $channelName = 'Setup'

    Write-Host "`nControl ID ${controlId}: Setup: Specify the maximum log file size (KB) - Enabled: $requiredKB or greater"

    # --- Short-circuit if already compliant ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int64]$current -ge $requiredKB) {
        $msg = "Control ID ${controlId}: already compliant ($valueName = $current KB). No change made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentText = if ($null -eq $current) { 'Not configured' } else { "$current KB" }
    Write-Host "Current value: $currentText"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Setup log max size (current: $currentText)"

    try {
        # --- Apply policy value ---
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
        }
        New-ItemProperty -Path $regPath -Name $valueName -Value $requiredKB -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Push size to the live channel (wevtutil takes bytes) ---
        $bytes = [int64]$requiredKB * 1024
        & wevtutil.exe sl $channelName "/ms:$bytes" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $warn = "WARNING Control ID ${controlId}: wevtutil exit code $LASTEXITCODE setting live channel size. Policy value is set; it will apply after the Event Log service reloads policy or on reboot."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log  $warn
        }

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $kind   = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ([int64]$verify -ge $requiredKB -and $kind -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: PASS - $valueName set to $verify KB (REG_DWORD)"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification read $verify ($kind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        Write-Host "Note: on domain-joined systems, a GPO may override this value at the next Group Policy refresh."
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}