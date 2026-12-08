<#
.SYNOPSIS
    CIS 18.10.29.5 - Ensure 'Turn off heap termination on corruption' is set to 'Disabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer\NoHeapTerminationOnCorruption
    to REG_DWORD 0 (policy "Disabled"), so File Explorer terminates on heap corruption.
    Short-circuits if already compliant. Verifies the value after apply.

    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             File Explorer\Turn off heap termination on corruption
    Profile: L1  |  Impact: None (default Windows behavior)

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control1810295 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.29.5'
    $title       = "Ensure 'Turn off heap termination on corruption' is set to 'Disabled'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
    $valueName   = 'NoHeapTerminationOnCorruption'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
        if ($current -eq $targetValue -and $currentKind -eq 'DWord') {
            $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, $currentKind). No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }
        Write-Log "Control ID ${controlId}: Current state $valueName = $current ($currentKind). Target = $targetValue (DWord)."
    } else {
        Write-Log "Control ID ${controlId}: $valueName not present. Target = $targetValue (DWord)."
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $targetValue -and $verifyKind -eq 'DWord') {
            $msg = "Control ID ${controlId}: SUCCESS - $valueName set to $verify ($verifyKind). Heap termination on corruption is enabled."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = $verify, $verifyKind)."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        $gpoNote = "Control ID ${controlId}: Note - on domain-joined hosts a GPO may override this local policy value at next refresh."
        Write-Host $gpoNote -ForegroundColor Yellow
        Write-Log $gpoNote
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}