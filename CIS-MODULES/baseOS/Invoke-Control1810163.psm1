<#
.SYNOPSIS
    CIS 18.10.16.3 - Ensure 'Do not show feedback notifications' is set to 'Enabled'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection\DoNotShowFeedbackNotifications
    to 1 (REG_DWORD). Equivalent GPO path:
      Computer Configuration\Policies\Administrative Templates\Windows Components\
      Data Collection and Preview Builds\Do not show feedback notifications = Enabled

    Profile: L1
    Impact : Users no longer see feedback prompts from the Windows Feedback app.

.NOTES
    Author : Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control1810163 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.16.3'
    $title       = "Ensure 'Do not show feedback notifications' is set to 'Enabled'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'
    $valueName   = 'DoNotShowFeedbackNotifications'
    $desiredData = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Short-circuit if already compliant ---
    try {
        $current = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $valueName
    } catch {
        $current = $null
    }

    if ($current -eq $desiredData) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $currentDisplay  |  Required: $desiredData"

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

        New-ItemProperty -Path $regPath -Name $valueName -Value $desiredData `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop |
                  Select-Object -ExpandProperty $valueName
        $kind   = (Get-Item $regPath).GetValueKind($valueName)

        if ($verify -eq $desiredData -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: PASS - $valueName set to $verify (REG_DWORD)."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: FAIL - verification mismatch (value=$verify, type=$kind)."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined hosts, a conflicting GPO will override this at next refresh." -ForegroundColor Yellow
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}