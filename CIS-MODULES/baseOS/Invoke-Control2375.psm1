<#
.SYNOPSIS
    CIS 2.3.7.5 - Configure 'Interactive logon: Message title for users attempting to log on'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeCaption
    = 'Notice and Consent Banner' (REG_SZ), matching the organization's scan policy value.
    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\
             Security Options\Interactive logon: Message title for users attempting to log on
    Short-circuits if already compliant. Verifies the value after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Users will have to acknowledge a dialog box with the configured title before they can log on.
            The banner text should be approved by the organization's legal and HR representatives.
            Pair with 2.3.7.4 (LegalNoticeText); the dialog is only displayed when message text is set.
#>

function Invoke-Control2375 {
    param([bool]$Apply = $false)

    $controlId   = '2.3.7.5'
    $title       = "Configure 'Interactive logon: Message title for users attempting to log on'"
    $regPath     = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $valueName   = 'LegalNoticeCaption'
    $targetValue = 'Notice and Consent Banner'

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and $current.Trim() -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = '$current'). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' }
                      elseif ([string]::IsNullOrWhiteSpace($current)) { '<empty>' }
                      else { "'$current'" }
    Write-Host "Current: $valueName = $currentDisplay | Target: '$targetValue'"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $title"
    } else {
        Write-Log "Auto-applying remediation for Control ID ${controlId} (-Apply)"
    }

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if ($verified -eq $targetValue -and $kind -eq 'String') {
            $msg = "Control ID ${controlId}: Set $valueName = '$verified' (REG_SZ). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: Verification FAILED. $valueName = '$verified' ($kind)"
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
