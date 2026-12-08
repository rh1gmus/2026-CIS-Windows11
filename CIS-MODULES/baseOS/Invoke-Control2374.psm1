<#
.SYNOPSIS
    CIS 2.3.7.4 - Configure 'Interactive logon: Message text for users attempting to log on'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText (REG_SZ)
    to the organization-approved logon banner text expected by the scan policy:
        'All activities performed on this system will be monitored.'
    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\
             Security Options\Interactive logon: Message text for users attempting to log on
    Short-circuits if already compliant. Verifies the value after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Users must acknowledge a dialog box containing the configured text before they can log on.
            Banner text should be approved by the organization's legal and HR representatives.
            Pair with CIS 2.3.7.5 (LegalNoticeCaption) so the banner has a title.
#>

function Invoke-Control2374 {
    param([bool]$Apply = $false)

    $controlId   = '2.3.7.4'
    $title       = "Configure 'Interactive logon: Message text for users attempting to log on'"
    $regPath     = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $valueName   = 'LegalNoticeText'
    $targetValue = 'All activities performed on this system will be monitored.'

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    # LegalNoticeText may be returned as string[] if stored as REG_MULTI_SZ; normalize to a single string.
    if ($current -is [array]) { $current = ($current -join "`r`n") }

    if ($null -ne $current -and $current.Trim() -ceq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = '$current'). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ([string]::IsNullOrEmpty($current)) { '<not set>' } else { "'$current'" }
    Write-Host "Current: $valueName = $currentDisplay"
    Write-Host "Target:  $valueName = '$targetValue'"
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

        # Remove first so a pre-existing value of a different type (e.g. REG_MULTI_SZ) is replaced cleanly.
        Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue
        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if ($verified -ceq $targetValue -and $kind -eq 'String') {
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
