<#
.SYNOPSIS
    CIS 18.6.4.2 - Ensure 'Configure NetBIOS settings' is set to
    'Enabled: Disable NetBIOS name resolution on public networks'.

.DESCRIPTION
    Sets HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableNetbios (REG_DWORD).
    CIS-CAT OVAL check is an OR of two criteria, so either value passes:
        2 = Disable NetBIOS name resolution on public networks (recommended)
        0 = Disable NetBIOS name resolution (all networks; stricter, also conforms)
    If the value is already 0 or 2 the module short-circuits and makes no change,
    so an intentional stricter setting (0) is never downgraded to 2.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GP path: Computer Configuration\Policies\Administrative Templates\Network\DNS Client\Configure NetBIOS settings
    Requires DnsClient.admx from Windows 11 22H2 ADMX v1.0+ to be visible in gpedit; the
    registry value itself is what the DNS Client and CIS-CAT read.
#>

# Desired value when remediation is needed: 2 (public networks only) or 0 (all networks)
$script:NetbiosTargetValue = 2

function Invoke-Control18642 {
    param([bool]$Apply = $false)

    $controlId = '18.6.4.2'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $valueName = 'EnableNetbios'
    $compliant = @(0, 2)

    Write-Host "`nControl ID ${controlId}: Configure NetBIOS settings (EnableNetbios = 2 or 0)"

    if ($compliant -notcontains $script:NetbiosTargetValue) {
        $msg = "FAIL: Control ID ${controlId} - NetbiosTargetValue '$($script:NetbiosTargetValue)' is not a compliant value (0 or 2). No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and $compliant -contains [int]$current) {
        $msg = "Control ID ${controlId} already compliant ($valueName = $current). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentText = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $currentText -> Target: $($script:NetbiosTargetValue)"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Configure NetBIOS settings (current: $currentText)"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $script:NetbiosTargetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ([int]$verify -eq $script:NetbiosTargetValue) {
            $cmdOutput = "Set $valueName to $verify (verified). Takes full effect after DNS Client restart or reboot."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
        } else {
            $msg = "ERROR: Control ID $controlId verification failed. Expected $($script:NetbiosTargetValue), found '$verify'."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}