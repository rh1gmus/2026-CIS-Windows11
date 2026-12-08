<#
.SYNOPSIS
    CIS 18.6.4.1 - Ensure 'Configure multicast DNS (mDNS) protocol' is set to 'Disabled'

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMDNS = 0 (REG_DWORD).
    Equivalent GPO path:
      Computer Configuration\Policies\Administrative Templates\Network\DNS Client\
      Configure multicast DNS (mDNS) protocol = Disabled
    (DnsClient.admx from Windows 11 24H2 Administrative Templates or newer.)

    CIS-CAT OVAL check: registry value 'EnableMDNS' must exist and equal 0.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Impact:  If DNS is unavailable, the host can no longer resolve peers on the
             local subnet via mDNS (UDP 5353).
    GPO:     On domain-joined machines, a conflicting domain GPO will overwrite
             this value at the next Group Policy refresh.
#>

function Invoke-Control18641 {
    param([bool]$Apply = $false)

    $controlId   = '18.6.4.1'
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $valueName   = 'EnableMDNS'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: Ensure 'Configure multicast DNS (mDNS) protocol' is set to 'Disabled'"

    # --- Short-circuit if already compliant ---
    $current = $null
    try {
        $item = Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
        $current = $item.$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int]$current -eq $targetValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentDisplay (target: $targetValue)"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Disable mDNS (current: $currentDisplay)"

    # --- Apply ---
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $kind   = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ([int]$verify -eq $targetValue -and $kind -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: Set $valueName = $verify (REG_DWORD). mDNS disabled."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
            Write-Host "Note: DNS Client picks this up on restart of Dnscache or reboot. Domain GPO may override on refresh."
        } else {
            $err = "Control ID ${controlId}: VERIFY FAILED - $valueName = $verify ($kind), expected $targetValue (DWord)"
            Write-Host $err -ForegroundColor Red
            Write-Log  "FAIL $err"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}