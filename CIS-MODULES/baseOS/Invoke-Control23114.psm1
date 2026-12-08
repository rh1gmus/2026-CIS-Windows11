<#
.SYNOPSIS
    CIS 2.3.11.4 - Ensure 'Network security: Configure encryption types allowed for Kerberos'
    is set to 'AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types'.

.DESCRIPTION
    Sets SupportedEncryptionTypes to 2147483640 (0x7FFFFFF8), the exact value CIS-CAT checks for:
        AES128_HMAC_SHA1          0x00000008
        AES256_HMAC_SHA1          0x00000010
        Future encryption types   0x7FFFFFE0
    DES_CBC_CRC (0x1), DES_CBC_MD5 (0x2) and RC4_HMAC_MD5 (0x4) are NOT permitted afterwards.

    OPERATIONAL RISK: Removing RC4 can break Kerberos auth to legacy systems, NAS/appliances,
    and to service accounts whose passwords predate AES key generation. Low risk on standalone
    (workgroup) hosts; test first on domain-joined hosts.

.NOTES
    Author:   Rob Stark
    Registry: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters
    Value:    SupportedEncryptionTypes (REG_DWORD) = 2147483640
    Effect:   Applies to newly issued tickets. Cached tickets persist until expiry
              (klist purge or reboot to take effect immediately).
#>

function Invoke-Control23114 {
    param([bool]$Apply = $false)

    $controlId = '2.3.11.4'
    $regPath   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
    $valueName = 'SupportedEncryptionTypes'
    $desired   = 2147483640   # 0x7FFFFFF8

    Write-Host "`nControl ID ${controlId}: Network security: Configure encryption types allowed for Kerberos"

    # --- Current state -------------------------------------------------------
    $current     = $null
    $currentKind = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $current     = $key.GetValue($valueName)
            $currentKind = $key.GetValueKind($valueName)
        }
    }

    if ($null -eq $current) {
        Write-Host "Current: not configured (OS default permits RC4)"
        Write-Log  "Control ID ${controlId}: current value not present"
    } else {
        $curHex = '0x{0:X8}' -f $current
        Write-Host "Current: $current ($curHex) [$currentKind]"
        Write-Log  "Control ID ${controlId}: current value $current ($curHex) type $currentKind"

        # Short-circuit if already compliant
        if ($current -eq $desired -and $currentKind -eq 'DWord') {
            Write-Host "Already compliant - no change required." -ForegroundColor Green
            Write-Log  "Control ID ${controlId}: PASS (already compliant, skipped)"
            return
        }

        if ($current -band 0x4) { Write-Host "NOTE: RC4_HMAC_MD5 is currently allowed and will be REMOVED." -ForegroundColor Yellow }
        if ($current -band 0x3) { Write-Host "NOTE: DES is currently allowed and will be REMOVED." -ForegroundColor Yellow }
    }

    $isDomainJoined = (Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain
    if ($isDomainJoined) {
        Write-Host "WARNING: Host is domain-joined. Verify legacy systems/service accounts support AES before removing RC4." -ForegroundColor Yellow
        Write-Host "         A GPO may also override this local setting at the next policy refresh." -ForegroundColor Yellow
        Write-Log  "Control ID ${controlId}: host is domain-joined - RC4 removal / GPO override warning shown"
    }

    # --- Confirmation --------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Kerberos encryption types (previous value: $current)"

    # --- Apply ---------------------------------------------------------------
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: created key $regPath"
        }

        # New-ItemProperty -Force replaces the value AND its type (Set-ItemProperty would keep a wrong type)
        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ----------------------------------------------------------
        $key       = Get-Item -Path $regPath
        $verify    = $key.GetValue($valueName)
        $verifyKnd = $key.GetValueKind($valueName)

        if ($verify -eq $desired -and $verifyKnd -eq 'DWord') {
            $cmdOutput = "Set SupportedEncryptionTypes to $desired (AES128, AES256, Future). Run 'klist purge' or reboot to apply to cached tickets."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  "Control ID ${controlId}: PASS - $cmdOutput"
        } else {
            $msg = "Verification failed. Expected $desired [DWord], found $verify [$verifyKnd]"
            Write-Host $msg -ForegroundColor Red
            Write-Log  "Control ID ${controlId}: FAIL - $msg"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}