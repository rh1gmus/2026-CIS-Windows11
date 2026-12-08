<#
.SYNOPSIS
    CIS 18.6.4.4 - Ensure 'Turn off multicast name resolution' is set to 'Enabled'

.DESCRIPTION
    Disables Link-Local Multicast Name Resolution (LLMNR, UDP/5355) by setting
    EnableMulticast = 0 (REG_DWORD) under:
        HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient

    GPO equivalent:
        Computer Configuration\Policies\Administrative Templates\Network\DNS Client\
        Turn off multicast name resolution = Enabled

    CIS-CAT OVAL check: value must EXIST and equal 0. A missing value fails the scan
    (this is the "No matching system items were found" result).

.NOTES
    Author:  Rob Stark
    Date:    2026-09-30
    Project: CIS Compliance Automation for Windows Systems
    Impact:  If DNS is unavailable, the host can no longer resolve names from peers
             on the same subnet.
    Scope:   This control does NOT disable NetBIOS over TCP/IP (NBT-NS, UDP/137).
             That is a per-NIC setting and is handled separately.
#>

function Invoke-Control18644 {
    param([bool]$Apply = $false)

    $controlId = '18.6.4.4'
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $valueName = 'EnableMulticast'
    $desired   = 0

    Write-Host "`nControl ID ${controlId}: Ensure 'Turn off multicast name resolution' is set to 'Enabled' (disable LLMNR)"

    # --- Current state -------------------------------------------------------
    $current     = $null
    $currentKind = $null
    try {
        if (Test-Path $regPath) {
            $key = Get-Item -Path $regPath -ErrorAction Stop
            if ($key.GetValueNames() -contains $valueName) {
                $current     = $key.GetValue($valueName)
                $currentKind = $key.GetValueKind($valueName)
            }
        }
    } catch {
        Write-Log "WARN reading current state for Control ID ${controlId}: $_"
    }

    $stateText = if ($null -eq $current) { 'not set' } else { "$current ($currentKind)" }
    Write-Host "Current ${valueName}: $stateText"
    Write-Log  "Control ID ${controlId} current state: ${valueName} = $stateText"

    # --- Short-circuit if already compliant ---------------------------------
    if ($null -ne $current -and $currentKind -eq 'DWord' -and [int]$current -eq $desired) {
        $msg = "Control ID ${controlId} already compliant (${valueName} = $desired). No changes made."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    # --- Confirmation --------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID ${controlId}"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Turn off multicast name resolution"

    # --- Apply ---------------------------------------------------------------
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Created registry key $regPath"
        }

        # -Force overwrites an existing value even if it has the wrong type (e.g. REG_SZ)
        New-ItemProperty -Path $regPath -Name $valueName -Value $desired `
                         -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ----------------------------------------------------------
        $key      = Get-Item -Path $regPath -ErrorAction Stop
        $verify   = $key.GetValue($valueName)
        $verifyKd = $key.GetValueKind($valueName)

        if ($verifyKd -eq 'DWord' -and [int]$verify -eq $desired) {
            $cmdOutput = "Set ${valueName} to $desired (REG_DWORD) - LLMNR disabled"
            Write-Host $cmdOutput
            Write-Log  "Control ID ${controlId}: $cmdOutput. Verified."
        } else {
            $fail = "Control ID ${controlId} verification FAILED: ${valueName} = $verify ($verifyKd)"
            Write-Host $fail -ForegroundColor Red
            Write-Log  "ERROR $fail"
            return
        }

        # --- GPO awareness ---------------------------------------------------
        try {
            if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain) {
                $gpoNote = "Host is domain-joined: a domain GPO may override this value at the next Group Policy refresh."
                Write-Host $gpoNote -ForegroundColor Yellow
                Write-Log  "Control ID ${controlId}: $gpoNote"
            }
        } catch { }

    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
    # No finally block: this control writes no temp files.
}