<#
.SYNOPSIS
    CIS 18.7.6 - Ensure 'Configure RPC listener settings: Authentication protocol to use for
    incoming RPC connections' is set to 'Enabled: Negotiate' or higher.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC\ForceKerberosForRpc (REG_DWORD).
        0 = Negotiate  (CIS recommended)
        1 = Kerberos   (also compliant)
    If the value already exists as a DWORD set to 0 or 1, the module short-circuits and makes no
    change, so a deliberate Kerberos setting is never downgraded to Negotiate.

    OPERATIONAL IMPACT: Print configurations relying on legacy named-pipe RPC to the spooler may
    stop working. Pair with 18.7.5 (RpcProtocols = RPC over TCP) for full printer RPC hardening.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    GPO: Computer Configuration\Policies\Administrative Templates\Printers\
         Configure RPC listener settings
#>

function Invoke-Control1876 {
    param([bool]$Apply = $false)

    $controlId       = '18.7.6'
    $regPath         = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC'
    $valueName       = 'ForceKerberosForRpc'
    $targetValue     = 0          # 0 = Negotiate; change to 1 to enforce Kerberos
    $compliantValues = @(0, 1)

    Write-Host "`nControl ID ${controlId}: RPC listener authentication protocol (Negotiate or higher)"

    # --- Current state check (short-circuit if already compliant) ---
    $current     = $null
    $currentKind = $null
    try {
        $key = Get-Item -Path $regPath -ErrorAction Stop
        if ($key.GetValueNames() -contains $valueName) {
            $current     = $key.GetValue($valueName)
            $currentKind = $key.GetValueKind($valueName)
        }
    } catch {
        # Key does not exist - non-compliant, fall through to remediation
    }

    if ($currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $compliantValues -contains [int]$current) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $stateDesc = if ($null -eq $current) { 'not present' } else { "$current ($currentKind)" }
    Write-Host "Current state: $valueName is $stateDesc"
    Write-Log  "Control ID ${controlId}: Non-compliant - $valueName is $stateDesc"
    Write-Host "WARNING: Print clients using legacy named-pipe RPC to this spooler may stop working." -ForegroundColor Yellow

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: RPC listener authentication protocol"

    # --- Remediation ---
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # -Force overwrites an existing value even if it was the wrong type (e.g. REG_SZ)
        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ---
        $key         = Get-Item -Path $regPath -ErrorAction Stop
        $verifyValue = $key.GetValue($valueName)
        $verifyKind  = $key.GetValueKind($valueName)

        if ($verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and [int]$verifyValue -eq $targetValue) {
            $cmdOutput = "Set $valueName to $targetValue (Negotiate) - verified."
            Write-Host $cmdOutput
            Write-Log  "Control ID ${controlId}: $cmdOutput"
            Write-Host "Note: Restart the Print Spooler service (or reboot) for the spooler to pick up the change."
            Write-Host "Note: On domain-joined hosts, a conflicting GPO will override this at next refresh."
        } else {
            $failMsg = "FAIL: Verification mismatch - $valueName is $verifyValue ($verifyKind), expected $targetValue (DWord)."
            Write-Host $failMsg -ForegroundColor Red
            Write-Log  "Control ID ${controlId}: $failMsg"
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}