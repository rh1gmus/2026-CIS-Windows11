<#
.SYNOPSIS
    CIS 18.7.3 - Ensure 'Configure RPC connection settings: Protocol to use for
    outgoing RPC connections' is set to 'Enabled: RPC over TCP'.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC\RpcUseNamedPipeProtocol
    to 0 (REG_DWORD), forcing outgoing RPC connections to remote print spoolers to use
    TCP instead of named pipes.

    CIS-CAT OVAL check: value must EXIST and equal 0. A missing value fails the scan
    even though 0 is the OS default, so the value is always written explicitly.

    IMPACT: Print configurations relying on named pipes to reach remote print servers
    will stop working. Target print servers must accept RPC over TCP (Windows default
    since the 2021+ print RPC hardening updates).

    GPO: On domain-joined machines this policy key may be overwritten at the next
    Group Policy refresh if a GPO configures the same setting differently.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control1873 {
    param([bool]$Apply = $false)

    $controlId   = '18.7.3'
    $title       = "Configure RPC connection settings: Protocol to use for outgoing RPC connections = Enabled: RPC over TCP"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC'
    $valueName   = 'RpcUseNamedPipeProtocol'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state / short-circuit ---
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    }

    if ($current -eq $targetValue -and $currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, REG_DWORD). No change made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current ($currentKind)" }
    Write-Host "Current value: $currentDisplay  ->  Target: $targetValue (REG_DWORD)"
    Write-Host "WARNING: Print connections using named pipes to remote print servers will stop working." -ForegroundColor Yellow
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentDisplay"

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
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if the existing value is the wrong type (New-ItemProperty -Force
        # will not change the kind of an existing value reliably across PS versions)
        if ($null -ne $currentKind -and $currentKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            Remove-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed existing $valueName of wrong type ($currentKind)"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $targetValue `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify     = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $targetValue -and $verifyKind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: Set $valueName = $targetValue (REG_DWORD). Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - verification mismatch ($valueName = $verify, $verifyKind)"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        Write-Log "Control ID ${controlId}: Note - domain GPO may override this local policy value at next refresh."
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}