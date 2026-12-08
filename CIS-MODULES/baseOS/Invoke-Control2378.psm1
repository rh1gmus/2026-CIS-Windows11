function Invoke-Control2378 {
    <#
    .SYNOPSIS
        Remediates CIS control 2.3.7.8 - Interactive logon: Smart card removal behavior.

    .DESCRIPTION
        Sets HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\ScRemoveOption
        to "1" (Lock Workstation). The benchmark also accepts "2" (Force Logoff) and
        "3" (Disconnect if a Remote Desktop Services session).

        The value is REG_SZ, not REG_DWORD. Writing a DWORD here will still fail the
        CIS-CAT check even though the number looks correct.
    #>
    param([bool]$Apply = $false)

    Write-Host "`nControl ID 2.3.7.8: Interactive logon: Smart card removal behavior"

    $regPath = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $regName = 'ScRemoveOption'
    $desired = '1'   # Lock Workstation

    # Report the current state before touching anything
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $regName -ErrorAction Stop).$regName
        Write-Host "Current $regName value: '$current'"
        Write-Log "Control ID 2.3.7.8: current $regName = '$current'"
    } catch {
        Write-Host "$regName is not currently defined (default behavior: No Action)."
        Write-Log "Control ID 2.3.7.8: $regName not defined"
    }

    if ($current -in @('1', '2', '3')) {
        $msg = "Control ID 2.3.7.8 already compliant ($regName = '$current'). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 2.3.7.8"
            return
        }
    }

    Write-Log "User approved remediation for Control ID 2.3.7.8: Interactive logon: Smart card removal behavior"
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Created missing registry key: $regPath"
        }

        # -Force overwrites an existing value; -PropertyType String enforces REG_SZ
        New-ItemProperty -Path $regPath -Name $regName -Value $desired `
            -PropertyType String -Force -ErrorAction Stop | Out-Null

        # Verify the write landed with the correct value and type
        $verify = (Get-ItemProperty -Path $regPath -Name $regName -ErrorAction Stop).$regName
        if ($verify -ne $desired) {
            throw "Verification failed: $regName reads '$verify', expected '$desired'."
        }

        $cmdOutput = "Set Interactive logon: Smart card removal behavior to Lock Workstation ($regName = '$desired')"
        Write-Host $cmdOutput
        Write-Log $cmdOutput

        Write-Host "NOTE: Takes effect at next logon. On domain-joined systems a GPO defining this setting will overwrite it at the next policy refresh."
        Write-Log "Control ID 2.3.7.8: reboot/re-logon required; GPO may override on domain-joined systems"
    } catch {
        Write-Log "ERROR applying remediation for Control ID 2.3.7.8: $_"
        Write-Host "ERROR applying remediation for Control ID 2.3.7.8: $_"
    }
}