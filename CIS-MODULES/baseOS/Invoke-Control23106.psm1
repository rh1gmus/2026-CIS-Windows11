<#
.SYNOPSIS
    CIS 2.3.10.6 - Ensure 'Network access: Named Pipes that can be accessed anonymously' is set to 'None'.

.DESCRIPTION
    Sets HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\NullSessionPipes
    to an EMPTY REG_MULTI_SZ, which is what Group Policy writes when the setting is blank.

    CIS-CAT's OVAL check uses "At Least One Exists", so a MISSING value fails the scan
    ("No matching system items were found"). The value must exist, be REG_MULTI_SZ, and
    contain no entries.

    Written via the .NET RegistryKey API because New-/Set-ItemProperty are unreliable
    when binding an empty string array to a MultiString value.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Impact:  Disables null-session access over named pipes. Apps relying on anonymous
             named-pipe access will stop working. Any previous entries are logged for rollback.
#>

function Get-NullSessionPipesState23106 {
    param(
        [string]$KeyPath,
        [string]$ValueName
    )

    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($KeyPath, $false)
    if ($null -eq $key) {
        return [pscustomobject]@{ Compliant = $false; Description = "key HKLM\$KeyPath not found"; Entries = @() }
    }

    try {
        if ($key.GetValueNames() -notcontains $ValueName) {
            return [pscustomobject]@{ Compliant = $false; Description = "value '$ValueName' does not exist"; Entries = @() }
        }

        $kind    = $key.GetValueKind($ValueName)
        $data    = $key.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $entries = @($data | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

        if ($kind -ne [Microsoft.Win32.RegistryValueKind]::MultiString) {
            return [pscustomobject]@{
                Compliant   = $false
                Description = "value exists but type is $kind (expected MultiString); data: '$($entries -join ', ')'"
                Entries     = $entries
            }
        }

        if ($entries.Count -gt 0) {
            return [pscustomobject]@{
                Compliant   = $false
                Description = "REG_MULTI_SZ contains $($entries.Count) entr(y/ies): $($entries -join ', ')"
                Entries     = $entries
            }
        }

        return [pscustomobject]@{ Compliant = $true; Description = "REG_MULTI_SZ present and empty"; Entries = @() }
    }
    finally {
        $key.Close()
    }
}

function Invoke-Control23106 {
    param([bool]$Apply = $false)

    $controlId = '2.3.10.6'
    $keyPath   = 'SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'
    $valueName = 'NullSessionPipes'

    Write-Host "`nControl ID ${controlId}: Network access: Named Pipes that can be accessed anonymously = None"

    # --- Pre-check / short-circuit ---
    $pre = Get-NullSessionPipesState23106 -KeyPath $keyPath -ValueName $valueName
    Write-Log "Control ID ${controlId}: pre-check - $($pre.Description)"

    if ($pre.Compliant) {
        Write-Host "Already compliant ($($pre.Description)). No change needed." -ForegroundColor Green
        Write-Log "Control ID ${controlId}: already compliant, skipping."
        return
    }

    Write-Host "Current state: $($pre.Description)" -ForegroundColor Yellow
    if ($pre.Entries.Count -gt 0) {
        Write-Log "Control ID ${controlId}: ROLLBACK INFO - previous NullSessionPipes entries: $($pre.Entries -join ';')"
    }

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID ${controlId}"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}"
    }

    $key = $null
    try {
        # CreateSubKey opens writable, or creates the key if it is missing
        $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($keyPath)
        if ($null -eq $key) { throw "Unable to open or create HKLM\$keyPath" }

        # SetValue with an explicit kind overwrites any existing value of a different type
        $key.SetValue($valueName, [string[]]@(), [Microsoft.Win32.RegistryValueKind]::MultiString)
        $key.Close()
        $key = $null

        # --- Post-apply verification ---
        $post = Get-NullSessionPipesState23106 -KeyPath $keyPath -ValueName $valueName
        if ($post.Compliant) {
            $cmdOutput = "Set NullSessionPipes to empty REG_MULTI_SZ (None). Verified."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log "Control ID ${controlId}: $cmdOutput"
        }
        else {
            $msg = "FAIL - post-apply verification did not match: $($post.Description)"
            Write-Host $msg -ForegroundColor Red
            Write-Log "Control ID ${controlId}: $msg"
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
    finally {
        if ($key) { $key.Close() }
    }
}