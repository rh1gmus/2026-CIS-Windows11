<#
.SYNOPSIS
    CIS 2.2.18 - Ensure 'Deny log on locally' to include 'Guests'.

.DESCRIPTION
    Makes sure the user right SeDenyInteractiveLogonRight includes the builtin Guests group
    (*S-1-5-32-546). It keeps any accounts already assigned, for example the renamed guest
    account 'gdt_guest' that the scan found.
    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\
             User Rights Assignment\Deny log on locally
    Uses secedit to export and import the local security policy. Does nothing if the setting is
    already compliant. Checks the value again after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Members of Guests cannot log on at the console. Never add Everyone to this right.
#>

function Invoke-Control2218 {
    param([bool]$Apply = $false)

    $controlId  = '2.2.18'
    $title      = "Ensure 'Deny log on locally' to include 'Guests'"
    $rightName  = 'SeDenyInteractiveLogonRight'
    $targetSid  = '*S-1-5-32-546'   # BUILTIN\Guests

    Write-Host "`nControl ID ${controlId}: $title"

    $tempDir    = Join-Path $env:TEMP "CIS_$($controlId -replace '\.','')_$([guid]::NewGuid().ToString('N'))"
    $exportFile = Join-Path $tempDir 'export.inf'
    $importFile = Join-Path $tempDir 'import.inf'
    $dbFile     = Join-Path $tempDir 'secedit.sdb'

    # Reads the current entries for the user right from the local policy
    function Get-RightEntries {
        param([string]$Path)
        & secedit.exe /export /cfg $Path /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $Path)) {
            throw "secedit export failed (exit code $LASTEXITCODE)"
        }
        $line = Get-Content -Path $Path | Where-Object { $_ -match "^\s*$rightName\s*=" } | Select-Object -First 1
        if (-not $line) { return @() }
        $value = ($line -split '=', 2)[1].Trim()
        if ([string]::IsNullOrWhiteSpace($value)) { return @() }
        return @($value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }

    # Shows a friendly account name for an entry (SIDs start with '*')
    function Resolve-Entry {
        param([string]$Entry)
        if ($Entry.StartsWith('*')) {
            try {
                return (New-Object System.Security.Principal.SecurityIdentifier($Entry.TrimStart('*'))).Translate([System.Security.Principal.NTAccount]).Value
            } catch { return $Entry }
        }
        return $Entry
    }

    # Returns $true if the entry is the Guests group, given as a SID or as a name
    function Test-IsGuests {
        param([string]$Entry)
        if ($Entry -ieq $targetSid) { return $true }
        if (-not $Entry.StartsWith('*')) {
            try {
                $sid = (New-Object System.Security.Principal.NTAccount($Entry)).Translate([System.Security.Principal.SecurityIdentifier]).Value
                return ("*$sid" -ieq $targetSid)
            } catch { return $false }
        }
        return $false
    }

    try {
        New-Item -Path $tempDir -ItemType Directory -Force -ErrorAction Stop | Out-Null

        # --- Current state check / short-circuit ---
        $entries = Get-RightEntries -Path $exportFile
        $display = if ($entries.Count -eq 0) { '<none>' } else { ($entries | ForEach-Object { Resolve-Entry $_ }) -join ', ' }

        if ($entries | Where-Object { Test-IsGuests $_ }) {
            $msg = "Control ID ${controlId}: Already compliant ($rightName includes Guests: $display). No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        Write-Host "Current: $rightName = $display | Target: include Guests ($targetSid)"
        Write-Log "Control ID ${controlId}: Non-compliant. Current $rightName = $display"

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

        # --- Apply (keep the existing entries and add Guests) ---
        $newEntries = @($entries) + $targetSid
        $infContent = @(
            '[Unicode]'
            'Unicode=yes'
            '[Version]'
            'signature="$CHICAGO$"'
            'Revision=1'
            '[Privilege Rights]'
            "$rightName = $($newEntries -join ',')"
        )
        Set-Content -Path $importFile -Value $infContent -Encoding Unicode -ErrorAction Stop

        & secedit.exe /configure /db $dbFile /cfg $importFile /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit configure failed (exit code $LASTEXITCODE)"
        }
        Write-Log "Control ID ${controlId}: Applied $rightName = $($newEntries -join ',')"

        # --- Verify ---
        Remove-Item -Path $exportFile -Force -ErrorAction SilentlyContinue
        $verified        = Get-RightEntries -Path $exportFile
        $verifiedDisplay = if ($verified.Count -eq 0) { '<none>' } else { ($verified | ForEach-Object { Resolve-Entry $_ }) -join ', ' }

        if ($verified | Where-Object { Test-IsGuests $_ }) {
            $msg = "Control ID ${controlId}: $rightName = $verifiedDisplay. PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: Verification FAILED. $rightName = $verifiedDisplay"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    } finally {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
