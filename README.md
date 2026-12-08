# CIS Compliance Automation for Windows 11, Chrome and Edge

PowerShell remediation framework for CIS benchmark controls. Each failed control from a compliance scan
gets its own small module that checks the current setting, applies the fix and verifies the result. A
single runner script loads every module and runs them in one pass, with all activity written to a log file.

## Repository layout

```
.
├── Invoke-Controls.ps1     Runner: imports every module under CIS-MODULES\ and executes it
├── Logger\
│   ├── Logger.psd1         Module manifest
│   └── Logger.psm1         Write-Log / Get-LogPath / Set-LogPath
├── CIS-MODULES\
│   ├── baseOS\             Windows 11 controls      (Invoke-Control<digits>.psm1, CIS_<id>.psm1)
│   ├── googleChrome\       Google Chrome controls   (CIS_G<id>.psm1)
│   └── msEdge\             Microsoft Edge controls  (CIS_E<id>.psm1)
├── RDP-Exclude.ps1         Example wrapper: run everything with -ApplyAll, excluding some controls
└── CLAUDE.md               Instructions for Claude Code when generating modules
```

Local working folders (`input\`, `output\`, `scan-export\`, `templates\`, `.claude\`) are excluded from the
repository by `.gitignore`; see "Adding controls".

`Invoke-Controls.ps1` and `Logger\` are generic and can be reused for other benchmarks; only
`CIS-MODULES\` is specific to this engagement.

## Requirements

- Windows 11 target host.
- An **elevated** PowerShell session. Most controls write to `HKLM`; some use `secedit`, `auditpol`
  or load other users' registry hives with `reg load`.
- Write access to `C:\Temp\CIS-Logging` (created automatically).

## Usage

Run from the repository root.

```powershell
# Report only: legacy modules prompt (y/n) before each change, CIS_ modules run with -WhatIf (no changes)
.\Invoke-Controls.ps1

# Check and remediate every control without prompting
.\Invoke-Controls.ps1 -ApplyAll

# Run only selected controls (see "Control IDs" below)
.\Invoke-Controls.ps1 -ControlIds 1851,18.11.1,E1.10.1

# Run everything except some controls, including whole groups
.\Invoke-Controls.ps1 -ApplyAll -Exclude 1851,G1.1.1,'E*'

# Use a different module folder (must contain baseOS, googleChrome and msEdge subfolders)
.\Invoke-Controls.ps1 -ModulesPath D:\cis\modules
```

| Parameter      | Description |
|----------------|-------------|
| `-ApplyAll`    | Apply every remediation without prompting. Without it nothing is changed unprompted. |
| `-ControlIds`  | Control IDs to run (all when omitted). Case-insensitive; wildcards allowed (`E*`, `G2.*`); an optional `CIS_` or `Invoke-Control` prefix is ignored. |
| `-Exclude`     | Control IDs to skip, same matching rules. Applied after `-ControlIds`, so exclusion wins. |
| `-ModulesPath` | Root folder holding the platform subfolders. Defaults to `.\CIS-MODULES`. |

Quote dotted IDs that look like a number: `-Exclude '1.10'` (unquoted, PowerShell reads `1.10` as `1.1`).
IDs with a letter prefix or two or more dots (`E1.10`, `18.11.1`) are safe unquoted.

A module can also be run on its own:

```powershell
Import-Module .\Logger\Logger.psd1
Import-Module .\CIS-MODULES\baseOS\CIS_18.11.1.psm1
Test-CIS_18_11_1                # report current vs. target, change nothing
Set-CIS_18_11_1 -WhatIf         # show what would change
Set-CIS_18_11_1                 # apply
```

### Control IDs

There are two module styles. The runner finds both in every platform folder.

| Style  | File                       | Functions                            | Control ID (`-ControlIds` / `-Exclude`) |
|--------|----------------------------|--------------------------------------|------------------------------------------|
| CIS_   | `CIS_18.11.1.psm1`         | `Test-CIS_18_11_1`, `Set-CIS_18_11_1`| `18.11.1`                                |
| CIS_   | `CIS_E1.10.1.psm1` (Edge)  | `Test-CIS_E1_10_1`, `Set-CIS_E1_10_1`| `E1.10.1`                                |
| CIS_   | `CIS_G1.1.1.psm1` (Chrome) | `Test-CIS_G1_1_1`, `Set-CIS_G1_1_1`  | `G1.1.1`                                 |
| Legacy | `Invoke-Control1851.psm1`  | `Invoke-Control1851 [-Apply]`        | `1851` (the CIS number, dots removed)    |

`CIS_` is the current style and the one to use for new modules. The legacy modules in `baseOS\` predate it
and are kept as they are. Because legacy IDs drop the dots, a number can look like more than one control
(`23112` is 2.3.11.2, not 2.3.1.12); the dotted ID is in the module's comment header.

## Module contract

**`CIS_<id>.psm1`** (current) exports exactly `Test-CIS_<id_>` and `Set-CIS_<id_>`, where `<id_>` is the ID
with dots replaced by underscores. The runner derives these names from the file name and skips a module
that does not export both.

- Comment-based help with the CIS ID and title, the registry path / GP path being set, the CIS profile
  level and the expected impact.
- **Test** is read-only and returns an object with `ControlId`, `Title`, `RegPath`, `ValueName`, `Current`,
  `Target` and `Compliant`.
- **Set** supports `-WhatIf` / `-Confirm`. It logs the BEFORE value, returns if already compliant, applies
  the change (creating missing keys, using the right type, e.g. `REG_DWORD` vs `REG_SZ`, or `secedit` /
  `auditpol` for user rights and audit policy), then re-reads and logs the AFTER value as `PASS` or `FAIL`.
- Without `-ApplyAll` the runner calls `Set` with `-WhatIf`; with it, `Set -Confirm:$false`. After each
  control it calls `Test`, and prints a "N of M compliant" summary at the end.

**Legacy** `Invoke-Control<id>.psm1` exports one function, `Invoke-Control<id>`, with a single
`[bool]$Apply = $false` parameter. It checks, prompts `Apply this remediation? (y/n)` unless
`-Apply $true`, applies, and verifies.

Helper functions inside a module must not be exported, and must not be named `Invoke-Control*`, or the runner
may treat them as controls. Every module logs through `Write-Log`, which the runner imports first.

## Logging

`Logger.psm1` writes tab-separated, timestamped entries to

```
C:\Temp\CIS-Logging\<yyyyMMdd>_CIS-Remediation-Log_<random>.log
```

A new file is created per session. The runner prints the path at start-up; call `Set-LogPath` to
redirect it.

## Adding controls

The working folders below are used locally to produce new modules:

| Folder            | Purpose |
|-------------------|---------|
| `scan-export\`    | Tenable "Windows Compliance Checks" CSV export, plus `cis-per-file-control.ps1`. |
| `input\controls\` | One Markdown file per failed control (`CIS_<id>.md`) and `_index.csv`. |
| `output\modules\` | Newly generated modules awaiting review. |
| `templates\`      | Older reference modules (legacy style). For new modules copy `CIS-MODULES\baseOS\CIS_18.11.1.psm1`. |

1. Split the scan export into per-control files:

   ```powershell
   .\scan-export\cis-per-file-control.ps1 -CsvPath .\scan-export\<export>.csv
   ```

   Each file lists the benchmark guidance and, per host, the scan's policy value vs. actual value.
   By default FAILED, ERROR and WARNING results are included (`-IncludeStatus` to change).
2. Write `output\modules\CIS_<id>.psm1` for each control that has no module yet, following the contract
   above. The `cis-remediator` agent in `.claude\agents\` does this one control at a time with Claude Code.
   Chrome and Edge input files carry no prefix: name the module `CIS_G<id>` or `CIS_E<id>` to match its
   benchmark.
3. Review the module: confirm the registry path, value name and type against the CIS audit procedure,
   since the scan output usually gives only the Group Policy path.
4. Test on a non-production host, then move it into the matching `CIS-MODULES\` subfolder and commit it as
   `cis control <id>`.

## Cautions

- **Group Policy:** on domain-joined hosts a domain GPO can revert these settings at the next refresh.
  Fix the GPO as well where one applies.
- **Disruptive controls:** some remediations change who can log on or how the machine boots, e.g.
  user-rights assignments (2.2.x), the logon banner (2.3.7.x, needs approved wording), and LSA
  protection with UEFI lock (18.9.27.2), which cannot be undone by policy alone. Read each module's
  header (its `Impact` note, where present) before using `-ApplyAll`.
- Run without `-ApplyAll` first to see what would change on a given host.
