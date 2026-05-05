#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Monitors Windows systems for suspicious configuration changes and logs
    findings in structured JSON for review or SIEM ingestion.

.DESCRIPTION
    Watches areas that attackers and malware commonly touch but routine
    administration rarely does. Each run compares current system state
    against a snapshot from the previous run and flags anything new,
    removed, or modified.

    Monitored areas:
      Registry run keys       - HKLM and HKCU autorun locations
      Scheduled tasks         - new, removed, or modified tasks
      Local services          - new, removed, or startup type changes
      Local group membership  - configurable list of privileged groups
      Startup folders         - per-user and all-users startup directories
      Hosts file              - any modification flagged immediately
      LSA settings            - authentication package changes
      WMI subscriptions       - persistent WMI event subscriptions
      PowerShell profiles     - profile script additions or modifications
      System32 file changes   - executables modified within lookback window

    Each finding is a self-contained JSON object. Output is compatible
    with Splunk Universal Forwarder, Elastic Filebeat, or any log shipper
    that reads JSONL files.

    Run on a schedule via Task Scheduler or your RMM platform.
    Recommended interval: every 15-60 minutes.

.PARAMETER OutputPath
    Folder to write JSON findings. Defaults to C:\Logs\ChangeDetector.

.PARAMETER StateFile
    Path to the state snapshot from the previous run.
    Defaults to C:\Logs\ChangeDetector\state.json.

.PARAMETER ResetState
    Rebuilds the baseline snapshot from the current system state and exits.
    Run this after intentional changes to clear expected findings from
    future runs. Does not delete historical logs.

.PARAMETER SplunkReady
    Writes one JSON object per line to stdout in addition to the log file.
    Redirect to a Splunk-monitored input path for automatic ingestion.

.PARAMETER DaysBack
    How far back to check for recently modified system files. Default 1.

.EXAMPLE
    .\Watch-SystemChanges.ps1
    .\Watch-SystemChanges.ps1 -ResetState
    .\Watch-SystemChanges.ps1 -SplunkReady >> C:\Splunk\inputs\changes.jsonl
    .\Watch-SystemChanges.ps1 -DaysBack 2 -OutputPath D:\SecurityLogs

.NOTES
    Author   : Robert Richardson 
    GitHub   : https://github.com/RobertR88-dev
    Version  : 1.0
    Requires : PowerShell 5.1+, Windows Server 2016/2019/2022/2025
               Administrator rights for WMI and LSA checks.
#>

[CmdletBinding()]
param (
    [string] $OutputPath = "C:\Logs\ChangeDetector",
    [string] $StateFile  = "C:\Logs\ChangeDetector\state.json",
    [switch] $ResetState,
    [switch] $SplunkReady,
    [int]    $DaysBack   = 1
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

# ==============================================================================
# EDITABLE SETTINGS
# Adjust these before deploying. Add or remove entries to match your
# environment. Changes here affect what gets flagged vs ignored.
# ==============================================================================

$Settings = @{

    # Groups to monitor for membership changes.
    # Add any privileged local groups relevant to your environment.
    MonitoredGroups     = @(
        "Administrators"
        "Remote Desktop Users"
        "Backup Operators"
        "Remote Management Users"
        "Network Configuration Operators"
        # "YourCustomPrivilegedGroup"
    )

    # Registry autorun paths to monitor.
    # Add custom paths if your environment uses non-standard run keys.
    RegistryRunKeys     = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute"
        # "HKLM:\Your\Custom\Path"
    )

    # Services to ignore during change detection.
    # Add noisy services that update frequently and are not security-relevant.
    IgnoredServices     = @(
        "wuauserv"          # Windows Update
        "TrustedInstaller"  # Windows Modules Installer
        "tiledatamodelsvc"  # Tile Data Model Server
        # "YourNoisyService"
    )

    # Scheduled task path prefixes to ignore.
    # Add known maintenance task paths to reduce noise.
    IgnoredTaskPaths    = @(
        "\Microsoft\Windows\UpdateOrchestrator\"
        "\Microsoft\Windows\WindowsUpdate\"
        "\Microsoft\Windows\SoftwareProtectionPlatform\"
        # "\YourOrg\ScheduledMaintenance\"
    )

    # File extensions to watch in System32 for recent modifications.
    WatchedExtensions   = @("*.exe", "*.dll", "*.sys", "*.bat", "*.ps1")

    # Local startup folder paths to monitor.
    StartupPaths        = @(
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    )

    # Hosts file path - almost never changes in production.
    HostsFile           = "$env:SystemRoot\System32\drivers\etc\hosts"

    # LSA registry path.
    LSAPath             = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
}

# ==============================================================================
# SETUP
# ==============================================================================

if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$RunID     = [System.Guid]::NewGuid().ToString().Substring(0,8).ToUpper()
$LogDate   = Get-Date -Format "yyyy-MM-dd"
$LogFile   = Join-Path $OutputPath "changes_${LogDate}.jsonl"
$Hostname  = $env:COMPUTERNAME
$Findings  = [System.Collections.Generic.List[PSObject]]::new()
$RunStart  = Get-Date

function Write-Status {
    param([string]$Msg, [string]$Level = "INFO")
    $color = switch ($Level) {
        "OK"    { "Green"   }
        "WARN"  { "Yellow"  }
        "CRIT"  { "Red"     }
        "STEP"  { "Magenta" }
        "SKIP"  { "DarkGray"}
        default { "Cyan"    }
    }
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')][$Level][$RunID] $Msg" -ForegroundColor $color
}

function Add-Finding {
    param(
        [string] $Area,
        [string] $Severity,
        [string] $ChangeType,  # ADDED / REMOVED / MODIFIED
        [string] $Description,
        [string] $Detail       = "",
        [string] $OldValue     = "",
        [string] $NewValue     = "",
        [string] $ItemPath     = ""
    )

    $obj = [PSCustomObject]@{
        run_id      = $RunID
        timestamp   = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss")
        hostname    = $Hostname
        area        = $Area
        severity    = $Severity
        change_type = $ChangeType
        description = $Description
        detail      = $Detail
        old_value   = $OldValue
        new_value   = $NewValue
        item_path   = $ItemPath
        source      = "Watch-SystemChanges"
        version     = "1.0"
    }

    $Findings.Add($obj)

    $level = if ($Severity -in "HIGH","CRITICAL") { "CRIT" } elseif ($Severity -eq "MEDIUM") { "WARN" } else { "INFO" }
    Write-Status "[$Severity][$ChangeType] $Area - $Description" $level

    if ($SplunkReady) {
        Write-Output ($obj | ConvertTo-Json -Compress)
    }
}

# ==============================================================================
# STATE MANAGEMENT
# ==============================================================================

function Get-CurrentState {
    Write-Status "Building system state snapshot..." "STEP"
    $state = @{}

    # Registry run keys
    $regEntries = @{}
    foreach ($path in $Settings.RegistryRunKeys) {
        try {
            if (Test-Path $path) {
                $props = Get-ItemProperty -Path $path -ErrorAction Stop
                $props.PSObject.Properties |
                    Where-Object { $_.Name -notlike "PS*" } |
                    ForEach-Object { $regEntries["$path\$($_.Name)"] = $_.Value }
            }
        } catch { }
    }
    $state["registry_run"] = $regEntries

    # Scheduled tasks
    $tasks = @{}
    try {
        Get-ScheduledTask | ForEach-Object {
            $skip = $false
            foreach ($ignored in $Settings.IgnoredTaskPaths) {
                if ($_.TaskPath -like "$ignored*") { $skip = $true; break }
            }
            if (-not $skip) {
                $tasks["$($_.TaskPath)$($_.TaskName)"] = @{
                    State   = $_.State.ToString()
                    Actions = ($_.Actions | ForEach-Object { $_.Execute }) -join "; "
                    Author  = $_.Author
                }
            }
        }
    } catch { Write-Status "Could not enumerate scheduled tasks: $_" "WARN" }
    $state["scheduled_tasks"] = $tasks

    # Services - name, display name, start type, state
    $services = @{}
    try {
        Get-Service | Where-Object { $_.Name -notin $Settings.IgnoredServices } | ForEach-Object {
            $wmi = Get-WmiObject Win32_Service -Filter "Name='$($_.Name)'" -ErrorAction SilentlyContinue
            $services[$_.Name] = @{
                DisplayName = $_.DisplayName
                Status      = $_.Status.ToString()
                StartType   = if ($wmi) { $wmi.StartMode } else { "Unknown" }
            }
        }
    } catch { Write-Status "Could not enumerate services: $_" "WARN" }
    $state["services"] = $services

    # Local group membership
    $groups = @{}
    foreach ($group in $Settings.MonitoredGroups) {
        try {
            $members = @(net localgroup $group 2>$null |
                Where-Object { $_ -match "^\S" -and $_ -notmatch "^(Alias|Members|The command|---)" } |
                Select-Object -Skip 0)
            $groups[$group] = $members
        } catch { }
    }
    $state["group_membership"] = $groups

    # Startup folder contents
    $startupItems = @{}
    foreach ($path in $Settings.StartupPaths) {
        if (Test-Path $path) {
            $items = Get-ChildItem -Path $path -ErrorAction SilentlyContinue |
                ForEach-Object { "$($_.Name)|$($_.LastWriteTime.ToString('yyyy-MM-ddTHH:mm:ss'))" }
            $startupItems[$path] = $items
        }
    }
    $state["startup_folders"] = $startupItems

    # Hosts file hash
    try {
        $state["hosts_hash"] = (Get-FileHash -Path $Settings.HostsFile -Algorithm SHA256 -ErrorAction Stop).Hash
    } catch { $state["hosts_hash"] = "UNREADABLE" }

    # LSA settings
    $lsa = @{}
    try {
        $lsaProps = Get-ItemProperty -Path $Settings.LSAPath -ErrorAction Stop
        $lsaProps.PSObject.Properties |
            Where-Object { $_.Name -notlike "PS*" } |
            ForEach-Object { $lsa[$_.Name] = $_.Value }
    } catch { }
    $state["lsa_settings"] = $lsa

    # WMI subscriptions
    $wmiSubs = @()
    try {
        $wmiSubs = @(Get-WMIObject -Namespace root\subscription -Class __EventFilter |
            Select-Object -ExpandProperty Name)
    } catch { }
    $state["wmi_subscriptions"] = $wmiSubs

    # PowerShell profiles
    $profiles = @{}
    $profilePaths = @(
        $PROFILE.AllUsersAllHosts
        $PROFILE.AllUsersCurrentHost
        $PROFILE.CurrentUserAllHosts
        $PROFILE.CurrentUserCurrentHost
    )
    foreach ($p in $profilePaths) {
        if (Test-Path $p) {
            $profiles[$p] = (Get-FileHash -Path $p -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        }
    }
    $state["ps_profiles"] = $profiles

    return $state
}

function Load-State {
    if (Test-Path $StateFile) {
        try {
            return (Get-Content -Path $StateFile -Raw | ConvertFrom-Json -ErrorAction Stop)
        } catch {
            Write-Status "Could not parse state file. Building fresh baseline." "WARN"
        }
    }
    return $null
}

function Save-State {
    param($State)
    $dir = Split-Path $StateFile
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $State | ConvertTo-Json -Depth 10 | Out-File -FilePath $StateFile -Encoding UTF8 -Force
    Write-Status "State snapshot saved: $StateFile" "OK"
}

# ==============================================================================
# RESET STATE MODE
# ==============================================================================

if ($ResetState) {
    Write-Status "ResetState flag set - rebuilding baseline from current system state." "STEP"
    $current = Get-CurrentState
    $wrapper = @{
        captured_at = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss")
        hostname    = $Hostname
        state       = $current
    }
    Save-State $wrapper
    Write-Status "Baseline rebuilt. Future runs will compare against this snapshot." "OK"
    exit 0
}

# ==============================================================================
# LOAD PREVIOUS STATE
# ==============================================================================

Write-Status "=== Watch-SystemChanges | RunID: $RunID ===" "STEP"
Write-Status "Host: $Hostname"

$previous = Load-State
$current  = Get-CurrentState

if (-not $previous) {
    Write-Status "No previous state found. Saving initial baseline and exiting." "WARN"
    Write-Status "Run the script again to start detecting changes." "WARN"
    $wrapper = @{
        captured_at = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss")
        hostname    = $Hostname
        state       = $current
    }
    Save-State $wrapper
    exit 0
}

$prev = $previous.state

# ==============================================================================
# COMPARE: REGISTRY RUN KEYS
# ==============================================================================

Write-Status "Checking registry run keys..." "STEP"

$prevReg = if ($prev.registry_run) { $prev.registry_run | ConvertTo-Json | ConvertFrom-Json } else { @{} }

foreach ($key in $current.registry_run.Keys) {
    if (-not $prevReg.PSObject.Properties[$key]) {
        Add-Finding -Area "Registry" -Severity "HIGH" -ChangeType "ADDED" `
            -Description "New autorun registry entry" `
            -NewValue ($current.registry_run[$key]) `
            -ItemPath $key
    } elseif ($prevReg.$key -ne $current.registry_run[$key]) {
        Add-Finding -Area "Registry" -Severity "HIGH" -ChangeType "MODIFIED" `
            -Description "Autorun registry entry changed" `
            -OldValue ($prevReg.$key) -NewValue ($current.registry_run[$key]) `
            -ItemPath $key
    }
}

foreach ($key in $prevReg.PSObject.Properties.Name) {
    if (-not $current.registry_run.ContainsKey($key)) {
        Add-Finding -Area "Registry" -Severity "MEDIUM" -ChangeType "REMOVED" `
            -Description "Autorun registry entry removed" `
            -OldValue ($prevReg.$key) -ItemPath $key
    }
}

# ==============================================================================
# COMPARE: SCHEDULED TASKS
# ==============================================================================

Write-Status "Checking scheduled tasks..." "STEP"

$prevTasks = if ($prev.scheduled_tasks) { $prev.scheduled_tasks | ConvertTo-Json -Depth 5 | ConvertFrom-Json } else { @{} }

foreach ($task in $current.scheduled_tasks.Keys) {
    if (-not $prevTasks.PSObject.Properties[$task]) {
        Add-Finding -Area "ScheduledTasks" -Severity "HIGH" -ChangeType "ADDED" `
            -Description "New scheduled task created" `
            -NewValue ($current.scheduled_tasks[$task].Actions) `
            -ItemPath $task
    } else {
        $prevActions = $prevTasks.$task.Actions
        $currActions = $current.scheduled_tasks[$task].Actions
        if ($prevActions -ne $currActions) {
            Add-Finding -Area "ScheduledTasks" -Severity "HIGH" -ChangeType "MODIFIED" `
                -Description "Scheduled task action changed" `
                -OldValue $prevActions -NewValue $currActions -ItemPath $task
        }
    }
}

foreach ($task in $prevTasks.PSObject.Properties.Name) {
    if (-not $current.scheduled_tasks.ContainsKey($task)) {
        Add-Finding -Area "ScheduledTasks" -Severity "MEDIUM" -ChangeType "REMOVED" `
            -Description "Scheduled task removed" -ItemPath $task
    }
}

# ==============================================================================
# COMPARE: SERVICES
# ==============================================================================

Write-Status "Checking services..." "STEP"

$prevSvcs = if ($prev.services) { $prev.services | ConvertTo-Json -Depth 5 | ConvertFrom-Json } else { @{} }

foreach ($svc in $current.services.Keys) {
    if (-not $prevSvcs.PSObject.Properties[$svc]) {
        $info = $current.services[$svc]
        Add-Finding -Area "Services" -Severity "HIGH" -ChangeType "ADDED" `
            -Description "New service installed" `
            -NewValue "$($info.DisplayName) | StartType: $($info.StartType) | Status: $($info.Status)" `
            -ItemPath $svc
    } else {
        $prev_svc = $prevSvcs.$svc
        $curr_svc = $current.services[$svc]

        if ($prev_svc.StartType -ne $curr_svc.StartType) {
            Add-Finding -Area "Services" -Severity "MEDIUM" -ChangeType "MODIFIED" `
                -Description "Service start type changed" `
                -OldValue $prev_svc.StartType -NewValue $curr_svc.StartType `
                -ItemPath $svc
        }
    }
}

foreach ($svc in $prevSvcs.PSObject.Properties.Name) {
    if (-not $current.services.ContainsKey($svc)) {
        Add-Finding -Area "Services" -Severity "MEDIUM" -ChangeType "REMOVED" `
            -Description "Service removed" `
            -OldValue $prevSvcs.$svc.DisplayName -ItemPath $svc
    }
}

# ==============================================================================
# COMPARE: GROUP MEMBERSHIP
# ==============================================================================

Write-Status "Checking local group membership..." "STEP"

$prevGroups = if ($prev.group_membership) { $prev.group_membership | ConvertTo-Json | ConvertFrom-Json } else { @{} }

foreach ($group in $current.group_membership.Keys) {
    $prevMembers = if ($prevGroups.PSObject.Properties[$group]) {
        @($prevGroups.$group)
    } else { @() }
    $currMembers = @($current.group_membership[$group])

    foreach ($member in $currMembers) {
        if ($member -notin $prevMembers) {
            Add-Finding -Area "GroupMembership" -Severity "CRITICAL" -ChangeType "ADDED" `
                -Description "Member added to privileged group" `
                -NewValue $member -ItemPath $group
        }
    }
    foreach ($member in $prevMembers) {
        if ($member -notin $currMembers) {
            Add-Finding -Area "GroupMembership" -Severity "MEDIUM" -ChangeType "REMOVED" `
                -Description "Member removed from privileged group" `
                -OldValue $member -ItemPath $group
        }
    }
}

# ==============================================================================
# COMPARE: STARTUP FOLDERS
# ==============================================================================

Write-Status "Checking startup folders..." "STEP"

$prevStartup = if ($prev.startup_folders) { $prev.startup_folders | ConvertTo-Json | ConvertFrom-Json } else { @{} }

foreach ($path in $current.startup_folders.Keys) {
    $prevItems = if ($prevStartup.PSObject.Properties[$path]) { @($prevStartup.$path) } else { @() }
    $currItems = @($current.startup_folders[$path])

    foreach ($item in $currItems) {
        $name = $item.Split("|")[0]
        if (-not ($prevItems | Where-Object { $_.Split("|")[0] -eq $name })) {
            Add-Finding -Area "StartupFolders" -Severity "HIGH" -ChangeType "ADDED" `
                -Description "New item in startup folder" `
                -NewValue $item -ItemPath $path
        }
    }
    foreach ($item in $prevItems) {
        $name = $item.Split("|")[0]
        if (-not ($currItems | Where-Object { $_.Split("|")[0] -eq $name })) {
            Add-Finding -Area "StartupFolders" -Severity "MEDIUM" -ChangeType "REMOVED" `
                -Description "Item removed from startup folder" `
                -OldValue $item -ItemPath $path
        }
    }
}

# ==============================================================================
# COMPARE: HOSTS FILE
# ==============================================================================

Write-Status "Checking hosts file..." "STEP"

$prevHostsHash = if ($prev.hosts_hash) { $prev.hosts_hash } else { "" }
if ($prevHostsHash -and $prevHostsHash -ne $current.hosts_hash) {
    Add-Finding -Area "HostsFile" -Severity "HIGH" -ChangeType "MODIFIED" `
        -Description "Hosts file has been modified" `
        -OldValue $prevHostsHash -NewValue $current.hosts_hash `
        -ItemPath $Settings.HostsFile
}

# ==============================================================================
# COMPARE: LSA SETTINGS
# ==============================================================================

Write-Status "Checking LSA settings..." "STEP"

$prevLSA = if ($prev.lsa_settings) { $prev.lsa_settings | ConvertTo-Json | ConvertFrom-Json } else { @{} }

foreach ($prop in ($current.lsa_settings.Keys)) {
    if ($prevLSA.PSObject.Properties[$prop]) {
        $old = $prevLSA.$prop
        $new = $current.lsa_settings[$prop]
        if ($old -ne $new) {
            Add-Finding -Area "LSASettings" -Severity "CRITICAL" -ChangeType "MODIFIED" `
                -Description "LSA registry value changed - possible auth tampering" `
                -OldValue ($old | ConvertTo-Json -Compress) `
                -NewValue ($new | ConvertTo-Json -Compress) `
                -ItemPath "$($Settings.LSAPath)\$prop"
        }
    }
}

# ==============================================================================
# COMPARE: WMI SUBSCRIPTIONS
# ==============================================================================

Write-Status "Checking WMI subscriptions..." "STEP"

$prevWMI = if ($prev.wmi_subscriptions) { @($prev.wmi_subscriptions) } else { @() }
$currWMI = @($current.wmi_subscriptions)

foreach ($sub in $currWMI) {
    if ($sub -notin $prevWMI) {
        Add-Finding -Area "WMISubscriptions" -Severity "CRITICAL" -ChangeType "ADDED" `
            -Description "New WMI event subscription detected - common fileless malware vector" `
            -NewValue $sub
    }
}
foreach ($sub in $prevWMI) {
    if ($sub -notin $currWMI) {
        Add-Finding -Area "WMISubscriptions" -Severity "MEDIUM" -ChangeType "REMOVED" `
            -Description "WMI event subscription removed" -OldValue $sub
    }
}

# ==============================================================================
# COMPARE: POWERSHELL PROFILES
# ==============================================================================

Write-Status "Checking PowerShell profiles..." "STEP"

$prevProfiles = if ($prev.ps_profiles) { $prev.ps_profiles | ConvertTo-Json | ConvertFrom-Json } else { @{} }

foreach ($prof in $current.ps_profiles.Keys) {
    if (-not $prevProfiles.PSObject.Properties[$prof]) {
        Add-Finding -Area "PSProfiles" -Severity "HIGH" -ChangeType "ADDED" `
            -Description "New PowerShell profile script detected" `
            -NewValue $current.ps_profiles[$prof] -ItemPath $prof
    } elseif ($prevProfiles.$prof -ne $current.ps_profiles[$prof]) {
        Add-Finding -Area "PSProfiles" -Severity "HIGH" -ChangeType "MODIFIED" `
            -Description "PowerShell profile script modified" `
            -OldValue $prevProfiles.$prof -NewValue $current.ps_profiles[$prof] `
            -ItemPath $prof
    }
}

# ==============================================================================
# CHECK: RECENTLY MODIFIED SYSTEM FILES
# ==============================================================================

Write-Status "Checking recently modified System32 files..." "STEP"

$cutoff = (Get-Date).AddDays(-$DaysBack)
try {
    foreach ($ext in $Settings.WatchedExtensions) {
        Get-ChildItem -Path "$env:SystemRoot\System32" -Filter $ext -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt $cutoff } |
            ForEach-Object {
                Add-Finding -Area "System32Files" -Severity "MEDIUM" -ChangeType "MODIFIED" `
                    -Description "System32 file modified within lookback window" `
                    -Detail "Last modified: $($_.LastWriteTime.ToString('yyyy-MM-ddTHH:mm:ss'))" `
                    -ItemPath $_.FullName
            }
    }
} catch {
    Write-Status "System32 file check failed: $_" "WARN"
}

# ==============================================================================
# WRITE FINDINGS TO LOG
# ==============================================================================

if ($Findings.Count -gt 0) {
    $Findings | ForEach-Object {
        ($_ | ConvertTo-Json -Compress) | Out-File -FilePath $LogFile -Append -Encoding UTF8
    }
    Write-Status "$($Findings.Count) finding(s) written to $LogFile" "WARN"
} else {
    $clean = [PSCustomObject]@{
        run_id    = $RunID
        timestamp = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss")
        hostname  = $Hostname
        area      = "Summary"
        severity  = "INFO"
        description = "No changes detected"
        finding_count = 0
        source    = "Watch-SystemChanges"
    }
    ($clean | ConvertTo-Json -Compress) | Out-File -FilePath $LogFile -Append -Encoding UTF8
    Write-Status "No changes detected." "OK"
}

# ==============================================================================
# UPDATE STATE
# ==============================================================================

$wrapper = @{
    captured_at = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss")
    hostname    = $Hostname
    state       = $current
}
Save-State $wrapper

# ==============================================================================
# SUMMARY
# ==============================================================================

$elapsed = [math]::Round(((Get-Date) - $RunStart).TotalSeconds, 1)
Write-Status "=== Run complete | $($Findings.Count) finding(s) | ${elapsed}s ===" "STEP"

$bySeverity = $Findings | Group-Object Severity
$bySeverity | ForEach-Object {
    $level = if ($_.Name -in "HIGH","CRITICAL") { "CRIT" } elseif ($_.Name -eq "MEDIUM") { "WARN" } else { "OK" }
    Write-Status "  $($_.Name): $($_.Count)" $level
}
