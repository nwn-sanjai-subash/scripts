
import boto3
import csv
import json
import re
import sys
import time
from datetime import datetime, timezone

# ============================================================
# CONFIGURATION
# ============================================================

session = boto3.Session()
REGION = session.region_name

if not REGION:
    print("ERROR: AWS region is not configured.")
    sys.exit(1)

ec2 = session.client("ec2")
ssm = session.client("ssm")
sts = session.client("sts")

ACCOUNT_ID = sts.get_caller_identity()["Account"]

RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S")

SUMMARY_FILE = f"windows_cve_2026_142748_summary_{RUN_ID}.csv"
DETAIL_FILE = f"windows_cve_2026_142748_detailed_{RUN_ID}.csv"

STATE_TIMEOUT = 900
SSM_TIMEOUT = 900
POLL_INTERVAL = 10

# ============================================================
# FIXED VERSION THRESHOLDS
#
# Versions below the applicable threshold are classified
# as Affected.
#
# These are version checks only.
# No KB, hotfix or patch installation checks are performed.
# ============================================================

NET35_FIXED = {
    "2016": "2.0.50727.8990",
    "2019": "2.0.50727.9077",
    "2022": "2.0.50727.9192",
    "2025": "2.0.50727.9192"
}

NET4_FIXED = {
    "2016": {
        "legacy": "4.7.4152.0",
        "4.8": "4.8.4813.0"
    },
    "2019": {
        "legacy": "4.7.4152.0",
        "4.8": "4.8.4813.0"
    },
    "2022": {
        "4.8": "4.8.4813.0",
        "4.8.1": "4.8.9366.0"
    },
    "2025": {
        "4.8.1": "4.8.9366.0"
    }
}

# ============================================================
# POWERSHELL AUDIT
#
# Read-only inventory:
# - Windows OS
# - .NET Framework 3.5 and 4.x
# - Actual runtime DLL versions
# - IIS and ASP.NET features
# - IIS service and application pools
#
# No KB or patch inventory is collected.
# ============================================================

POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

function Get-FeatureState {
    param([string]$FeatureName)

    try {
        $feature = Get-WindowsFeature -Name $FeatureName `
            -ErrorAction SilentlyContinue

        if ($null -eq $feature) {
            return "Unknown"
        }

        if ($feature.InstallState -eq "Installed") {
            return "Installed"
        }

        return "NotInstalled"
    }
    catch {
        return "Unknown"
    }
}

function Get-FileInventory {
    param([string[]]$Paths)

    $items = @()

    foreach ($path in $Paths) {
        if (Test-Path $path) {
            $file = Get-Item $path

            $items += [PSCustomObject]@{
                Path = $path
                ProductVersion = $file.VersionInfo.ProductVersion
                FileVersion = $file.VersionInfo.FileVersion
            }
        }
    }

    return @($items)
}

# ------------------------------------------------------------
# Operating system
# ------------------------------------------------------------

$os = Get-CimInstance Win32_OperatingSystem

# ------------------------------------------------------------
# .NET Framework 3.5 registry
# ------------------------------------------------------------

$net35Path = "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5"

$net35 = Get-ItemProperty `
    -Path $net35Path `
    -ErrorAction SilentlyContinue

$net35Installed = $false
$net35Version = "NotInstalled"

if ($null -ne $net35 -and $net35.Install -eq 1) {
    $net35Installed = $true
    $net35Version = [string]$net35.Version
}

# .NET 3.5 actual runtime files
$net35Paths = @(
    "$env:windir\Microsoft.NET\Framework\v2.0.50727\mscorlib.dll",
    "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll",
    "$env:windir\Microsoft.NET\Framework64\v2.0.50727\mscorlib.dll",
    "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
)

$net35Dlls = Get-FileInventory -Paths $net35Paths

# ------------------------------------------------------------
# .NET Framework 4.x registry
# ------------------------------------------------------------

$net4Path = "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"

$net4 = Get-ItemProperty `
    -Path $net4Path `
    -ErrorAction SilentlyContinue

$net4Installed = $false
$net4Version = "NotInstalled"
$net4Release = 0

if ($null -ne $net4 -and $net4.Install -eq 1) {
    $net4Installed = $true
    $net4Version = [string]$net4.Version
    $net4Release = [int]$net4.Release
}

# .NET 4.x actual runtime files
$net4Paths = @(
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\mscorlib.dll",
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll",
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
)

$net4Dlls = Get-FileInventory -Paths $net4Paths

# ------------------------------------------------------------
# IIS / ASP.NET Windows features
# ------------------------------------------------------------

$webServer = Get-FeatureState "Web-Server"
$webAspNet45 = Get-FeatureState "Web-Asp-Net45"
$webAspNet = Get-FeatureState "Web-Asp-Net"

# IIS service
$iisService = Get-Service `
    -Name W3SVC `
    -ErrorAction SilentlyContinue

if ($null -ne $iisService) {
    $iisServiceStatus = [string]$iisService.Status
}
else {
    $iisServiceStatus = "NotFound"
}

# IIS application pools
$appPoolNames = @()
$appPoolDetails = @()

$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"

if (Test-Path $appcmd) {
    try {
        $appPoolNames = @(
            & $appcmd list apppool /text:name 2>$null |
            Where-Object { $_ }
        )

        $appPoolDetails = @(
            & $appcmd list apppool /text:managedRuntimeVersion 2>$null |
            Where-Object { $_ }
        )
    }
    catch {}
}

# ------------------------------------------------------------
# JSON result
# ------------------------------------------------------------

$result = [PSCustomObject]@{
    ComputerName = $env:COMPUTERNAME

    OSName = $os.Caption
    OSVersion = $os.Version
    OSBuild = $os.BuildNumber
    Architecture = $os.OSArchitecture

    DotNet35Installed = $net35Installed
    DotNet35Version = $net35Version
    DotNet35DLLs = @($net35Dlls)

    DotNet4Installed = $net4Installed
    DotNet4Version = $net4Version
    DotNet4Release = $net4Release
    DotNet4DLLs = @($net4Dlls)

    WebServer = $webServer
    WebAspNet45 = $webAspNet45
    WebAspNet = $webAspNet

    IISServiceStatus = $iisServiceStatus
    IISApplicationPools = @($appPoolNames)
    IISApplicationPoolRuntimeVersions = @($appPoolDetails)

    AuditTime = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
}

ConvertTo-Json -InputObject $result -Compress -Depth 7
'''

# ============================================================
# CSV COLUMNS
# ============================================================

SUMMARY_FIELDS = [
    "InstanceName",
    "InstanceId",
    "ComputerName",
    "OperatingSystem",
    "InstanceState",
    "DotNet35",
    "DotNet4",
    "IISStatus",
    "ASP.NETStatus",
    "CVEAssessment",
    "AssessmentDetails",
    "AuditStatus",
    "AuditTime"
]

DETAIL_FIELDS = [
    "AccountId",
    "Region",
    "InstanceName",
    "InstanceId",
    "OriginalState",
    "FinalState",
    "SSMStatus",
    "SSMCommandId",
    "AuditStatus",
    "AuditError",
    "ComputerName",
    "OSName",
    "OSVersion",
    "OSBuild",
    "Architecture",
    "DotNet35Installed",
    "DotNet35RegistryVersion",
    "DotNet35DLLVersions",
    "DotNet4Installed",
    "DotNet4Version",
    "DotNet4Release",
    "DotNet4DLLVersions",
    "IISInstalled",
    "ASPNET45Installed",
    "ASPNETInstalled",
    "IISServiceStatus",
    "IISApplicationPools",
    "IISApplicationPoolRuntimeVersions",
    "CVEAssessment",
    "AssessmentDetails",
    "AuditTime"
]

# ============================================================
# CSV HELPERS
# ============================================================

def initialize_reports():
    for filename, fields in [
        (SUMMARY_FILE, SUMMARY_FIELDS),
        (DETAIL_FILE, DETAIL_FIELDS)
    ]:
        with open(filename, "w", newline="", encoding="utf-8-sig") as f:
            csv.DictWriter(f, fieldnames=fields).writeheader()


def save_row(filename, fields, row):
    with open(filename, "a", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=fields,
            extrasaction="ignore"
        )
        writer.writerow(row)


# ============================================================
# VERSION HELPERS
# ============================================================

def parse_version(value):
    if not value:
        return None

    match = re.search(r"\d+(?:\.\d+){1,3}", str(value))

    if not match:
        return None

    try:
        parts = tuple(int(x) for x in match.group(0).split("."))
        return parts + (0,) * (4 - len(parts))
    except ValueError:
        return None


def get_file_version(item):
    return (
        item.get("ProductVersion")
        or item.get("FileVersion")
        or ""
    )


def compare_file_versions(files, fixed_version, component):
    """
    Returns:
      Affected
      Not Affected
      Unable to Determine

    Any detected runtime DLL below the fixed build means
    the component is classified as Affected.
    """

    if not files:
        return (
            "Unable to Determine",
            f"{component}: runtime DLLs were not found"
        )

    detected = []
    incomplete = []

    for item in files:
        version = get_file_version(item)

        if not version:
            incomplete.append(item.get("Path", "Unknown path"))
            continue

        installed = parse_version(version)
        fixed = parse_version(fixed_version)

        if installed is None or fixed is None:
            incomplete.append(item.get("Path", "Unknown path"))
            continue

        detected.append({
            "path": item.get("Path", ""),
            "version": version,
            "affected": installed < fixed
        })

    # Any vulnerable DLL is sufficient to flag the component.
    affected_files = [
        item for item in detected if item["affected"]
    ]

    if affected_files:
        evidence = "; ".join(
            f"{item['path']} = {item['version']}"
            for item in affected_files
        )

        return (
            "Affected",
            f"{component}: below fixed build {fixed_version}. {evidence}"
        )

    if incomplete:
        return (
            "Unable to Determine",
            f"{component}: incomplete DLL version information"
        )

    if not detected:
        return (
            "Unable to Determine",
            f"{component}: no usable runtime version information"
        )

    evidence = "; ".join(
        f"{item['path']} = {item['version']}"
        for item in detected
    )

    return (
        "Not Affected",
        f"{component}: detected version meets fixed build {fixed_version}. {evidence}"
    )


def get_os_year(os_name):
    match = re.search(
        r"Windows Server\s+(2016|2019|2022|2025)",
        os_name or "",
        re.IGNORECASE
    )

    return match.group(1) if match else None


def get_net4_family(release):
    release = int(release or 0)

    if release >= 533320:
        return "4.8.1"

    if release >= 528040:
        return "4.8"

    if release >= 461808:
        return "legacy"

    if release >= 394802:
        return "legacy"

    return "Unknown"


# ============================================================
# .NET VERSION ASSESSMENT
# ============================================================

def assess_cve(data):

    os_name = data.get("OSName", "")
    os_year = get_os_year(os_name)

    net35_installed = data.get("DotNet35Installed") is True
    net4_installed = data.get("DotNet4Installed") is True

    net35_files = data.get("DotNet35DLLs", [])
    net4_files = data.get("DotNet4DLLs", [])

    net4_release = int(data.get("DotNet4Release") or 0)
    net4_family = get_net4_family(net4_release)

    if not os_year:
        return (
            "Unable to Determine",
            "No validated version criteria for this Windows Server version"
        )

    if not net35_installed and not net4_installed:
        return (
            "Not Affected",
            "The assessed .NET Framework 3.5 and 4.x components were not detected"
        )

    checks = []

    # --------------------------------------------------------
    # .NET Framework 3.5
    # --------------------------------------------------------

    if net35_installed:

        fixed_net35 = NET35_FIXED.get(os_year)

        if fixed_net35:
            result = compare_file_versions(
                net35_files,
                fixed_net35,
                ".NET Framework 3.5"
            )
        else:
            result = (
                "Unable to Determine",
                ".NET Framework 3.5: no validated fixed-build threshold"
            )

        checks.append(result)

    # --------------------------------------------------------
    # .NET Framework 4.x
    # --------------------------------------------------------

    if net4_installed:

        fixed_net4 = (
            NET4_FIXED
            .get(os_year, {})
            .get(net4_family)
        )

        if fixed_net4:
            result = compare_file_versions(
                net4_files,
                fixed_net4,
                f".NET Framework {net4_family}"
            )
        else:
            result = (
                "Unable to Determine",
                f".NET Framework {net4_family}: no validated fixed-build threshold for this OS"
            )

        checks.append(result)

    statuses = [item[0] for item in checks]
    details = " | ".join(item[1] for item in checks)

    if "Affected" in statuses:
        return "Affected", details

    if "Unable to Determine" in statuses:
        return "Unable to Determine", details

    return "Not Affected", details


# ============================================================
# IIS / ASP.NET ASSESSMENT
# ============================================================

def get_iis_status(data):

    web_server = data.get("WebServer", "Unknown")
    aspnet45 = data.get("WebAspNet45", "Unknown")
    aspnet = data.get("WebAspNet", "Unknown")

    if web_server == "Installed" and (
        aspnet45 == "Installed" or aspnet == "Installed"
    ):
        return "IIS and ASP.NET detected"

    if web_server == "Installed":
        return "IIS detected; ASP.NET feature not detected"

    if web_server == "NotInstalled":
        return "IIS not detected"

    return "Unable to Determine"


# ============================================================
# EC2 DISCOVERY
# ============================================================

def discover_stopped_windows_instances():

    instances = []

    paginator = ec2.get_paginator("describe_instances")

    for page in paginator.paginate(
        Filters=[
            {"Name": "platform", "Values": ["windows"]},
            {"Name": "instance-state-name", "Values": ["stopped"]}
        ]
    ):

        for reservation in page["Reservations"]:

            for instance in reservation["Instances"]:

                name = next(
                    (
                        tag["Value"]
                        for tag in instance.get("Tags", [])
                        if tag["Key"] == "Name"
                    ),
                    "Unnamed"
                )

                instances.append({
                    "InstanceId": instance["InstanceId"],
                    "InstanceName": name
                })

    return sorted(
        instances,
        key=lambda x: x["InstanceName"].lower()
    )


def get_instance_state(instance_id):

    response = ec2.describe_instances(
        InstanceIds=[instance_id]
    )

    for reservation in response["Reservations"]:
        for instance in reservation["Instances"]:
            return instance["State"]["Name"]

    raise RuntimeError(f"Instance not found: {instance_id}")


def wait_for_state(instance_id, target_states):

    start = time.time()

    while time.time() - start < STATE_TIMEOUT:

        state = get_instance_state(instance_id)

        if state in target_states:
            return state

        if state in ["terminated", "shutting-down"]:
            raise RuntimeError(
                f"Unexpected EC2 state: {state}"
            )

        time.sleep(POLL_INTERVAL)

    raise TimeoutError(
        f"Timed out waiting for {instance_id}. "
        f"Expected state: {target_states}"
    )


# ============================================================
# START / STOP WORKFLOW
# ============================================================

def start_instance(instance_id):

    # Recheck immediately before starting.
    state = get_instance_state(instance_id)

    if state != "stopped":
        raise RuntimeError(
            f"Instance is no longer stopped: {state}"
        )

    ec2.start_instances(
        InstanceIds=[instance_id]
    )

    return wait_for_state(
        instance_id,
        {"running"}
    )


def restore_stopped_state(instance_id):

    state = get_instance_state(instance_id)

    if state == "stopped":
        return "stopped"

    if state == "stopping":
        return wait_for_state(
            instance_id,
            {"stopping", "stopped"}
        )

    if state == "pending":
        wait_for_state(
            instance_id,
            {"running"}
        )

        state = get_instance_state(instance_id)

    if state == "running":

        print("  Stopping the instance started by this script...")

        ec2.stop_instances(
            InstanceIds=[instance_id]
        )

        return wait_for_state(
            instance_id,
            {"stopping", "stopped"}
        )

    raise RuntimeError(
        f"Cannot safely restore instance. Current state: {state}"
    )


# ============================================================
# SSM HELPERS
# ============================================================

def get_ssm_status(instance_id):

    response = ssm.describe_instance_information(
        Filters=[
            {
                "Key": "InstanceIds",
                "Values": [instance_id]
            }
        ]
    )

    items = response.get("InstanceInformationList", [])

    if not items:
        return "NotRegistered"

    return items[0].get("PingStatus", "Unknown")


def wait_for_ssm_online(instance_id):

    start = time.time()

    while time.time() - start < SSM_TIMEOUT:

        status = get_ssm_status(instance_id)

        if status == "Online":
            return status

        time.sleep(POLL_INTERVAL)

    raise TimeoutError(
        f"SSM did not become Online for {instance_id}"
    )


def execute_audit(instance_id):

    response = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName="AWS-RunPowerShellScript",
        Parameters={
            "commands": [POWERSHELL_SCRIPT]
        },
        TimeoutSeconds=600,
        Comment="Read-only CVE-2026-142748 .NET and IIS inventory"
    )

    command_id = response["Command"]["CommandId"]
    start = time.time()

    while time.time() - start < SSM_TIMEOUT:

        try:
            invocation = ssm.get_command_invocation(
                CommandId=command_id,
                InstanceId=instance_id
            )

            status = invocation["Status"]

            if status == "Success":

                output = invocation.get(
                    "StandardOutputContent",
                    ""
                ).strip()

                if not output:
                    raise RuntimeError(
                        "SSM returned empty PowerShell output"
                    )

                return command_id, json.loads(output)

            if status in [
                "Failed",
                "Cancelled",
                "TimedOut",
                "Undeliverable",
                "Terminated"
            ]:

                raise RuntimeError(
                    f"SSM status: {status}. "
                    + invocation.get("StandardErrorContent", "")
                )

        except Exception as error:

            if "InvocationDoesNotExist" not in str(error):
                raise

        time.sleep(POLL_INTERVAL)

    raise TimeoutError(
        "SSM audit command timed out"
    )


# ============================================================
# REPORT HELPERS
# ============================================================

def format_dlls(files):

    return "; ".join(
        (
            f"{item.get('Path', '')} = "
            f"{item.get('ProductVersion') or item.get('FileVersion', 'Unknown')}"
        )
        for item in files
    )


def base_detail_row(instance):

    return {
        "AccountId": ACCOUNT_ID,
        "Region": REGION,
        "InstanceName": instance["InstanceName"],
        "InstanceId": instance["InstanceId"],
        "OriginalState": "stopped",
        "FinalState": "",
        "SSMStatus": "",
        "SSMCommandId": "",
        "AuditStatus": "",
        "AuditError": "",
        "ComputerName": "",
        "OSName": "",
        "OSVersion": "",
        "OSBuild": "",
        "Architecture": "",
        "DotNet35Installed": "",
        "DotNet35RegistryVersion": "",
        "DotNet35DLLVersions": "",
        "DotNet4Installed": "",
        "DotNet4Version": "",
        "DotNet4Release": "",
        "DotNet4DLLVersions": "",
        "IISInstalled": "",
        "ASPNET45Installed": "",
        "ASPNETInstalled": "",
        "IISServiceStatus": "",
        "IISApplicationPools": "",
        "IISApplicationPoolRuntimeVersions": "",
        "CVEAssessment": "",
        "AssessmentDetails": "",
        "AuditTime": datetime.now(timezone.utc).isoformat()
    }


def build_summary(row):

    return {
        "InstanceName": row["InstanceName"],
        "InstanceId": row["InstanceId"],
        "ComputerName": row.get("ComputerName", ""),
        "OperatingSystem": row.get("OSName", ""),
        "InstanceState": row.get("FinalState", ""),
        "DotNet35": (
            "Installed"
            if str(row.get("DotNet35Installed")).lower() == "true"
            else "Not installed"
        ),
        "DotNet4": row.get("DotNet4Version", ""),
        "IISStatus": row.get("IISStatus", ""),
        "ASP.NETStatus": row.get("ASP.NETStatus", ""),
        "CVEAssessment": row.get("CVEAssessment", ""),
        "AssessmentDetails": row.get("AssessmentDetails", ""),
        "AuditStatus": row.get("AuditStatus", ""),
        "AuditTime": row.get("AuditTime", "")
    }


# ============================================================
# PROCESS ONE INSTANCE
# ============================================================

def process_instance(instance):

    instance_id = instance["InstanceId"]
    row = base_detail_row(instance)

    start_requested = False
    stop_error = None

    print(
        f"\nProcessing {instance['InstanceName']} "
        f"({instance_id})"
    )

    try:

        # Confirm the instance is still stopped.
        current_state = get_instance_state(instance_id)

        if current_state != "stopped":
            raise RuntimeError(
                f"Instance state changed before start: {current_state}"
            )

        # Set before the API call so cleanup checks actual EC2 state
        # even if the start request response is interrupted.
        start_requested = True

        print("  Starting instance...")
        start_instance(instance_id)

        print("  EC2 state: running")

        print("  Waiting for SSM Online...")
        row["SSMStatus"] = wait_for_ssm_online(instance_id)

        print("  SSM Online. Running Windows audit...")

        command_id, data = execute_audit(instance_id)

        row["SSMCommandId"] = command_id

        # Windows details
        row["ComputerName"] = data.get("ComputerName", "")
        row["OSName"] = data.get("OSName", "")
        row["OSVersion"] = data.get("OSVersion", "")
        row["OSBuild"] = data.get("OSBuild", "")
        row["Architecture"] = data.get("Architecture", "")

        # .NET 3.5
        row["DotNet35Installed"] = data.get(
            "DotNet35Installed", ""
        )
        row["DotNet35RegistryVersion"] = data.get(
            "DotNet35Version", ""
        )
        row["DotNet35DLLVersions"] = format_dlls(
            data.get("DotNet35DLLs", [])
        )

        # .NET 4.x
        row["DotNet4Installed"] = data.get(
            "DotNet4Installed", ""
        )
        row["DotNet4Version"] = data.get(
            "DotNet4Version", ""
        )
        row["DotNet4Release"] = data.get(
            "DotNet4Release", ""
        )
        row["DotNet4DLLVersions"] = format_dlls(
            data.get("DotNet4DLLs", [])
        )

        # IIS / ASP.NET
        row["IISInstalled"] = data.get("WebServer", "")
        row["ASPNET45Installed"] = data.get("WebAspNet45", "")
        row["ASPNETInstalled"] = data.get("WebAspNet", "")

        row["IISServiceStatus"] = data.get(
            "IISServiceStatus", ""
        )

        row["IISApplicationPools"] = "; ".join(
            data.get("IISApplicationPools", [])
        )

        row["IISApplicationPoolRuntimeVersions"] = "; ".join(
            data.get("IISApplicationPoolRuntimeVersions", [])
        )

        row["IISStatus"] = get_iis_status(data)

        # Version-based CVE assessment
        assessment, details = assess_cve(data)

        row["CVEAssessment"] = assessment
        row["AssessmentDetails"] = details

        row["AuditStatus"] = "Success"
        row["AuditTime"] = data.get("AuditTime", "")

        print(f"  Computer: {row['ComputerName']}")
        print(f"  OS: {row['OSName']}")
        print(f"  .NET 3.5: {row['DotNet35RegistryVersion']}")
        print(f"  .NET 4.x: {row['DotNet4Version']}")
        print(f"  IIS: {row['IISStatus']}")
        print(f"  CVE assessment: {assessment}")

    except Exception as error:

        row["AuditStatus"] = "Failed"
        row["AuditError"] = str(error)
        row["CVEAssessment"] = "Unable to Determine"
        row["AssessmentDetails"] = str(error)

        print(f"  AUDIT ERROR: {error}")

    finally:

        # Restore only the instance for which this script requested
        # a start. Never stop an instance that it did not start.
        if start_requested:

            try:

                print("  Restoring original stopped state...")

                row["FinalState"] = restore_stopped_state(
                    instance_id
                )

                print(
                    f"  EC2 state confirmed: {row['FinalState']}"
                )

            except Exception as error:

                stop_error = str(error)

                try:
                    row["FinalState"] = get_instance_state(
                        instance_id
                    )
                except Exception:
                    row["FinalState"] = "Unknown"

                row["AuditError"] = (
                    (row.get("AuditError", "") + " | ")
                    if row.get("AuditError")
                    else ""
                ) + "STOP/RESTORE ERROR: " + stop_error

                print(f"  CRITICAL: {stop_error}")

        else:

            try:
                row["FinalState"] = get_instance_state(instance_id)
            except Exception:
                row["FinalState"] = "Unknown"

    # Save reports after the restore attempt.
    summary_row = build_summary(row)

    save_row(DETAIL_FILE, DETAIL_FIELDS, row)
    save_row(SUMMARY_FILE, SUMMARY_FIELDS, summary_row)

    # Do not proceed if the previous instance's state is uncertain.
    if stop_error:
        raise RuntimeError(
            "Could not confirm the previous instance entered "
            "stopping/stopped. Aborting remaining instances."
        )


# ============================================================
# PER-INSTANCE APPROVAL
# ============================================================

def request_approval(instance):

    while True:

        answer = input(
            f"\nProcess {instance['InstanceName']} "
            f"({instance['InstanceId']})? [Y/N/Q]: "
        ).strip().lower()

        if answer in ["y", "yes"]:
            return "yes"

        if answer in ["n", "no"]:
            return "no"

        if answer in ["q", "quit"]:
            return "quit"

        print("Please enter Y, N, or Q.")


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 72)
    print("CVE-2026-142748 WINDOWS EC2 AUDIT")
    print("=" * 72)

    print(f"Account: {ACCOUNT_ID}")
    print(f"Region : {REGION}")

    print("\nAssessment checks:")
    print("  - .NET Framework 3.5 runtime versions")
    print("  - .NET Framework 4.x runtime versions")
    print("  - IIS Web Server role")
    print("  - ASP.NET 3.5 / 4.x features")
    print("  - IIS service and application pools")

    print("\nNo KB, hotfix or patch-installation checks are performed.")
    print("No Windows configuration or software changes are performed.")

    print("\nEC2 workflow:")
    print("  - Individual approval for each instance")
    print("  - Start one instance at a time")
    print("  - Wait for running and SSM Online")
    print("  - Execute the read-only audit")
    print("  - Stop the same instance")
    print("  - Wait for stopping/stopped before next approval")

    instances = discover_stopped_windows_instances()

    if not instances:
        print("\nNo stopped Windows EC2 instances found.")
        return

    print(
        f"\nStopped Windows instances discovered: {len(instances)}"
    )

    for index, instance in enumerate(instances, start=1):

        print(
            f"{index:02d}. "
            f"{instance['InstanceName']:<38} "
            f"{instance['InstanceId']}"
        )

    initialize_reports()

    processed = 0
    skipped = 0

    for instance in instances:

        approval = request_approval(instance)

        if approval == "quit":
            print("\nExit requested.")
            break

        if approval == "no":
            print("Skipped.")
            skipped += 1
            continue

        try:

            process_instance(instance)
            processed += 1

        except Exception as error:

            print(f"\nABORTING: {error}")
            print("No additional instances will be started.")
            break

    print("\n" + "=" * 72)
    print("AUDIT SESSION COMPLETED")
    print("=" * 72)

    print(f"Processed instances: {processed}")
    print(f"Skipped instances  : {skipped}")

    print(f"\nSummary report : {SUMMARY_FILE}")
    print(f"Detailed report: {DETAIL_FILE}")

    print("\nReview the CVEAssessment and IISStatus columns.")
    print("Unable to Determine must not be treated as Not Affected.")


if __name__ == "__main__":
    main()
