
import boto3
import csv
import json
import time
import sys
from datetime import datetime, timezone
from botocore.exceptions import ClientError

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

# Windows Server 2022 December 8, 2026 security updates
KB_NET48 = "KB5137287"
KB_NET481 = "KB5137284"

# ============================================================
# READ-ONLY WINDOWS POWERSHELL AUDIT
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

# Operating system
$os = Get-CimInstance Win32_OperatingSystem

# .NET Framework 3.5
$net35Path = "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5"
$net35 = Get-ItemProperty -Path $net35Path -ErrorAction SilentlyContinue

$net35Installed = $false
$net35Version = "NotInstalled"

if ($null -ne $net35 -and $net35.Install -eq 1) {
    $net35Installed = $true
    $net35Version = [string]$net35.Version
}

# .NET Framework 4.x
$net4Path = "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"
$net4 = Get-ItemProperty -Path $net4Path -ErrorAction SilentlyContinue

$net4Installed = $false
$net4Version = "NotInstalled"
$net4Release = 0

if ($null -ne $net4 -and $net4.Install -eq 1) {
    $net4Installed = $true
    $net4Version = [string]$net4.Version
    $net4Release = [int]$net4.Release
}

# IIS / ASP.NET features
$webServer = Get-FeatureState "Web-Server"
$webAspNet45 = Get-FeatureState "Web-Asp-Net45"
$webAspNet = Get-FeatureState "Web-Asp-Net"

# IIS service
$iisService = Get-Service -Name W3SVC -ErrorAction SilentlyContinue

if ($null -ne $iisService) {
    $iisServiceStatus = [string]$iisService.Status
}
else {
    $iisServiceStatus = "NotFound"
}

# IIS application pools
$appPoolNames = @()
$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"

if (Test-Path $appcmd) {
    try {
        $appPoolNames = @(
            & $appcmd list apppool /text:name 2>$null |
            Where-Object { $_ }
        )
    }
    catch {}
}

# System.Web.dll versions
$dllPaths = @(
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
)

$dllVersions = @()

foreach ($path in $dllPaths) {
    if (Test-Path $path) {
        $file = Get-Item $path

        $dllVersions += (
            $path + "=" + $file.VersionInfo.ProductVersion
        )
    }
}

# Installed Windows hotfixes
$hotfixes = @()

try {
    $hotfixes = @(
        Get-HotFix -ErrorAction Stop |
        ForEach-Object {
            [PSCustomObject]@{
                KB = $_.HotFixID
                InstalledOn = if ($_.InstalledOn) {
                    $_.InstalledOn.ToString("yyyy-MM-dd")
                }
                else {
                    "Unknown"
                }
            }
        }
    )
}
catch {}

# Check servicing packages for the applicable .NET update.
# Get-WindowsPackage is an inventory operation; it does not install
# or remove packages.

$servicingPackages = @()
$packageCheckAvailable = $false

try {
    $allPackages = Get-WindowsPackage -Online -ErrorAction Stop
    $packageCheckAvailable = $true

    $servicingPackages = @(
        $allPackages |
        Where-Object {
            $_.PackageState -eq "Installed" -and
            $_.PackageName -match "KB5137287|KB5137284"
        } |
        ForEach-Object {
            [PSCustomObject]@{
                PackageName = $_.PackageName
                PackageState = [string]$_.PackageState
            }
        }
    )
}
catch {}

# Pending reboot indicators
$rebootPending = $false

$rebootPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
)

foreach ($path in $rebootPaths) {
    if (Test-Path $path) {
        $rebootPending = $true
    }
}

try {
    $sessionManager = Get-ItemProperty `
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" `
        -Name PendingFileRenameOperations `
        -ErrorAction SilentlyContinue

    if ($null -ne $sessionManager.PendingFileRenameOperations) {
        $rebootPending = $true
    }
}
catch {}

$result = [PSCustomObject]@{
    ComputerName = $env:COMPUTERNAME

    OSName = $os.Caption
    OSVersion = $os.Version
    OSBuild = $os.BuildNumber
    Architecture = $os.OSArchitecture

    DotNet35Installed = $net35Installed
    DotNet35Version = $net35Version

    DotNet4Installed = $net4Installed
    DotNet4Version = $net4Version
    DotNet4Release = $net4Release

    WebServer = $webServer
    WebAspNet45 = $webAspNet45
    WebAspNet = $webAspNet

    IISServiceStatus = $iisServiceStatus
    IISApplicationPools = @($appPoolNames)

    SystemWebDLLVersions = @($dllVersions)

    InstalledUpdates = @($hotfixes)
    ServicingPackages = @($servicingPackages)
    PackageCheckAvailable = $packageCheckAvailable

    RebootPending = $rebootPending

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
    "DotNetVersion",
    "RequiredSecurityUpdate",
    "SecurityUpdateStatus",
    "IIS_ASPNET",
    "RebootPending",
    "CVEAssessment",
    "AuditStatus",
    "AuditTime",
    "Notes"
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
    "DotNet35Version",
    "DotNet4Installed",
    "DotNet4Version",
    "DotNet4Release",
    "RequiredSecurityUpdate",
    "SecurityUpdateStatus",
    "HotfixEvidence",
    "ServicingPackageEvidence",
    "PackageCheckAvailable",
    "IISInstalled",
    "ASPNET45Installed",
    "ASPNETInstalled",
    "IISServiceStatus",
    "IISApplicationPools",
    "SystemWebDLLVersions",
    "InstalledUpdates",
    "RebootPending",
    "CVEAssessment",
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
# EC2 HELPERS
# ============================================================

def get_instance(instance_id):
    response = ec2.describe_instances(InstanceIds=[instance_id])

    for reservation in response["Reservations"]:
        for instance in reservation["Instances"]:
            return instance

    raise RuntimeError(f"Instance {instance_id} was not found")


def get_instance_state(instance_id):
    return get_instance(instance_id)["State"]["Name"]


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
                    "InstanceName": name,
                    "OriginalState": "stopped"
                })

    return sorted(
        instances,
        key=lambda item: item["InstanceName"].lower()
    )


def wait_for_state(instance_id, target_states, timeout=STATE_TIMEOUT):
    start = time.time()

    while time.time() - start < timeout:
        state = get_instance_state(instance_id)

        if state in target_states:
            return state

        if state in ["terminated", "shutting-down"]:
            raise RuntimeError(
                f"Instance entered unexpected state: {state}"
            )

        time.sleep(POLL_INTERVAL)

    raise TimeoutError(
        f"Timed out waiting for {instance_id}. "
        f"Expected: {target_states}. "
        f"Current state: {get_instance_state(instance_id)}"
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


def wait_for_ssm_online(instance_id, timeout=SSM_TIMEOUT):
    start = time.time()

    while time.time() - start < timeout:
        status = get_ssm_status(instance_id)

        if status == "Online":
            return status

        time.sleep(POLL_INTERVAL)

    raise TimeoutError(
        f"SSM did not become Online for {instance_id}"
    )


# ============================================================
# START / STOP
# ============================================================

def start_instance(instance_id):
    # Recheck immediately before starting.
    state = get_instance_state(instance_id)

    if state != "stopped":
        raise RuntimeError(
            f"Instance is no longer stopped. Current state: {state}"
        )

    print("  Starting instance...")

    # The caller records the start request before this API call,
    # so cleanup can inspect the instance even if the API times out.
    ec2.start_instances(InstanceIds=[instance_id])

    return wait_for_state(instance_id, {"running"})


def restore_stopped_state(instance_id):
    state = get_instance_state(instance_id)

    if state == "stopped":
        print("  Instance is already stopped.")
        return "stopped"

    if state == "stopping":
        print("  Instance is stopping. Waiting for confirmation...")
        return wait_for_state(
            instance_id,
            {"stopping", "stopped"}
        )

    if state == "pending":
        print("  Instance is still pending. Waiting for running...")
        wait_for_state(instance_id, {"running"})
        state = get_instance_state(instance_id)

    if state == "running":
        print("  Stopping instance started by this script...")
        ec2.stop_instances(InstanceIds=[instance_id])

        return wait_for_state(
            instance_id,
            {"stopping", "stopped"}
        )

    raise RuntimeError(
        f"Cannot safely restore instance. Current state: {state}"
    )


# ============================================================
# CVE UPDATE ASSESSMENT
# ============================================================

def assess_cve(data):
    os_name = (data.get("OSName") or "").lower()

    net4_installed = data.get("DotNet4Installed") is True
    net35_installed = data.get("DotNet35Installed") is True
    release = int(data.get("DotNet4Release") or 0)

    if "windows server 2022" not in os_name:
        return (
            "Not mapped",
            "Unable to determine - OS update mapping not configured"
        )

    if not net4_installed:
        if net35_installed:
            return (
                "Unable to determine",
                "Needs Review - .NET 3.5 detected without .NET 4.x"
            )

        return (
            "Not Applicable",
            "No .NET Framework 3.5 or 4.x detected"
        )

    # .NET Framework release mapping for Windows Server 2022.
    if release >= 533320:
        required_kb = KB_NET481
        framework = ".NET Framework 4.8.1"

    elif release >= 528040:
        required_kb = KB_NET48
        framework = ".NET Framework 4.8"

    else:
        return (
            "Unable to determine",
            "Needs Review - .NET release not mapped"
        )

    installed_hotfixes = {
        str(item.get("HotFixID", item.get("KB", ""))).upper()
        for item in data.get("InstalledUpdates", [])
    }

    installed_packages = {
        str(item.get("PackageName", "")).upper()
        for item in data.get("ServicingPackages", [])
    }

    hotfix_match = required_kb.upper() in installed_hotfixes

    package_match = any(
        required_kb.upper() in package
        for package in installed_packages
    )

    if hotfix_match or package_match:
        evidence = []

        if hotfix_match:
            evidence.append("Hotfix inventory")

        if package_match:
            evidence.append("Installed servicing package")

        if data.get("RebootPending"):
            return (
                required_kb,
                "Update detected - reboot pending (" +
                ", ".join(evidence) + ")"
            )

        return (
            required_kb,
            "Patched - update detected (" +
            ", ".join(evidence) + ")"
        )

    if not data.get("PackageCheckAvailable"):
        return (
            required_kb,
            "Needs Review - update not detected; servicing package check unavailable"
        )

    return (
        required_kb,
        "Update not detected - potentially vulnerable (" + framework + ")"
    )


# ============================================================
# IIS / ASP.NET DESCRIPTION
# ============================================================

def get_iis_assessment(data):
    web_server = data.get("WebServer", "Unknown")
    aspnet45 = data.get("WebAspNet45", "Unknown")
    aspnet = data.get("WebAspNet", "Unknown")

    if web_server == "Installed" and (
        aspnet45 == "Installed" or aspnet == "Installed"
    ):
        return "IIS and ASP.NET features detected"

    if web_server == "Installed":
        return "IIS detected; ASP.NET feature not detected"

    if web_server == "NotInstalled":
        return "IIS feature not detected"

    return "Unable to determine"


# ============================================================
# SSM AUDIT COMMAND
# ============================================================

def execute_audit(instance_id):
    response = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName="AWS-RunPowerShellScript",
        Parameters={
            "commands": [POWERSHELL_SCRIPT]
        },
        TimeoutSeconds=600,
        Comment="Read-only CVE-2026-142748 Windows inventory audit"
    )

    command_id = response["Command"]["CommandId"]
    start = time.time()

    while time.time() - start < SSM_TIMEOUT:
        try:
            result = ssm.get_command_invocation(
                CommandId=command_id,
                InstanceId=instance_id
            )

            status = result["Status"]

            if status == "Success":
                output = result.get(
                    "StandardOutputContent", ""
                ).strip()

                if not output:
                    raise RuntimeError("SSM returned empty output")

                return command_id, json.loads(output)

            if status in [
                "Failed",
                "Cancelled",
                "TimedOut",
                "Undeliverable",
                "Terminated"
            ]:
                raise RuntimeError(
                    f"SSM status: {status}. " +
                    result.get("StandardErrorContent", "")
                )

        except ClientError as error:
            if error.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise

        time.sleep(POLL_INTERVAL)

    raise TimeoutError("SSM audit command timed out")


# ============================================================
# REPORT ROW BUILDERS
# ============================================================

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
        "DotNet35Version": "",
        "DotNet4Installed": "",
        "DotNet4Version": "",
        "DotNet4Release": "",
        "RequiredSecurityUpdate": "",
        "SecurityUpdateStatus": "",
        "HotfixEvidence": "",
        "ServicingPackageEvidence": "",
        "PackageCheckAvailable": "",
        "IISInstalled": "",
        "ASPNET45Installed": "",
        "ASPNETInstalled": "",
        "IISServiceStatus": "",
        "IISApplicationPools": "",
        "SystemWebDLLVersions": "",
        "InstalledUpdates": "",
        "RebootPending": "",
        "CVEAssessment": "",
        "AuditTime": datetime.now(timezone.utc).isoformat()
    }


def build_summary(row, notes=""):
    net_version = row.get("DotNet4Version") or "Unknown"

    if row.get("DotNet35Installed") is True or (
        str(row.get("DotNet35Installed")).lower() == "true"
    ):
        net_version += " + .NET 3.5"

    return {
        "InstanceName": row["InstanceName"],
        "InstanceId": row["InstanceId"],
        "ComputerName": row.get("ComputerName", ""),
        "OperatingSystem": row.get("OSName", ""),
        "InstanceState": row.get("FinalState", ""),
        "DotNetVersion": net_version,
        "RequiredSecurityUpdate": row.get(
            "RequiredSecurityUpdate", ""
        ),
        "SecurityUpdateStatus": row.get(
            "SecurityUpdateStatus", ""
        ),
        "IIS_ASPNET": row.get("IIS_ASPNET", ""),
        "RebootPending": row.get("RebootPending", ""),
        "CVEAssessment": row.get("CVEAssessment", ""),
        "AuditStatus": row.get("AuditStatus", ""),
        "AuditTime": row.get("AuditTime", ""),
        "Notes": notes
    }


# ============================================================
# INSTANCE AUDIT AND RESTORE
# ============================================================

def process_instance(instance):

    instance_id = instance["InstanceId"]
    row = base_detail_row(instance)

    start_requested = False
    stop_error = None
    audit_error = None

    print(
        f"\nProcessing {instance['InstanceName']} "
        f"({instance_id})"
    )

    try:
        # Verify the instance is still stopped.
        current_state = get_instance_state(instance_id)

        if current_state != "stopped":
            raise RuntimeError(
                f"Instance state changed before processing: {current_state}"
            )

        # Mark before API call so cleanup inspects state even if
        # the start request returns an ambiguous network error.
        start_requested = True

        start_instance(instance_id)

        print("  EC2 state: running")

        # Wait for SSM Online.
        print("  Waiting for SSM Online...")
        row["SSMStatus"] = wait_for_ssm_online(instance_id)

        print("  SSM is Online. Running read-only Windows audit...")

        command_id, data = execute_audit(instance_id)
        row["SSMCommandId"] = command_id

        # Populate detailed results.
        row["ComputerName"] = data.get("ComputerName", "")
        row["OSName"] = data.get("OSName", "")
        row["OSVersion"] = data.get("OSVersion", "")
        row["OSBuild"] = data.get("OSBuild", "")
        row["Architecture"] = data.get("Architecture", "")

        row["DotNet35Installed"] = data.get("DotNet35Installed", "")
        row["DotNet35Version"] = data.get("DotNet35Version", "")

        row["DotNet4Installed"] = data.get("DotNet4Installed", "")
        row["DotNet4Version"] = data.get("DotNet4Version", "")
        row["DotNet4Release"] = data.get("DotNet4Release", "")

        row["WebServer"] = data.get("WebServer", "")
        row["WebAspNet45"] = data.get("WebAspNet45", "")
        row["WebAspNet"] = data.get("WebAspNet", "")

        row["IISInstalled"] = data.get("WebServer", "")
        row["ASPNET45Installed"] = data.get("WebAspNet45", "")
        row["ASPNETInstalled"] = data.get("WebAspNet", "")

        row["IISServiceStatus"] = data.get(
            "IISServiceStatus", ""
        )

        row["IISApplicationPools"] = "; ".join(
            data.get("IISApplicationPools", [])
        )

        row["SystemWebDLLVersions"] = "; ".join(
            data.get("SystemWebDLLVersions", [])
        )

        updates = data.get("InstalledUpdates", [])

        row["InstalledUpdates"] = "; ".join(
            f"{item.get('KB', '')}:{item.get('InstalledOn', '')}"
            for item in updates
        )

        row["HotfixEvidence"] = "; ".join(
            item.get("KB", "")
            for item in updates
            if item.get("KB", "").upper() in [
                KB_NET48.upper(),
                KB_NET481.upper()
            ]
        )

        packages = data.get("ServicingPackages", [])

        row["ServicingPackageEvidence"] = "; ".join(
            item.get("PackageName", "")
            for item in packages
        )

        row["PackageCheckAvailable"] = data.get(
            "PackageCheckAvailable", ""
        )

        row["RebootPending"] = data.get("RebootPending", "")
        row["AuditTime"] = data.get("AuditTime", "")

        required_kb, assessment = assess_cve(data)

        row["RequiredSecurityUpdate"] = required_kb
        row["SecurityUpdateStatus"] = assessment
        row["CVEAssessment"] = assessment

        row["IIS_ASPNET"] = get_iis_assessment(data)

        row["AuditStatus"] = "Success"

        print(f"  Computer: {row['ComputerName']}")
        print(f"  OS: {row['OSName']}")
        print(f"  .NET: {row['DotNet4Version']}")
        print(f"  Required update: {required_kb}")
        print(f"  Assessment: {assessment}")

    except Exception as error:
        audit_error = str(error)
        row["AuditStatus"] = "Failed"
        row["AuditError"] = audit_error
        row["CVEAssessment"] = "Unable to assess"

        print(f"  AUDIT ERROR: {audit_error}")

    finally:
        # Restore only the instance for which this script requested
        # a start. Never stop an instance that was not started here.
        if start_requested:
            try:
                print("  Restoring original stopped state...")
                final_state = restore_stopped_state(instance_id)
                row["FinalState"] = final_state
                print(f"  Confirmed EC2 state: {final_state}")

            except Exception as error:
                stop_error = str(error)
                row["FinalState"] = get_instance_state(instance_id)
                row["AuditError"] = (
                    (row.get("AuditError", "") + " | ")
                    if row.get("AuditError")
                    else ""
                ) + "STOP/RESTORE ERROR: " + stop_error

                print(f"  CRITICAL: Could not confirm stop: {stop_error}")

        else:
            row["FinalState"] = get_instance_state(instance_id)

    # Save both reports after the restore attempt.
    summary_row = build_summary(
        row,
        notes=(
            "Windows audit commands are read-only. "
            "EC2 start/stop was performed by this script."
        )
    )

    save_row(DETAIL_FILE, DETAIL_FIELDS, row)
    save_row(SUMMARY_FILE, SUMMARY_FIELDS, summary_row)

    if stop_error:
        raise RuntimeError(
            f"Stopping/restoring {instance_id} could not be confirmed. "
            "Aborting the remaining inventory."
        )


# ============================================================
# INTERACTIVE APPROVAL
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
    print("WINDOWS CVE-2026-142748 AUDIT")
    print("=" * 72)

    print(f"Account : {ACCOUNT_ID}")
    print(f"Region  : {REGION}")

    print("\nWorkflow:")
    print("  1. Discover stopped Windows EC2 instances.")
    print("  2. Ask for approval individually.")
    print("  3. Start one approved instance.")
    print("  4. Wait for EC2 running and SSM Online.")
    print("  5. Run read-only Windows inventory checks.")
    print("  6. Save the audit results.")
    print("  7. Stop the same instance.")
    print("  8. Wait for stopping/stopped before next approval.")

    print("\nNo Windows patches or configuration changes will be made.")
    print("EC2 start/stop state changes will be performed only for")
    print("instances that were initially stopped and individually approved.")

    instances = discover_stopped_windows_instances()

    if not instances:
        print("\nNo stopped Windows EC2 instances found.")
        return

    print(f"\nStopped Windows instances discovered: {len(instances)}")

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
            print("\nUser requested exit.")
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

    print(f"Processed instances : {processed}")
    print(f"Skipped instances   : {skipped}")

    print(f"\nHuman-readable CSV : {SUMMARY_FILE}")
    print(f"Detailed CSV       : {DETAIL_FILE}")

    print("\nReview the CVEAssessment and SecurityUpdateStatus columns.")
    print("A failed or undetermined result must not be treated as patched.")


if __name__ == "__main__":
    main()
