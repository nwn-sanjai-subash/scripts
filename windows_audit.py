
import boto3
import csv
import io
import os
import sys
import time
from datetime import datetime, timezone
from botocore.exceptions import ClientError

# ============================================================
# CONFIGURATION
# ============================================================

REGION = boto3.Session().region_name

if not REGION:
    raise RuntimeError(
        "AWS region is not configured. Set AWS_DEFAULT_REGION."
    )

POLL_INTERVAL = 10
START_TIMEOUT = 900
SSM_TIMEOUT = 900
COMMAND_TIMEOUT = 1800
STOP_TIMEOUT = 900

OUTPUT_FILE = (
    "windows_stopped_instances_cve_2026_142748_audit.csv"
)

# ============================================================
# AWS CLIENTS
# ============================================================

session = boto3.Session()

ec2 = session.client("ec2", region_name=REGION)
ssm = session.client("ssm", region_name=REGION)
sts = session.client("sts", region_name=REGION)

ACCOUNT_ID = sts.get_caller_identity()["Account"]

# ============================================================
# CSV FIELDS
# ============================================================

INSTANCE_FIELDS = [
    "AccountId",
    "Region",
    "InstanceId",
    "InstanceName",
    "OriginalState",
    "FinalState",
    "AuditExecutionStatus",
    "SSMCommandId",
    "AuditError"
]

AUDIT_FIELDS = [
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
    "IISInstalled",
    "ASPNETEnabled",
    "WebServer",
    "WebAspNet45",
    "WebAspNet",
    "IISServiceStatus",
    "IISApplicationPools",
    "SystemWebDLLVersions",
    "InstalledUpdates",
    "ExposureIndicator",
    "AffectedStatus",
    "AuditTimestamp"
]

CSV_FIELDS = INSTANCE_FIELDS + AUDIT_FIELDS

# ============================================================
# POWERSHELL READ-ONLY AUDIT
# ============================================================

POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

# ------------------------------------------------------------
# OPERATING SYSTEM
# ------------------------------------------------------------

$os = Get-CimInstance Win32_OperatingSystem

# ------------------------------------------------------------
# .NET FRAMEWORK 4.x
# ------------------------------------------------------------

$net4 = Get-ItemProperty `
    "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" `
    -ErrorAction SilentlyContinue

# ------------------------------------------------------------
# .NET FRAMEWORK 3.5
# ------------------------------------------------------------

$net35 = Get-ItemProperty `
    "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5" `
    -ErrorAction SilentlyContinue

# ------------------------------------------------------------
# IIS AND ASP.NET FEATURES
# ------------------------------------------------------------

$webServer = "Unknown"
$aspNet45 = "Unknown"
$aspNet = "Unknown"

if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {

    $features = Get-WindowsFeature `
        Web-Server, Web-Asp-Net45, Web-Asp-Net

    foreach ($feature in $features) {

        switch ($feature.Name) {

            "Web-Server" {
                $webServer = [string]$feature.InstallState
            }

            "Web-Asp-Net45" {
                $aspNet45 = [string]$feature.InstallState
            }

            "Web-Asp-Net" {
                $aspNet = [string]$feature.InstallState
            }
        }
    }
}

# ------------------------------------------------------------
# IIS SERVICE
# ------------------------------------------------------------

$iis = Get-CimInstance Win32_Service `
    -Filter "Name='W3SVC'" `
    -ErrorAction SilentlyContinue

$iisStatus = "NotFound"

if ($iis) {
    $iisStatus = $iis.State
}

# ------------------------------------------------------------
# IIS APPLICATION POOLS
# ------------------------------------------------------------

$appPools = "NotAvailable"

$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"

if (Test-Path $appcmd) {

    try {

        $poolResults = & $appcmd list apppool /text:name 2>$null

        if ($LASTEXITCODE -eq 0) {
            $appPools = $poolResults -join "; "
        }
        else {
            $appPools = "CollectionFailed"
        }

    }
    catch {
        $appPools = "CollectionFailed"
    }
}

# ------------------------------------------------------------
# SYSTEM.WEB.DLL VERSION INFORMATION
# ------------------------------------------------------------

$frameworkPaths = @(
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
)

$dllVersions = @()

foreach ($path in $frameworkPaths) {

    if (Test-Path $path) {

        $file = Get-Item $path

        $dllVersions += (
            "$path=$($file.VersionInfo.ProductVersion)"
        )
    }
}

# ------------------------------------------------------------
# INSTALLED WINDOWS UPDATES
# ------------------------------------------------------------

$installedUpdates = "CollectionFailed"

try {

    $updates = Get-HotFix |
        Sort-Object InstalledOn -Descending |
        Select-Object -First 50

    if ($updates) {

        $installedUpdates = (
            $updates | ForEach-Object {
                "$($_.HotFixID):$($_.InstalledOn)"
            }
        ) -join "; "

    }
    else {
        $installedUpdates = "No updates returned"
    }

}
catch {
    $installedUpdates = "CollectionFailed"
}

# ------------------------------------------------------------
# EXPOSURE INDICATORS
# ------------------------------------------------------------

$iisInstalled = (
    $webServer -eq "Installed" -or
    $null -ne $iis
)

$aspNetEnabled = (
    $aspNet45 -eq "Installed" -or
    $aspNet -eq "Installed"
)

$net4Installed = (
    $null -ne $net4 -and
    $net4.Install -eq 1
)

$net35Installed = (
    $null -ne $net35 -and
    $net35.Install -eq 1
)

# ------------------------------------------------------------
# PRELIMINARY CVE CLASSIFICATION
# ------------------------------------------------------------

$exposureIndicator = "Needs Review"
$affectedStatus = "Needs Review"

if ($iisInstalled -and $aspNetEnabled) {

    if ($net4Installed -or $net35Installed) {

        $exposureIndicator = "Potential ASP.NET Exposure"

        $affectedStatus = (
            "Potentially Affected - Patch Verification Required"
        )

    }
    else {

        $exposureIndicator = (
            "IIS/ASP.NET Detected - Framework Not Confirmed"
        )

        $affectedStatus = "Needs Review"

    }

}
elseif (-not $iisInstalled -and -not $aspNetEnabled) {

    $exposureIndicator = "No IIS/ASP.NET Role Detected"

    $affectedStatus = (
        "No Identified IIS/ASP.NET Exposure - Further Review"
    )

}
else {

    $exposureIndicator = "Partial IIS/ASP.NET Configuration"

    $affectedStatus = "Needs Review"

}

# ------------------------------------------------------------
# AUDIT RESULT
# ------------------------------------------------------------

$result = [PSCustomObject]@{

    ComputerName = $env:COMPUTERNAME

    OSName = $os.Caption

    OSVersion = $os.Version

    OSBuild = $os.BuildNumber

    Architecture = $os.OSArchitecture

    DotNet35Installed = if ($net35) {
        $net35.Install
    } else {
        "NotDetected"
    }

    DotNet35Version = if ($net35) {
        $net35.Version
    } else {
        "NotDetected"
    }

    DotNet4Installed = if ($net4) {
        $net4.Install
    } else {
        "NotDetected"
    }

    DotNet4Version = if ($net4) {
        $net4.Version
    } else {
        "NotDetected"
    }

    DotNet4Release = if ($net4) {
        $net4.Release
    } else {
        "NotDetected"
    }

    IISInstalled = $iisInstalled

    ASPNETEnabled = $aspNetEnabled

    WebServer = $webServer

    WebAspNet45 = $aspNet45

    WebAspNet = $aspNet

    IISServiceStatus = $iisStatus

    IISApplicationPools = $appPools

    SystemWebDLLVersions = $dllVersions -join "; "

    InstalledUpdates = $installedUpdates

    ExposureIndicator = $exposureIndicator

    AffectedStatus = $affectedStatus

    AuditTimestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

}

# Return CSV only
$result | ConvertTo-Csv -NoTypeInformation
'''

# ============================================================
# CSV INITIALIZATION
# ============================================================

def initialize_csv():

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=CSV_FIELDS
        )

        writer.writeheader()


def save_csv(row):

    with open(
        OUTPUT_FILE,
        "a",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=CSV_FIELDS
        )

        writer.writerow({
            field: row.get(field, "")
            for field in CSV_FIELDS
        })


# ============================================================
# DISCOVER STOPPED WINDOWS INSTANCES ONLY
# ============================================================

def discover_stopped_windows_instances():

    paginator = ec2.get_paginator("describe_instances")

    instances = []

    for page in paginator.paginate(

        Filters=[
            {
                "Name": "instance-state-name",
                "Values": ["stopped"]
            },
            {
                "Name": "platform",
                "Values": ["windows"]
            }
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

                    "Name": name,

                    "OriginalState": "stopped"

                })

    return sorted(
        instances,
        key=lambda x: x["InstanceId"]
    )


# ============================================================
# GET CURRENT INSTANCE STATE
# ============================================================

def get_instance(instance_id):

    response = ec2.describe_instances(
        InstanceIds=[instance_id]
    )

    for reservation in response["Reservations"]:

        for instance in reservation["Instances"]:

            return instance

    raise RuntimeError(
        f"Instance {instance_id} not found."
    )


def get_instance_state(instance_id):

    return get_instance(instance_id)["State"]["Name"]


# ============================================================
# WAIT FOR INSTANCE STATE
# ============================================================

def wait_for_state(
    instance_id,
    expected_states,
    timeout
):

    deadline = time.time() + timeout

    while time.time() < deadline:

        state = get_instance_state(instance_id)

        print(f"    Current instance state: {state}")

        if state in expected_states:
            return state

        if state in [
            "terminated",
            "shutting-down"
        ]:

            raise RuntimeError(
                f"Unexpected instance state: {state}"
            )

        time.sleep(POLL_INTERVAL)

    raise TimeoutError(
        f"Instance did not reach {expected_states}"
    )


# ============================================================
# START INSTANCE
# ============================================================

def start_instance(instance_id):

    # Recheck immediately before starting.

    state = get_instance_state(instance_id)

    if state != "stopped":

        raise RuntimeError(
            f"Instance is not stopped. Current state: {state}"
        )

    print("    Starting instance...")

    ec2.start_instances(
        InstanceIds=[instance_id]
    )

    return wait_for_state(
        instance_id,
        ["running"],
        START_TIMEOUT
    )


# ============================================================
# WAIT FOR SSM ONLINE
# ============================================================

def wait_for_ssm(instance_id):

    print("    Waiting for SSM Online...")

    deadline = time.time() + SSM_TIMEOUT

    while time.time() < deadline:

        response = ssm.describe_instance_information(

            Filters=[
                {
                    "Key": "InstanceIds",
                    "Values": [instance_id]
                }
            ]

        )

        for info in response["InstanceInformationList"]:

            if info["PingStatus"] == "Online":

                print("    SSM Agent is Online.")

                return True

        time.sleep(POLL_INTERVAL)

    raise TimeoutError(
        "SSM Agent did not become Online."
    )


# ============================================================
# EXECUTE READ-ONLY POWERSHELL AUDIT
# ============================================================

def execute_audit(instance_id):

    print("    Executing read-only PowerShell audit...")

    response = ssm.send_command(

        InstanceIds=[instance_id],

        DocumentName="AWS-RunPowerShellScript",

        Parameters={
            "commands": [POWERSHELL_SCRIPT]
        },

        TimeoutSeconds=600,

        Comment="Read-only CVE-2026-142748 audit"

    )

    command_id = response["Command"]["CommandId"]

    print(f"    SSM Command ID: {command_id}")

    deadline = time.time() + COMMAND_TIMEOUT

    while time.time() < deadline:

        try:

            result = ssm.get_command_invocation(

                CommandId=command_id,

                InstanceId=instance_id

            )

            status = result["Status"]

            if status == "Success":

                output = result.get(
                    "StandardOutputContent",
                    ""
                )

                records = list(
                    csv.DictReader(
                        io.StringIO(output.strip())
                    )
                )

                if not records:

                    raise RuntimeError(
                        "PowerShell returned no CSV records."
                    )

                return command_id, records[0]

            if status in [
                "Failed",
                "Cancelled",
                "TimedOut",
                "Cancelling"
            ]:

                raise RuntimeError(
                    f"SSM execution failed: {status}. "
                    f"{result.get('StandardErrorContent', '')}"
                )

        except ssm.exceptions.InvocationDoesNotExist:
            pass

        time.sleep(POLL_INTERVAL)

    raise TimeoutError(
        "PowerShell audit execution timed out."
    )


# ============================================================
# STOP ONLY THE INSTANCE STARTED BY THIS SCRIPT
# ============================================================

def restore_stopped_state(instance_id):

    state = get_instance_state(instance_id)

    print(f"    State before restoration: {state}")

    if state == "stopped":

        print("    Instance is already stopped.")

        return "stopped"

    if state == "stopping":

        print("    Instance is already stopping.")

    elif state == "running":

        print("    Sending stop request...")

        ec2.stop_instances(
            InstanceIds=[instance_id]
        )

    elif state == "pending":

        print(
            "    Instance is still pending. "
            "Waiting until running before stopping."
        )

        wait_for_state(
            instance_id,
            ["running", "stopping", "stopped"],
            START_TIMEOUT
        )

        state = get_instance_state(instance_id)

        if state == "running":

            ec2.stop_instances(
                InstanceIds=[instance_id]
            )

    else:

        raise RuntimeError(
            f"Cannot safely restore instance from state: {state}"
        )

    # CRITICAL SEQUENTIAL GATE
    # Next instance cannot start until this returns.

    final_state = wait_for_state(

        instance_id,

        ["stopping", "stopped"],

        STOP_TIMEOUT

    )

    print(
        f"    Previous instance reached: {final_state}"
    )

    return final_state


# ============================================================
# PROCESS ONE INSTANCE
# ============================================================

def process_instance(instance):

    instance_id = instance["InstanceId"]

    row = {

        "AccountId": ACCOUNT_ID,

        "Region": REGION,

        "InstanceId": instance_id,

        "InstanceName": instance["Name"],

        "OriginalState": "stopped",

        "FinalState": "",

        "AuditExecutionStatus": "NotStarted",

        "SSMCommandId": "",

        "AuditError": ""

    }

    started_by_script = False

    try:

        # Recheck before starting.

        current_state = get_instance_state(instance_id)

        if current_state != "stopped":

            row["AuditExecutionStatus"] = (
                "Skipped-StateChanged"
            )

            row["FinalState"] = current_state

            print(
                "    Instance changed state. Skipping."
            )

            return row

        # Start exactly one originally stopped instance.

        start_instance(instance_id)

        started_by_script = True

        print("    Instance is running.")

        # Wait for SSM.

        wait_for_ssm(instance_id)

        # Execute audit.

        command_id, audit_data = execute_audit(
            instance_id
        )

        row.update(audit_data)

        row["SSMCommandId"] = command_id

        row["AuditExecutionStatus"] = "Success"

        print(
            "    Audit result: "
            + audit_data.get("AffectedStatus", "Unknown")
        )

    except Exception as error:

        row["AuditExecutionStatus"] = "Failed"

        row["AuditError"] = str(error)

        print(f"    Audit error: {error}")

    finally:

        # Never stop an instance unless this script
        # successfully initiated its start operation.

        if started_by_script:

            try:

                final_state = restore_stopped_state(
                    instance_id
                )

                row["FinalState"] = final_state

            except Exception as stop_error:

                row["FinalState"] = "StopNotConfirmed"

                row["AuditError"] += (
                    f" | STOP ERROR: {stop_error}"
                )

                # Preserve the current result.

                save_csv(row)

                # ABORT. Never start the next instance.

                raise RuntimeError(
                    "Could not confirm the previous instance "
                    "reached stopping/stopped. "
                    "Manual intervention required. "
                    "Next instance will NOT be started."
                ) from stop_error

        else:

            try:

                row["FinalState"] = get_instance_state(
                    instance_id
                )

            except Exception as state_error:

                row["FinalState"] = "Unknown"

                row["AuditError"] += (
                    f" | State check error: {state_error}"
                )

    return row


# ============================================================
# INTERACTIVE APPROVAL
# ============================================================

def request_approval(instance, index, total):

    print("\n" + "=" * 70)

    print(f"INSTANCE {index} OF {total}")

    print(f"Instance ID   : {instance['InstanceId']}")

    print(f"Instance Name : {instance['Name']}")

    print(f"Original State: STOPPED")

    print("=" * 70)

    print("\nThe following operations will be performed:")

    print("  1. Start this stopped EC2 instance.")
    print("  2. Wait for SSM Agent Online.")
    print("  3. Execute read-only PowerShell checks.")
    print("  4. Save audit results to CSV.")
    print("  5. Stop this instance.")
    print("  6. Wait until stopping/stopped is confirmed.")

    print(
        "\nNo other instance will be started simultaneously."
    )

    while True:

        answer = input(
            "\nApprove this instance? "
            "[Y = Proceed / N = Skip / Q = Quit]: "
        ).strip().lower()

        if answer in ["y", "yes"]:
            return "proceed"

        if answer in ["n", "no"]:
            return "skip"

        if answer in ["q", "quit"]:
            return "quit"

        print("Invalid input. Enter Y, N, or Q.")


# ============================================================
# MAIN EXECUTION
# ============================================================

def main():

    print("\n" + "=" * 70)

    print("WINDOWS STOPPED INSTANCE SECURITY AUDIT")

    print("=" * 70)

    print(f"Account ID : {ACCOUNT_ID}")

    print(f"Region     : {REGION}")

    print("Concurrency: 1")

    print("Approval   : Individual confirmation required")

    print("Running instances: EXCLUDED")

    print("=" * 70)

    # STEP 1: DISCOVER STOPPED WINDOWS INSTANCES

    print("\nFetching stopped Windows EC2 instances...")

    instances = discover_stopped_windows_instances()

    if not instances:

        print("\nNo stopped Windows instances found.")

        return

    # STEP 2: DISPLAY COMPLETE INVENTORY

    print("\nSTOPPED WINDOWS INSTANCE INVENTORY")

    print("-" * 70)

    for index, instance in enumerate(instances, start=1):

        print(
            f"{index}. {instance['InstanceId']} | "
            f"{instance['Name']} | STOPPED"
        )

    print("-" * 70)

    print(f"Total stopped Windows instances: {len(instances)}")

    print("\nNo instances have been started yet.")

    # STEP 3: INITIALIZE CSV

    initialize_csv()

    print(f"\nCSV report initialized: {OUTPUT_FILE}")

    # STEP 4: PROCESS ONE INSTANCE AT A TIME

    completed = 0
    failed = 0
    skipped = 0

    for index, instance in enumerate(instances, start=1):

        # APPROVAL BEFORE EVERY INSTANCE

        approval = request_approval(
            instance,
            index,
            len(instances)
        )

        if approval == "quit":

            print("\nAudit stopped by user.")

            skipped += len(instances) - index + 1

            break

        if approval == "skip":

            print(
                "\nInstance skipped. "
                "No state changes were performed."
            )

            skipped += 1

            continue

        # PROCESS EXACTLY ONE INSTANCE

        print("\nApproval received.")

        print("Starting instance audit...")

        row = process_instance(instance)

        # SAVE RESULTS IMMEDIATELY

        save_csv(row)

        if row["AuditExecutionStatus"] == "Success":

            completed += 1

        elif row["AuditExecutionStatus"].startswith("Skipped"):

            skipped += 1

        else:

            failed += 1

        # SUMMARY BEFORE NEXT APPROVAL

        print("\n" + "-" * 70)

        print("INSTANCE RESULT")

        print("-" * 70)

        print(f"Instance ID : {instance['InstanceId']}")

        print(
            f"Audit Status: {row['AuditExecutionStatus']}"
        )

        print(
            f"Final State : {row['FinalState']}"
        )

        print(f"CSV Report  : {OUTPUT_FILE}")

        print("-" * 70)

        if row["FinalState"] not in ["stopping", "stopped"]:

            raise RuntimeError(
                "Previous instance state is not confirmed. "
                "Aborting before the next instance."
            )

        print(
            "\nPrevious instance state transition confirmed."
        )

        print(
            "The next instance requires separate approval."
        )

    # STEP 5: FINAL SUMMARY

    print("\n" + "=" * 70)

    print("AUDIT SESSION SUMMARY")

    print("=" * 70)

    print(f"Total discovered : {len(instances)}")

    print(f"Successfully audited: {completed}")

    print(f"Failed audits    : {failed}")

    print(f"Skipped/Not processed: {skipped}")

    print(f"CSV report       : {OUTPUT_FILE}")

    print("=" * 70)

    print("\nAudit session finished.")


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print(
            "\nExecution interrupted. "
            "Review the current instance state before restarting."
        )

    except Exception as error:

        print("\nCRITICAL AUDIT ERROR")

        print(str(error))

        print(
            "\nExecution stopped. "
            "Check the EC2 instance state and CSV report."
        )

        sys.exit(1)
