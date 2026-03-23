"""Forensics tools for the Deep Forensics Agent.

Each function is decorated with @tool so Strands can call them autonomously
during investigation. All tools are read-only — no mutations to AWS resources.
"""

import json
import logging
import os
from datetime import datetime, timedelta, timezone

import boto3
from strands import tool

logger = logging.getLogger(__name__)

_REGION = os.environ.get("AWS_REGION", "ap-south-1")


def _boto(service: str):
    return boto3.client(service, region_name=_REGION)


# ── CloudTrail ────────────────────────────────────────────────────────────────

@tool
def get_cloudtrail_events(resource_arn: str, time_window_minutes: int = 60) -> str:
    """Look up CloudTrail management events related to a resource ARN.

    Args:
        resource_arn: The ARN of the resource to investigate.
        time_window_minutes: How many minutes before/after the event to search (default 60).

    Returns:
        JSON string with list of CloudTrail events.
    """
    try:
        client = _boto("cloudtrail")
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(minutes=time_window_minutes)

        paginator = client.get_paginator("lookup_events")
        events = []
        for page in paginator.paginate(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": resource_arn}],
            StartTime=start_time,
            EndTime=end_time,
            PaginationConfig={"MaxItems": 50},
        ):
            for e in page.get("Events", []):
                events.append({
                    "EventTime": e["EventTime"].isoformat(),
                    "EventName": e.get("EventName"),
                    "Username": e.get("Username"),
                    "SourceIPAddress": json.loads(e.get("CloudTrailEvent", "{}")).get("sourceIPAddress"),
                    "UserAgent": json.loads(e.get("CloudTrailEvent", "{}")).get("userAgent"),
                    "ErrorCode": json.loads(e.get("CloudTrailEvent", "{}")).get("errorCode"),
                    "Resources": [r.get("ARN") for r in e.get("Resources", [])],
                })

        logger.info("CloudTrail: found %d events for %s", len(events), resource_arn)
        return json.dumps({"resource_arn": resource_arn, "event_count": len(events), "events": events})
    except Exception as exc:
        logger.error("get_cloudtrail_events failed: %s", exc)
        return json.dumps({"error": str(exc)})


@tool
def get_cloudtrail_events_by_ip(source_ip: str, time_window_minutes: int = 60) -> str:
    """Look up CloudTrail events originating from a specific IP address.

    Fetches recent management events and filters client-side by sourceIPAddress,
    since CloudTrail LookupEvents does not support IP-based lookup natively.

    Args:
        source_ip: The source IP address to investigate (e.g. 10.46.85.20).
        time_window_minutes: Search window in minutes (default 60).

    Returns:
        JSON string with list of CloudTrail events from that IP.
    """
    try:
        client = _boto("cloudtrail")
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(minutes=time_window_minutes)

        paginator = client.get_paginator("lookup_events")
        events = []
        # No LookupAttributes filter — scan recent events and match IP client-side
        for page in paginator.paginate(
            StartTime=start_time,
            EndTime=end_time,
            PaginationConfig={"MaxItems": 200},
        ):
            for e in page.get("Events", []):
                ct = json.loads(e.get("CloudTrailEvent", "{}"))
                if ct.get("sourceIPAddress") != source_ip:
                    continue
                events.append({
                    "EventTime": e["EventTime"].isoformat(),
                    "EventName": e.get("EventName"),
                    "EventSource": ct.get("eventSource"),
                    "Username": e.get("Username"),
                    "UserAgent": ct.get("userAgent"),
                    "ErrorCode": ct.get("errorCode"),
                    "RequestParameters": ct.get("requestParameters"),
                })

        logger.info("CloudTrail by IP: found %d events for %s", len(events), source_ip)
        return json.dumps({"source_ip": source_ip, "event_count": len(events), "events": events})
    except Exception as exc:
        logger.error("get_cloudtrail_events_by_ip failed: %s", exc)
        return json.dumps({"error": str(exc)})


# ── VPC Flow Logs ─────────────────────────────────────────────────────────────

@tool
def get_vpc_flow_logs(eni_id: str, vpc_id: str, time_window_minutes: int = 60) -> str:
    """Query VPC Flow Logs for a specific ENI to detect unusual traffic patterns.

    Auto-discovers the flow log group from the VPC configuration — no need to
    know the log group name in advance.

    Args:
        eni_id: The network interface ID (e.g. eni-0abc123).
        vpc_id: The VPC ID (e.g. vpc-0abc123) — used to discover the flow log group.
        time_window_minutes: How many minutes of logs to retrieve (default 60).

    Returns:
        JSON string with flow log entries and traffic summary.
    """
    try:
        ec2 = _boto("ec2")
        logs = _boto("logs")

        # ── Step 1: discover the CloudWatch log group from VPC flow log config ──
        fl_response = ec2.describe_flow_logs(
            Filters=[{"Name": "resource-id", "Values": [vpc_id]}]
        )
        flow_logs = fl_response.get("FlowLogs", [])

        cw_flow_logs = [
            fl for fl in flow_logs
            if fl.get("LogDestinationType") == "cloud-watch-logs"
            and fl.get("LogGroupName")
        ]

        if not cw_flow_logs:
            logger.warning("No CloudWatch VPC flow logs configured for VPC %s", vpc_id)
            return json.dumps({
                "eni_id": eni_id,
                "vpc_id": vpc_id,
                "status": "not_configured",
                "message": f"No CloudWatch VPC flow logs found for VPC {vpc_id}. "
                           "Flow logs may be disabled or sending to S3 instead.",
                "flow_log_configs": [
                    {"destination_type": fl.get("LogDestinationType"), "status": fl.get("FlowLogStatus")}
                    for fl in flow_logs
                ],
            })

        log_group_name = cw_flow_logs[0]["LogGroupName"]
        logger.info("Discovered flow log group: %s for VPC %s", log_group_name, vpc_id)

        # ── Step 2: query the log group ───────────────────────────────────────
        end_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        start_ms = end_ms - (time_window_minutes * 60 * 1000)

        response = logs.filter_log_events(
            logGroupName=log_group_name,
            filterPattern=eni_id,
            startTime=start_ms,
            endTime=end_ms,
            limit=200,
        )

        entries = []
        rejected_count = 0
        unique_dst_ips = set()

        for event in response.get("events", []):
            parts = event.get("message", "").split()
            if len(parts) >= 14:
                action = parts[12]
                dst_ip = parts[5]
                dst_port = parts[7]
                entries.append({
                    "src_ip": parts[4],
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": parts[8],
                    "bytes": parts[10],
                    "action": action,
                })
                if action == "REJECT":
                    rejected_count += 1
                unique_dst_ips.add(dst_ip)

        logger.info("VPC Flow Logs: %d entries for ENI %s", len(entries), eni_id)
        return json.dumps({
            "eni_id": eni_id,
            "vpc_id": vpc_id,
            "log_group": log_group_name,
            "total_entries": len(entries),
            "rejected_connections": rejected_count,
            "unique_destination_ips": list(unique_dst_ips),
            "entries": entries[:50],
        })

    except logs.exceptions.ResourceNotFoundException:
        logger.warning("Flow log group not found for VPC %s", vpc_id)
        return json.dumps({
            "eni_id": eni_id,
            "vpc_id": vpc_id,
            "status": "log_group_not_found",
            "message": "Flow log group discovered but does not exist in CloudWatch. "
                       "Logs may have been deleted or not yet created.",
        })
    except Exception as exc:
        logger.error("get_vpc_flow_logs failed: %s", exc)
        return json.dumps({"error": str(exc)})


# ── IAM ───────────────────────────────────────────────────────────────────────

@tool
def get_iam_role_policies(role_name: str) -> str:
    """Enumerate all inline and managed policies attached to an IAM role.

    Args:
        role_name: The IAM role name (not ARN).

    Returns:
        JSON string with all policy documents attached to the role.
    """
    try:
        client = _boto("iam")
        result = {"role_name": role_name, "inline_policies": {}, "managed_policies": []}

        # Inline policies
        inline = client.list_role_policies(RoleName=role_name)
        for policy_name in inline.get("PolicyNames", []):
            doc = client.get_role_policy(RoleName=role_name, PolicyName=policy_name)
            result["inline_policies"][policy_name] = doc.get("PolicyDocument", {})

        # Managed policies
        managed = client.list_attached_role_policies(RoleName=role_name)
        for policy in managed.get("AttachedPolicies", []):
            policy_arn = policy["PolicyArn"]
            version_id = client.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
            doc = client.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
            result["managed_policies"].append({
                "PolicyName": policy["PolicyName"],
                "PolicyArn": policy_arn,
                "Document": doc["PolicyVersion"]["Document"],
            })

        logger.info("IAM: retrieved policies for role %s", role_name)
        return json.dumps(result)
    except Exception as exc:
        logger.error("get_iam_role_policies failed: %s", exc)
        return json.dumps({"error": str(exc)})


@tool
def get_instance_profile_role(instance_profile_name: str) -> str:
    """Resolve an EC2 instance profile to its underlying IAM role name.

    Args:
        instance_profile_name: The instance profile name (not ARN).

    Returns:
        JSON string with role name and ARN.
    """
    try:
        client = _boto("iam")
        response = client.get_instance_profile(InstanceProfileName=instance_profile_name)
        roles = response.get("InstanceProfile", {}).get("Roles", [])
        if not roles:
            return json.dumps({"error": "No roles attached to instance profile"})
        role = roles[0]
        return json.dumps({"role_name": role["RoleName"], "role_arn": role["Arn"]})
    except Exception as exc:
        logger.error("get_instance_profile_role failed: %s", exc)
        return json.dumps({"error": str(exc)})


# ── ECS ───────────────────────────────────────────────────────────────────────

@tool
def get_ecs_task_details(task_arn: str, cluster_arn: str) -> str:
    """Retrieve full ECS task details including container definitions and security context.

    Args:
        task_arn: The ECS task ARN.
        cluster_arn: The ECS cluster ARN or name.

    Returns:
        JSON string with task details, container security contexts, and task definition.
    """
    try:
        client = _boto("ecs")

        tasks = client.describe_tasks(cluster=cluster_arn, tasks=[task_arn])
        task = tasks.get("tasks", [{}])[0]
        task_def_arn = task.get("taskDefinitionArn", "")

        task_def = {}
        container_security = []
        if task_def_arn:
            td = client.describe_task_definition(taskDefinition=task_def_arn)
            task_def_detail = td.get("taskDefinition", {})
            task_def = {
                "family": task_def_detail.get("family"),
                "networkMode": task_def_detail.get("networkMode"),
                "taskRoleArn": task_def_detail.get("taskRoleArn"),
                "executionRoleArn": task_def_detail.get("executionRoleArn"),
                "pidMode": task_def_detail.get("pidMode"),
                "ipcMode": task_def_detail.get("ipcMode"),
            }
            for cd in task_def_detail.get("containerDefinitions", []):
                container_security.append({
                    "name": cd.get("name"),
                    "image": cd.get("image"),
                    "privileged": cd.get("privileged", False),
                    "readonlyRootFilesystem": cd.get("readonlyRootFilesystem", False),
                    "user": cd.get("user"),
                    "linuxParameters": cd.get("linuxParameters", {}),
                    "environment": [e["name"] for e in cd.get("environment", [])],  # names only, not values
                    "secrets": [s["name"] for s in cd.get("secrets", [])],
                    "mountPoints": cd.get("mountPoints", []),
                })

        logger.info("ECS: retrieved task details for %s", task_arn)
        return json.dumps({
            "task_arn": task_arn,
            "last_status": task.get("lastStatus"),
            "launch_type": task.get("launchType"),
            "task_definition": task_def,
            "container_security_contexts": container_security,
        })
    except Exception as exc:
        logger.error("get_ecs_task_details failed: %s", exc)
        return json.dumps({"error": str(exc)})


# ── EC2 ───────────────────────────────────────────────────────────────────────

@tool
def get_ec2_instance_details(instance_id: str) -> str:
    """Retrieve EC2 instance metadata including networking, IAM profile, and security groups.

    Args:
        instance_id: The EC2 instance ID (e.g. i-0abc123).

    Returns:
        JSON string with instance details relevant to forensic investigation.
    """
    try:
        client = _boto("ec2")
        response = client.describe_instances(InstanceIds=[instance_id])
        reservations = response.get("Reservations", [])
        if not reservations:
            return json.dumps({"error": f"Instance {instance_id} not found"})

        inst = reservations[0]["Instances"][0]
        return json.dumps({
            "instance_id": inst.get("InstanceId"),
            "instance_type": inst.get("InstanceType"),
            "state": inst.get("State", {}).get("Name"),
            "launch_time": inst.get("LaunchTime", "").isoformat() if hasattr(inst.get("LaunchTime", ""), "isoformat") else str(inst.get("LaunchTime")),
            "platform": inst.get("Platform", "linux"),
            "iam_instance_profile": inst.get("IamInstanceProfile", {}).get("Arn"),
            "public_ip": inst.get("PublicIpAddress"),
            "private_ip": inst.get("PrivateIpAddress"),
            "vpc_id": inst.get("VpcId"),
            "subnet_id": inst.get("SubnetId"),
            "security_groups": [{"id": sg["GroupId"], "name": sg["GroupName"]} for sg in inst.get("SecurityGroups", [])],
            "tags": {t["Key"]: t["Value"] for t in inst.get("Tags", [])},
            "metadata_options": inst.get("MetadataOptions", {}),
        })
    except Exception as exc:
        logger.error("get_ec2_instance_details failed: %s", exc)
        return json.dumps({"error": str(exc)})


# ── CloudWatch Logs ───────────────────────────────────────────────────────────

@tool
def get_container_logs(cluster_name: str, task_id: str, container_name: str, time_window_minutes: int = 60) -> str:
    """Retrieve container logs from CloudWatch Logs around the time of the finding.

    Auto-discovers the log group from the ECS task definition's log configuration.
    Falls back to searching common naming conventions if the task definition
    cannot be retrieved.

    Args:
        cluster_name: ECS cluster name (e.g. non-prod-example-kong).
        task_id: ECS task ID (short form, e.g. 1dffc1bac9564c98b3b8b02b9412b939).
        container_name: Container name within the task (e.g. kong-manager).
        time_window_minutes: How many minutes of logs to retrieve (default 60).

    Returns:
        JSON string with log events.
    """
    try:
        ecs = _boto("ecs")
        logs_client = _boto("logs")
        end_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        start_ms = end_ms - (time_window_minutes * 60 * 1000)

        # ── Step 1: resolve log group from task definition ────────────────────
        log_group_name = None
        log_stream_prefix = None
        try:
            task_resp = ecs.describe_tasks(cluster=cluster_name, tasks=[task_id])
            tasks = task_resp.get("tasks", [])
            if tasks:
                task_def_arn = tasks[0].get("taskDefinitionArn", "")
                if task_def_arn:
                    td = ecs.describe_task_definition(taskDefinition=task_def_arn)
                    for cd in td.get("taskDefinition", {}).get("containerDefinitions", []):
                        if cd.get("name") == container_name:
                            log_config = cd.get("logConfiguration", {})
                            if log_config.get("logDriver") == "awslogs":
                                opts = log_config.get("options", {})
                                log_group_name = opts.get("awslogs-group")
                                log_stream_prefix = opts.get("awslogs-stream-prefix", container_name)
                            break
        except Exception as e:
            logger.warning("Could not resolve log group from task definition: %s", e)

        # ── Step 2: fallback — try common ECS log group naming conventions ────
        if not log_group_name:
            candidates = [
                f"/ecs/{cluster_name}",
                f"/ecs/{cluster_name}/{container_name}",
                f"/aws/ecs/{cluster_name}",
                f"/ecs/{container_name}",
            ]
            for candidate in candidates:
                try:
                    logs_client.describe_log_groups(logGroupNamePrefix=candidate, limit=1)
                    result = logs_client.describe_log_groups(logGroupNamePrefix=candidate, limit=1)
                    if result.get("logGroups"):
                        log_group_name = result["logGroups"][0]["logGroupName"]
                        log_stream_prefix = task_id[:12]
                        logger.info("Found log group via convention search: %s", log_group_name)
                        break
                except Exception:
                    continue

        if not log_group_name:
            return json.dumps({
                "status": "not_found",
                "cluster_name": cluster_name,
                "task_id": task_id,
                "container_name": container_name,
                "message": "Could not discover a CloudWatch log group for this container. "
                           "The task may not have awslogs log driver configured, or logs "
                           "may be going to a different destination.",
            })

        # ── Step 3: fetch log events ──────────────────────────────────────────
        kwargs = {
            "logGroupName": log_group_name,
            "startTime": start_ms,
            "endTime": end_ms,
            "limit": 200,
        }
        if log_stream_prefix:
            kwargs["logStreamNamePrefix"] = log_stream_prefix

        response = logs_client.filter_log_events(**kwargs)
        events = [
            {"timestamp": e.get("timestamp"), "message": e.get("message")}
            for e in response.get("events", [])
        ]

        logger.info("Container logs: %d events from %s", len(events), log_group_name)
        return json.dumps({
            "log_group": log_group_name,
            "log_stream_prefix": log_stream_prefix,
            "event_count": len(events),
            "events": events,
        })

    except logs_client.exceptions.ResourceNotFoundException:
        return json.dumps({
            "status": "log_group_not_found",
            "log_group": log_group_name,
            "message": f"Log group '{log_group_name}' does not exist in CloudWatch.",
        })
    except Exception as exc:
        logger.error("get_container_logs failed: %s", exc)
        return json.dumps({"error": str(exc)})


# ── Security Group Analysis ───────────────────────────────────────────────────

@tool
def get_security_group_rules(security_group_id: str) -> str:
    """Retrieve inbound and outbound rules for a security group.

    Args:
        security_group_id: The security group ID (e.g. sg-0abc123).

    Returns:
        JSON string with all ingress and egress rules.
    """
    try:
        client = _boto("ec2")
        response = client.describe_security_groups(GroupIds=[security_group_id])
        groups = response.get("SecurityGroups", [])
        if not groups:
            return json.dumps({"error": f"Security group {security_group_id} not found"})

        sg = groups[0]

        def format_rules(rules):
            out = []
            for r in rules:
                out.append({
                    "protocol": r.get("IpProtocol"),
                    "from_port": r.get("FromPort"),
                    "to_port": r.get("ToPort"),
                    "cidr_ranges": [ip.get("CidrIp") for ip in r.get("IpRanges", [])],
                    "ipv6_ranges": [ip.get("CidrIpv6") for ip in r.get("Ipv6Ranges", [])],
                    "description": r.get("Description"),
                })
            return out

        return json.dumps({
            "security_group_id": security_group_id,
            "group_name": sg.get("GroupName"),
            "vpc_id": sg.get("VpcId"),
            "ingress_rules": format_rules(sg.get("IpPermissions", [])),
            "egress_rules": format_rules(sg.get("IpPermissionsEgress", [])),
        })
    except Exception as exc:
        logger.error("get_security_group_rules failed: %s", exc)
        return json.dumps({"error": str(exc)})


# ── Process Lineage Analysis ──────────────────────────────────────────────────

@tool
def analyze_process_lineage(lineage: list, triggered_process: dict) -> str:
    """Analyze process lineage from a GuardDuty runtime finding for suspicious patterns.

    This is a local analysis tool — no AWS API calls. It evaluates the process
    chain for known attack patterns like web server → interpreter → shell.

    Args:
        lineage: List of process objects from GuardDuty runtimeDetails.process.lineage.
        triggered_process: The process that triggered the finding.

    Returns:
        JSON string with lineage analysis and detected attack patterns.
    """
    try:
        suspicious_patterns = []
        all_processes = lineage + [triggered_process]

        # Build chain string for pattern matching
        chain = " -> ".join(p.get("name", p.get("executablePath", "unknown")) for p in all_processes)

        # Known suspicious chains
        WEB_SERVERS = {"nginx", "apache2", "httpd", "lighttpd", "caddy"}
        INTERPRETERS = {"perl", "python", "python3", "ruby", "php", "node", "lua"}
        SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash"}

        names = [p.get("name", "").lower() for p in all_processes]

        if any(n in WEB_SERVERS for n in names) and any(n in SHELLS for n in names):
            suspicious_patterns.append("Web server spawned a shell — possible RCE/code injection")

        if any(n in WEB_SERVERS for n in names) and any(n in INTERPRETERS for n in names):
            suspicious_patterns.append("Web server spawned a scripting interpreter — possible server-side script execution")

        if any(n in INTERPRETERS for n in names) and any(n in SHELLS for n in names):
            suspicious_patterns.append("Interpreter spawned a shell — classic reverse shell or command injection pattern")

        # Root execution check
        root_procs = [p.get("name") for p in all_processes if p.get("euid") == 0 or p.get("userId") == 0]
        if root_procs:
            suspicious_patterns.append(f"Root-privileged execution detected in: {root_procs}")

        # Namespace PID 1 check (container escape indicator)
        pid1_procs = [p.get("name") for p in all_processes if p.get("namespacePid") == 1]
        if pid1_procs:
            suspicious_patterns.append(f"Process with namespacePid=1 detected ({pid1_procs}) — potential container escape or host process access")

        # Repeated process names (fork bomb / loop indicator)
        from collections import Counter
        name_counts = Counter(p.get("name") for p in all_processes)
        repeated = [name for name, count in name_counts.items() if count > 1]
        if repeated:
            suspicious_patterns.append(f"Repeated process names in lineage: {repeated} — possible process injection or loop")

        logger.info("Process lineage analysis: %d patterns detected", len(suspicious_patterns))
        return json.dumps({
            "process_chain": chain,
            "total_processes": len(all_processes),
            "root_processes": root_procs,
            "suspicious_patterns": suspicious_patterns,
            "container_escape_indicators": len(pid1_procs) > 0,
            "severity": "CRITICAL" if len(suspicious_patterns) >= 3 else "HIGH" if len(suspicious_patterns) >= 1 else "LOW",
        })
    except Exception as exc:
        logger.error("analyze_process_lineage failed: %s", exc)
        return json.dumps({"error": str(exc)})
