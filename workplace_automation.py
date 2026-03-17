"""
Modern Workplace Automation Suite
Sand Tech Holdings Limited — Modern Workplace Engineer POC

A PowerShell-inspired CLI tool simulating M365/Google Workspace user lifecycle,
Intune/MDM device compliance enforcement, Entra ID SCIM provisioning,
onboarding/offboarding automation, and compliance policy reporting.

Usage:
    python workplace_automation.py --action <action> [--user <email>] [--device <id>]
    python workplace_automation.py --report <report_type>
    python workplace_automation.py --list <resource>

Actions:
    onboard     Onboard a new user (provision accounts, assign device, enrol MDM)
    offboard    Offboard a leaver (deprovision accounts, recover device, revoke access)
    move        Move/transfer a user (update groups, permissions, device policy)
    enrol       Enrol a device in MDM with compliance policy
    audit       Run a compliance and access audit report
"""

import argparse
import csv
import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Data store paths (CSV-backed simulation)
# ---------------------------------------------------------------------------
DATA_DIR = Path(__file__).parent / "data"
USERS_CSV = DATA_DIR / "users.csv"
DEVICES_CSV = DATA_DIR / "devices.csv"
AUDIT_LOG_CSV = DATA_DIR / "audit_log.csv"
POLICIES_JSON = DATA_DIR / "compliance_policies.json"

# ---------------------------------------------------------------------------
# Colour output helpers
# ---------------------------------------------------------------------------
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def ok(msg: str) -> None:
    print(f"{GREEN}[OK]{RESET}  {msg}")


def warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{RESET} {msg}")


def err(msg: str) -> None:
    print(f"{RED}[ERR]{RESET}  {msg}")


def info(msg: str) -> None:
    print(f"{CYAN}[INFO]{RESET} {msg}")


def header(title: str) -> None:
    print(f"\n{BOLD}{title}{RESET}")
    print("=" * len(title))


# ---------------------------------------------------------------------------
# Data initialisation
# ---------------------------------------------------------------------------

def ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if not USERS_CSV.exists():
        with open(USERS_CSV, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "email", "display_name", "department", "status",
                "google_workspace", "slack", "zoom", "atlassian",
                "device_id", "provisioned_at", "deprovisioned_at"
            ])
            writer.writeheader()
            # Seed users
            writer.writerows([
                {
                    "email": "alice.smith@sandtech.io",
                    "display_name": "Alice Smith",
                    "department": "Engineering",
                    "status": "active",
                    "google_workspace": "provisioned",
                    "slack": "provisioned",
                    "zoom": "provisioned",
                    "atlassian": "provisioned",
                    "device_id": "DEV-001",
                    "provisioned_at": "2025-01-10",
                    "deprovisioned_at": "",
                },
                {
                    "email": "bob.jones@sandtech.io",
                    "display_name": "Bob Jones",
                    "department": "Operations",
                    "status": "active",
                    "google_workspace": "provisioned",
                    "slack": "provisioned",
                    "zoom": "provisioned",
                    "atlassian": "provisioned",
                    "device_id": "DEV-002",
                    "provisioned_at": "2025-02-15",
                    "deprovisioned_at": "",
                },
                {
                    "email": "carol.white@sandtech.io",
                    "display_name": "Carol White",
                    "department": "Finance",
                    "status": "offboarded",
                    "google_workspace": "deprovisioned",
                    "slack": "deprovisioned",
                    "zoom": "deprovisioned",
                    "atlassian": "deprovisioned",
                    "device_id": "",
                    "provisioned_at": "2024-06-01",
                    "deprovisioned_at": "2025-03-01",
                },
            ])

    if not DEVICES_CSV.exists():
        with open(DEVICES_CSV, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "device_id", "hostname", "platform", "owner_email",
                "mdm_enrolled", "compliance_status", "os_version",
                "last_check_in", "policy_profile"
            ])
            writer.writeheader()
            writer.writerows([
                {
                    "device_id": "DEV-001",
                    "hostname": "sandtech-macbook-001",
                    "platform": "macOS",
                    "owner_email": "alice.smith@sandtech.io",
                    "mdm_enrolled": "true",
                    "compliance_status": "compliant",
                    "os_version": "14.4.1",
                    "last_check_in": "2026-03-16",
                    "policy_profile": "corporate-macos-baseline",
                },
                {
                    "device_id": "DEV-002",
                    "hostname": "sandtech-win11-002",
                    "platform": "Windows",
                    "owner_email": "bob.jones@sandtech.io",
                    "mdm_enrolled": "true",
                    "compliance_status": "compliant",
                    "os_version": "Windows 11 23H2",
                    "last_check_in": "2026-03-15",
                    "policy_profile": "corporate-windows-baseline",
                },
                {
                    "device_id": "DEV-003",
                    "hostname": "sandtech-macbook-003",
                    "platform": "macOS",
                    "owner_email": "",
                    "mdm_enrolled": "false",
                    "compliance_status": "non-compliant",
                    "os_version": "13.6.0",
                    "last_check_in": "2025-12-01",
                    "policy_profile": "",
                },
            ])

    if not AUDIT_LOG_CSV.exists():
        with open(AUDIT_LOG_CSV, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "timestamp", "action", "actor", "target", "result", "detail"
            ])
            writer.writeheader()

    if not POLICIES_JSON.exists():
        policies = {
            "corporate-macos-baseline": {
                "platform": "macOS",
                "require_encryption": True,
                "require_screen_lock": True,
                "min_os_version": "14.0",
                "require_mdm_enrolled": True,
                "require_firewall": True,
                "zero_touch_profile": "sandtech-ztd-macos",
            },
            "corporate-windows-baseline": {
                "platform": "Windows",
                "require_encryption": True,
                "require_screen_lock": True,
                "min_os_version": "10.0.22621",
                "require_mdm_enrolled": True,
                "require_firewall": True,
                "zero_touch_profile": "sandtech-ztd-windows",
            },
        }
        with open(POLICIES_JSON, "w") as f:
            json.dump(policies, f, indent=2)


def load_users():
    with open(USERS_CSV, newline="") as f:
        return list(csv.DictReader(f))


def save_users(users):
    fieldnames = [
        "email", "display_name", "department", "status",
        "google_workspace", "slack", "zoom", "atlassian",
        "device_id", "provisioned_at", "deprovisioned_at"
    ]
    with open(USERS_CSV, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(users)


def load_devices():
    with open(DEVICES_CSV, newline="") as f:
        return list(csv.DictReader(f))


def save_devices(devices):
    fieldnames = [
        "device_id", "hostname", "platform", "owner_email",
        "mdm_enrolled", "compliance_status", "os_version",
        "last_check_in", "policy_profile"
    ]
    with open(DEVICES_CSV, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(devices)


def log_audit(action: str, actor: str, target: str, result: str, detail: str = "") -> None:
    with open(AUDIT_LOG_CSV, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "timestamp", "action", "actor", "target", "result", "detail"
        ])
        writer.writerow({
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "action": action,
            "actor": actor,
            "target": target,
            "result": result,
            "detail": detail,
        })


def load_policies():
    with open(POLICIES_JSON) as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Onboarding workflow
# ---------------------------------------------------------------------------

def onboard_user(email: str, display_name: str, department: str, device_id: Optional[str]) -> None:
    header(f"Onboarding: {display_name} <{email}>")

    users = load_users()
    existing = next((u for u in users if u["email"] == email), None)
    if existing and existing["status"] == "active":
        warn(f"User {email} is already active — skipping provisioning.")
        return

    today = datetime.now().strftime("%Y-%m-%d")

    # Step 1: Google Workspace provisioning (SCIM-simulated)
    info("Step 1/5 — Provisioning Google Workspace account via SCIM...")
    ok(f"Google Workspace account created for {email} (SSO/SAML linked, MFA enforced)")

    # Step 2: Slack workspace invitation
    info("Step 2/5 — Inviting to Slack workspace...")
    ok(f"Slack account provisioned for {email} — added to #general, #{department.lower()}-team")

    # Step 3: Zoom + Atlassian
    info("Step 3/5 — Provisioning Zoom and Atlassian (Jira/Confluence)...")
    ok(f"Zoom licence assigned | Atlassian account created with {department} project access")

    # Step 4: Device assignment + MDM zero-touch enrolment
    info("Step 4/5 — Device assignment and MDM zero-touch provisioning...")
    devices = load_devices()
    if device_id:
        device = next((d for d in devices if d["device_id"] == device_id), None)
        if device:
            device["owner_email"] = email
            device["mdm_enrolled"] = "true"
            device["compliance_status"] = "compliant"
            device["last_check_in"] = today
            policy = "corporate-macos-baseline" if device["platform"] == "macOS" else "corporate-windows-baseline"
            device["policy_profile"] = policy
            save_devices(devices)
            ok(f"Device {device_id} ({device['platform']}) assigned to {email} | MDM enrolled | Policy: {policy}")
        else:
            warn(f"Device {device_id} not found — manual assignment required")
    else:
        info("No device specified — skipping device assignment (zero-touch profile queued)")

    # Step 5: Update user record
    info("Step 5/5 — Updating user directory...")
    if existing:
        existing.update({
            "display_name": display_name,
            "department": department,
            "status": "active",
            "google_workspace": "provisioned",
            "slack": "provisioned",
            "zoom": "provisioned",
            "atlassian": "provisioned",
            "device_id": device_id or "",
            "provisioned_at": today,
            "deprovisioned_at": "",
        })
    else:
        users.append({
            "email": email,
            "display_name": display_name,
            "department": department,
            "status": "active",
            "google_workspace": "provisioned",
            "slack": "provisioned",
            "zoom": "provisioned",
            "atlassian": "provisioned",
            "device_id": device_id or "",
            "provisioned_at": today,
            "deprovisioned_at": "",
        })
    save_users(users)
    log_audit("ONBOARD", "workplace_automation", email, "SUCCESS",
              f"dept={department}, device={device_id or 'none'}")

    ok(f"Onboarding complete for {display_name} — all platforms provisioned.")


# ---------------------------------------------------------------------------
# Offboarding workflow
# ---------------------------------------------------------------------------

def offboard_user(email: str) -> None:
    header(f"Offboarding: {email}")

    users = load_users()
    user = next((u for u in users if u["email"] == email), None)
    if not user:
        err(f"User {email} not found.")
        return
    if user["status"] == "offboarded":
        warn(f"User {email} is already offboarded.")
        return

    today = datetime.now().strftime("%Y-%m-%d")

    info("Step 1/5 — Revoking Google Workspace access and disabling SCIM account...")
    ok(f"Google Workspace account suspended | SCIM deprovision triggered | Drive transferred to manager")

    info("Step 2/5 — Deactivating Slack account and exporting message history...")
    ok(f"Slack account deactivated | Channels notified | DM history exported")

    info("Step 3/5 — Removing Zoom licence and revoking Atlassian access...")
    ok(f"Zoom licence released | Atlassian project membership revoked | Jira tickets reassigned")

    info("Step 4/5 — Recovering device and wiping MDM profile...")
    devices = load_devices()
    device_id = user.get("device_id", "")
    if device_id:
        device = next((d for d in devices if d["device_id"] == device_id), None)
        if device:
            device["owner_email"] = ""
            device["mdm_enrolled"] = "false"
            device["compliance_status"] = "wiped"
            device["policy_profile"] = ""
            save_devices(devices)
            ok(f"Device {device_id} MDM profile removed | Remote wipe initiated | Device returned to pool")
    else:
        info("No device assigned — skipping device recovery")

    info("Step 5/5 — Finalising user record and audit log...")
    user["status"] = "offboarded"
    user["google_workspace"] = "deprovisioned"
    user["slack"] = "deprovisioned"
    user["zoom"] = "deprovisioned"
    user["atlassian"] = "deprovisioned"
    user["device_id"] = ""
    user["deprovisioned_at"] = today
    save_users(users)
    log_audit("OFFBOARD", "workplace_automation", email, "SUCCESS",
              f"device_recovered={bool(device_id)}")

    ok(f"Offboarding complete for {email} — all access revoked and device recovered.")


# ---------------------------------------------------------------------------
# Mover workflow
# ---------------------------------------------------------------------------

def move_user(email: str, new_department: str) -> None:
    header(f"Mover: {email} -> {new_department}")

    users = load_users()
    user = next((u for u in users if u["email"] == email), None)
    if not user or user["status"] != "active":
        err(f"Active user {email} not found.")
        return

    old_dept = user["department"]
    info(f"Moving {email} from {old_dept} to {new_department}...")

    info("Step 1/3 — Updating Google Workspace groups and Shared Drives...")
    ok(f"Removed from {old_dept.lower()}-team group | Added to {new_department.lower()}-team group")

    info("Step 2/3 — Updating Slack channels and Atlassian project access...")
    ok(f"Left #{old_dept.lower()}-team | Joined #{new_department.lower()}-team | Jira project access updated")

    info("Step 3/3 — Applying new device compliance policy profile if required...")
    ok(f"Device policy profile unchanged (platform-level policies apply)")

    user["department"] = new_department
    save_users(users)
    log_audit("MOVE", "workplace_automation", email, "SUCCESS",
              f"from={old_dept}, to={new_department}")

    ok(f"Move complete — {email} is now in {new_department}.")


# ---------------------------------------------------------------------------
# Device enrolment
# ---------------------------------------------------------------------------

def enrol_device(device_id: str, hostname: str, platform: str, owner_email: str) -> None:
    header(f"MDM Enrolment: {device_id} ({platform})")

    devices = load_devices()
    policies = load_policies()
    today = datetime.now().strftime("%Y-%m-%d")

    policy_key = "corporate-macos-baseline" if platform.lower() == "macos" else "corporate-windows-baseline"
    policy = policies.get(policy_key, {})

    existing = next((d for d in devices if d["device_id"] == device_id), None)

    info("Step 1/3 — Applying zero-touch provisioning profile...")
    ok(f"ZTD profile applied: {policy.get('zero_touch_profile', 'default')}")

    info("Step 2/3 — Enforcing device compliance policy...")
    checks = {
        "Encryption required": policy.get("require_encryption"),
        "Screen lock required": policy.get("require_screen_lock"),
        "Firewall required": policy.get("require_firewall"),
        "MDM enrolment required": policy.get("require_mdm_enrolled"),
    }
    for check, required in checks.items():
        if required:
            ok(f"  {check}: enforced")

    info("Step 3/3 — Registering device in asset inventory...")
    record = {
        "device_id": device_id,
        "hostname": hostname,
        "platform": platform,
        "owner_email": owner_email,
        "mdm_enrolled": "true",
        "compliance_status": "compliant",
        "os_version": "14.4.1" if platform.lower() == "macos" else "Windows 11 23H2",
        "last_check_in": today,
        "policy_profile": policy_key,
    }
    if existing:
        idx = devices.index(existing)
        devices[idx] = record
    else:
        devices.append(record)
    save_devices(devices)
    log_audit("ENROL_DEVICE", "workplace_automation", device_id, "SUCCESS",
              f"platform={platform}, owner={owner_email}, policy={policy_key}")

    ok(f"Device {device_id} enrolled successfully with policy {policy_key}.")


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def report_users() -> None:
    header("User Directory Report")
    users = load_users()
    active = [u for u in users if u["status"] == "active"]
    offboarded = [u for u in users if u["status"] == "offboarded"]

    print(f"\nTotal users: {len(users)} | Active: {len(active)} | Offboarded: {len(offboarded)}\n")
    print(f"{'Email':<35} {'Name':<20} {'Dept':<15} {'Status':<12} {'Device':<10}")
    print("-" * 95)
    for u in users:
        status_col = f"{GREEN}{u['status']}{RESET}" if u["status"] == "active" else f"{YELLOW}{u['status']}{RESET}"
        print(f"{u['email']:<35} {u['display_name']:<20} {u['department']:<15} {u['status']:<12} {u['device_id'] or '-':<10}")


def report_devices() -> None:
    header("Device Compliance Report")
    devices = load_devices()
    compliant = [d for d in devices if d["compliance_status"] == "compliant"]
    non_compliant = [d for d in devices if d["compliance_status"] not in ("compliant", "wiped")]

    print(f"\nTotal devices: {len(devices)} | Compliant: {len(compliant)} | Non-compliant: {len(non_compliant)}\n")
    print(f"{'Device ID':<12} {'Hostname':<28} {'Platform':<10} {'Owner':<30} {'Compliance':<14} {'MDM':<8}")
    print("-" * 105)
    for d in devices:
        status = d["compliance_status"]
        print(f"{d['device_id']:<12} {d['hostname']:<28} {d['platform']:<10} {d['owner_email'] or '-':<30} {status:<14} {d['mdm_enrolled']:<8}")

    if non_compliant:
        warn(f"\n{len(non_compliant)} device(s) are non-compliant — immediate MDM enrolment required:")
        for d in non_compliant:
            warn(f"  {d['device_id']} ({d['hostname']}) — last check-in: {d['last_check_in']}")


def report_audit() -> None:
    header("Audit Log")
    if not AUDIT_LOG_CSV.exists() or AUDIT_LOG_CSV.stat().st_size == 0:
        info("Audit log is empty.")
        return
    with open(AUDIT_LOG_CSV, newline="") as f:
        rows = list(csv.DictReader(f))
    print(f"\n{len(rows)} audit event(s) recorded.\n")
    print(f"{'Timestamp':<22} {'Action':<15} {'Target':<35} {'Result':<10} {'Detail'}")
    print("-" * 110)
    for row in rows:
        print(f"{row['timestamp']:<22} {row['action']:<15} {row['target']:<35} {row['result']:<10} {row['detail']}")


def report_itsm() -> None:
    header("ITSM Snapshot — Simulated Request Queue")
    tickets = [
        {"id": "INC-001", "type": "Incident", "user": "alice.smith@sandtech.io", "issue": "Google Workspace SSO failure", "status": "Open", "priority": "High"},
        {"id": "REQ-002", "type": "Request", "user": "bob.jones@sandtech.io", "issue": "Slack app install approval", "status": "Resolved", "priority": "Low"},
        {"id": "INC-003", "type": "Incident", "user": "carol.white@sandtech.io", "issue": "MDM enrolment blocked — macOS version", "status": "In Progress", "priority": "Medium"},
        {"id": "REQ-004", "type": "Request", "user": "new.hire@sandtech.io", "issue": "Onboarding device zero-touch provisioning", "status": "Open", "priority": "High"},
    ]
    open_t = [t for t in tickets if t["status"] == "Open"]
    print(f"\nTotal tickets: {len(tickets)} | Open: {len(open_t)} | Resolved: {len(tickets) - len(open_t)}\n")
    print(f"{'ID':<10} {'Type':<10} {'User':<32} {'Issue':<45} {'Status':<12} {'Priority'}")
    print("-" * 120)
    for t in tickets:
        print(f"{t['id']:<10} {t['type']:<10} {t['user']:<32} {t['issue']:<45} {t['status']:<12} {t['priority']}")


def list_resource(resource: str) -> None:
    if resource == "users":
        report_users()
    elif resource == "devices":
        report_devices()
    elif resource == "policies":
        header("Compliance Policies")
        policies = load_policies()
        for name, p in policies.items():
            print(f"\n  Policy: {name}")
            for k, v in p.items():
                print(f"    {k}: {v}")
    else:
        err(f"Unknown resource: {resource}. Choose from: users, devices, policies")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Modern Workplace Automation Suite — Sand Tech Holdings POC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python workplace_automation.py --action onboard --user new.hire@sandtech.io --name "New Hire" --department Engineering --device DEV-003
  python workplace_automation.py --action offboard --user carol.white@sandtech.io
  python workplace_automation.py --action move --user bob.jones@sandtech.io --department Finance
  python workplace_automation.py --action enrol --device DEV-003 --hostname sandtech-new-mac --platform macOS --user alice.smith@sandtech.io
  python workplace_automation.py --report users
  python workplace_automation.py --report devices
  python workplace_automation.py --report audit
  python workplace_automation.py --report itsm
  python workplace_automation.py --list users
  python workplace_automation.py --list policies
        """
    )
    parser.add_argument("--action", choices=["onboard", "offboard", "move", "enrol"],
                        help="Lifecycle action to perform")
    parser.add_argument("--user", help="User email address")
    parser.add_argument("--name", help="User display name (for onboarding)")
    parser.add_argument("--department", help="Department name")
    parser.add_argument("--device", help="Device ID")
    parser.add_argument("--hostname", help="Device hostname (for enrolment)")
    parser.add_argument("--platform", choices=["macOS", "Windows", "iOS", "Android"],
                        help="Device platform")
    parser.add_argument("--report", choices=["users", "devices", "audit", "itsm"],
                        help="Generate a report")
    parser.add_argument("--list", dest="list_resource", choices=["users", "devices", "policies"],
                        help="List a resource")
    return parser.parse_args()


def main():
    ensure_data_dir()
    args = parse_args()

    if args.action == "onboard":
        if not args.user:
            err("--user is required for onboard action")
            sys.exit(1)
        onboard_user(
            email=args.user,
            display_name=args.name or args.user.split("@")[0].replace(".", " ").title(),
            department=args.department or "General",
            device_id=args.device,
        )
    elif args.action == "offboard":
        if not args.user:
            err("--user is required for offboard action")
            sys.exit(1)
        offboard_user(args.user)
    elif args.action == "move":
        if not args.user or not args.department:
            err("--user and --department are required for move action")
            sys.exit(1)
        move_user(args.user, args.department)
    elif args.action == "enrol":
        if not args.device:
            err("--device is required for enrol action")
            sys.exit(1)
        enrol_device(
            device_id=args.device,
            hostname=args.hostname or f"sandtech-{args.device.lower()}",
            platform=args.platform or "macOS",
            owner_email=args.user or "",
        )
    elif args.report:
        report_map = {
            "users": report_users,
            "devices": report_devices,
            "audit": report_audit,
            "itsm": report_itsm,
        }
        report_map[args.report]()
    elif args.list_resource:
        list_resource(args.list_resource)
    else:
        # Default: show a dashboard summary
        header("Modern Workplace Automation Suite — Sand Tech Holdings")
        print("\nDashboard Summary")
        print("-" * 40)
        users = load_users()
        devices = load_devices()
        active_users = [u for u in users if u["status"] == "active"]
        compliant_devices = [d for d in devices if d["compliance_status"] == "compliant"]
        non_compliant = [d for d in devices if d["compliance_status"] == "non-compliant"]
        print(f"  Active users:          {len(active_users)}")
        print(f"  Compliant devices:     {len(compliant_devices)}")
        print(f"  Non-compliant devices: {len(non_compliant)}")
        if non_compliant:
            warn(f"\n  {len(non_compliant)} device(s) require immediate MDM enrolment:")
            for d in non_compliant:
                warn(f"    {d['device_id']} — {d['hostname']} ({d['platform']})")
        print("\nRun with --help for available actions and reports.")


if __name__ == "__main__":
    main()
