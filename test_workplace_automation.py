"""
Tests for Modern Workplace Automation Suite
"""
import csv
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Patch DATA_DIR before import
TEST_DATA_DIR = None


@pytest.fixture(autouse=True)
def temp_data_dir(monkeypatch, tmp_path):
    """Redirect all data files to a temp directory for test isolation."""
    import workplace_automation as wa
    monkeypatch.setattr(wa, "DATA_DIR", tmp_path)
    monkeypatch.setattr(wa, "USERS_CSV", tmp_path / "users.csv")
    monkeypatch.setattr(wa, "DEVICES_CSV", tmp_path / "devices.csv")
    monkeypatch.setattr(wa, "AUDIT_LOG_CSV", tmp_path / "audit_log.csv")
    monkeypatch.setattr(wa, "POLICIES_JSON", tmp_path / "compliance_policies.json")
    wa.ensure_data_dir()
    yield tmp_path


def test_onboard_creates_user():
    """Onboarding a new user should create an active record with all platforms provisioned."""
    import workplace_automation as wa
    wa.onboard_user(
        email="test.user@sandtech.io",
        display_name="Test User",
        department="Engineering",
        device_id=None,
    )
    users = wa.load_users()
    new_user = next((u for u in users if u["email"] == "test.user@sandtech.io"), None)
    assert new_user is not None
    assert new_user["status"] == "active"
    assert new_user["google_workspace"] == "provisioned"
    assert new_user["slack"] == "provisioned"
    assert new_user["zoom"] == "provisioned"
    assert new_user["atlassian"] == "provisioned"


def test_offboard_deactivates_user():
    """Offboarding an active user should mark all platforms as deprovisioned."""
    import workplace_automation as wa
    # First onboard
    wa.onboard_user("leaver@sandtech.io", "Leaver User", "Finance", None)
    # Then offboard
    wa.offboard_user("leaver@sandtech.io")
    users = wa.load_users()
    user = next((u for u in users if u["email"] == "leaver@sandtech.io"), None)
    assert user is not None
    assert user["status"] == "offboarded"
    assert user["google_workspace"] == "deprovisioned"
    assert user["slack"] == "deprovisioned"


def test_device_enrolment_sets_compliance():
    """Enrolling a device should set MDM enrolled and compliance status to compliant."""
    import workplace_automation as wa
    wa.enrol_device(
        device_id="DEV-TEST",
        hostname="sandtech-test-mac",
        platform="macOS",
        owner_email="alice@sandtech.io",
    )
    devices = wa.load_devices()
    device = next((d for d in devices if d["device_id"] == "DEV-TEST"), None)
    assert device is not None
    assert device["mdm_enrolled"] == "true"
    assert device["compliance_status"] == "compliant"
    assert device["policy_profile"] == "corporate-macos-baseline"
