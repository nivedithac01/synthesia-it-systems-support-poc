"""Tests for jamf_fleet_health.py"""
import pytest
from datetime import datetime, timedelta
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from jamf_fleet_health import (
    JamfFleetHealthMonitor, MacDevice, LifecycleState, ComplianceStatus
)


def make_device(device_id="D001", compliant=True, stale=False):
    now = datetime.utcnow()
    last_checkin = now - timedelta(days=10 if stale else 1)
    return MacDevice(
        device_id=device_id,
        serial_number=f"SN{device_id}",
        model="MacBook Pro 16-inch (M3 Max)",
        assigned_user="user@synthesia.io",
        department="engineering",
        os_version="14.4.1",
        last_checkin=last_checkin,
        filevault_enabled=compliant,
        gatekeeper_enabled=compliant,
        screen_lock_enabled=compliant,
        os_up_to_date=compliant,
        mdm_profile_installed=True,
        sip_enabled=True,
    )


@pytest.fixture
def monitor():
    return JamfFleetHealthMonitor()


def test_enroll_device(monitor):
    dev = make_device()
    monitor.enroll_device(dev)
    assert monitor.get_device("D001") is not None


def test_compliant_device_status(monitor):
    dev = make_device("D001", compliant=True)
    monitor.enroll_device(dev)
    assert dev.compliance_status == ComplianceStatus.COMPLIANT
    assert dev.compliance_score == 100.0


def test_non_compliant_device_status():
    # compliant=False sets 4 of 6 checks to False (mdm_profile and sip remain True)
    # so compliance_status == PENDING (some pass, some fail), score < 100
    dev = make_device("D002", compliant=False)
    assert dev.compliance_status == ComplianceStatus.PENDING
    assert dev.compliance_score < 100.0


def test_fully_non_compliant_device_status():
    # All 6 checks False => NON_COMPLIANT
    now = datetime.utcnow()
    dev = MacDevice(
        device_id="D999", serial_number="SND999",
        model="MacBook Pro", assigned_user="u@s.io",
        department="it", os_version="14.0",
        last_checkin=now,
        filevault_enabled=False, gatekeeper_enabled=False,
        screen_lock_enabled=False, os_up_to_date=False,
        mdm_profile_installed=False, sip_enabled=False,
    )
    assert dev.compliance_status == ComplianceStatus.NON_COMPLIANT
    assert dev.compliance_score == 0.0


def test_fleet_compliance_scan_all_compliant(monitor):
    for i in range(3):
        monitor.enroll_device(make_device(f"D{i:03d}", compliant=True))
    report = monitor.run_compliance_scan()
    assert report.total_devices == 3
    assert report.compliant_count == 3
    assert report.compliance_pct == 100.0
    assert report.soc2_pass is True


def test_fleet_compliance_scan_with_pending(monitor):
    # compliant=False -> 4/6 checks fail -> PENDING status
    monitor.enroll_device(make_device("D001", compliant=True))
    monitor.enroll_device(make_device("D002", compliant=False))
    report = monitor.run_compliance_scan()
    assert report.pending_count == 1
    assert report.compliance_pct == 50.0
    assert report.soc2_pass is False


def test_stale_device_detection(monitor):
    monitor.enroll_device(make_device("D001", stale=True))
    report = monitor.run_compliance_scan()
    assert "SND001" in report.stale_devices


def test_remediation_fixes_device(monitor):
    dev = make_device("D001", compliant=False)
    monitor.enroll_device(dev)
    result = monitor.remediate_device("D001")
    assert result["success"] is True
    assert len(result["actions_taken"]) > 0
    assert result["new_compliance_score"] > 0


def test_remediation_nonexistent_device(monitor):
    result = monitor.remediate_device("NONEXISTENT")
    assert result["success"] is False


def test_warranty_alert():
    dev = make_device("D001", compliant=True)
    dev.warranty_expiry = datetime.utcnow() + timedelta(days=30)
    assert dev.warranty_expiring_soon is True


def test_asset_lifecycle_report(monitor):
    monitor.enroll_device(make_device("D001"))
    report = monitor.asset_lifecycle_report()
    assert len(report) == 1
    assert report[0]["device_id"] == "D001"
