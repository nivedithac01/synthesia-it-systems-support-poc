"""
jamf_fleet_health.py — Jamf macOS Fleet Health Monitor

Demonstrates macOS endpoint management capabilities using Jamf-style MDM API
patterns. Monitors compliance baselines, patch status, FileVault encryption,
Gatekeeper policy, and asset lifecycle state.

Relevant to Synthesia: macOS is the primary OS for the engineering and product
teams. Jamf is the MDM of choice for configuration profile enforcement, software
deployment, and SOC 2 endpoint compliance.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class LifecycleState(Enum):
    PROVISIONING = "provisioning"
    ACTIVE = "active"
    MAINTENANCE = "maintenance"
    DECOMMISSIONED = "decommissioned"


class ComplianceStatus(Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PENDING = "pending"
    UNKNOWN = "unknown"


@dataclass
class MacDevice:
    """Represents a managed macOS device in the Jamf MDM inventory."""
    device_id: str
    serial_number: str
    model: str                          # e.g. "MacBook Pro 16-inch (M3 Max)"
    assigned_user: str
    department: str
    os_version: str                     # e.g. "14.4.1"
    last_checkin: datetime
    lifecycle_state: LifecycleState = LifecycleState.ACTIVE

    # Compliance baseline fields
    filevault_enabled: bool = False
    gatekeeper_enabled: bool = False
    screen_lock_enabled: bool = False
    os_up_to_date: bool = False
    mdm_profile_installed: bool = True
    sip_enabled: bool = True            # System Integrity Protection

    # Asset tracking
    purchase_date: Optional[datetime] = None
    warranty_expiry: Optional[datetime] = None
    asset_tag: str = ""

    @property
    def compliance_status(self) -> ComplianceStatus:
        checks = [
            self.filevault_enabled,
            self.gatekeeper_enabled,
            self.screen_lock_enabled,
            self.os_up_to_date,
            self.mdm_profile_installed,
            self.sip_enabled,
        ]
        if all(checks):
            return ComplianceStatus.COMPLIANT
        if not any(checks):
            return ComplianceStatus.NON_COMPLIANT
        return ComplianceStatus.PENDING

    @property
    def compliance_score(self) -> float:
        checks = [
            self.filevault_enabled,
            self.gatekeeper_enabled,
            self.screen_lock_enabled,
            self.os_up_to_date,
            self.mdm_profile_installed,
            self.sip_enabled,
        ]
        return round(sum(checks) / len(checks) * 100, 1)

    @property
    def is_stale(self) -> bool:
        """Device has not checked in for >7 days."""
        return (datetime.utcnow() - self.last_checkin).days > 7

    @property
    def warranty_expiring_soon(self) -> bool:
        if not self.warranty_expiry:
            return False
        return self.warranty_expiry - datetime.utcnow() < timedelta(days=90)


@dataclass
class FleetHealthReport:
    generated_at: datetime
    total_devices: int
    compliant_count: int
    non_compliant_count: int
    pending_count: int
    stale_devices: list[str]
    compliance_pct: float
    top_failures: dict[str, int]
    warranty_alerts: list[str]
    soc2_pass: bool


class JamfFleetHealthMonitor:
    """
    Monitors macOS fleet compliance and health using Jamf-style MDM patterns.
    Provides compliance baseline enforcement, patch status tracking, and
    asset lifecycle management.

    Baseline policy (Synthesia SOC 2 / CIS macOS Level 1):
    - FileVault disk encryption: required
    - Gatekeeper (app notarisation): required
    - Screen lock (idle timeout ≤15 min): required
    - macOS version: must be within 1 minor release of latest
    - MDM profile: must remain installed
    - System Integrity Protection: must be enabled
    """

    REQUIRED_MIN_OS = "14.0"        # Sonoma minimum
    COMPLIANCE_THRESHOLD = 90.0     # Fleet-wide % to pass SOC 2 check

    def __init__(self):
        self._devices: dict[str, MacDevice] = {}
        logger.info("JamfFleetHealthMonitor initialised")

    def enroll_device(self, device: MacDevice) -> None:
        self._devices[device.device_id] = device
        logger.info("Enrolled device %s (%s)", device.serial_number, device.model)

    def get_device(self, device_id: str) -> Optional[MacDevice]:
        return self._devices.get(device_id)

    def run_compliance_scan(self) -> FleetHealthReport:
        """
        Scan all enrolled devices against the compliance baseline.
        Returns a structured report suitable for SOC 2 audit evidence.
        """
        compliant, non_compliant, pending = 0, 0, 0
        stale = []
        warranty_alerts = []
        failure_counts: dict[str, int] = {
            "filevault_disabled": 0,
            "gatekeeper_disabled": 0,
            "screen_lock_missing": 0,
            "os_outdated": 0,
            "mdm_profile_missing": 0,
            "sip_disabled": 0,
        }

        for dev in self._devices.values():
            status = dev.compliance_status
            if status == ComplianceStatus.COMPLIANT:
                compliant += 1
            elif status == ComplianceStatus.NON_COMPLIANT:
                non_compliant += 1
            else:
                pending += 1

            if dev.is_stale:
                stale.append(dev.serial_number)
            if dev.warranty_expiring_soon:
                warranty_alerts.append(
                    f"{dev.serial_number} ({dev.model}) — expires "
                    f"{dev.warranty_expiry.strftime('%Y-%m-%d') if dev.warranty_expiry else 'unknown'}"
                )

            # Tally failures
            if not dev.filevault_enabled:      failure_counts["filevault_disabled"]    += 1
            if not dev.gatekeeper_enabled:     failure_counts["gatekeeper_disabled"]   += 1
            if not dev.screen_lock_enabled:    failure_counts["screen_lock_missing"]   += 1
            if not dev.os_up_to_date:          failure_counts["os_outdated"]           += 1
            if not dev.mdm_profile_installed:  failure_counts["mdm_profile_missing"]   += 1
            if not dev.sip_enabled:            failure_counts["sip_disabled"]          += 1

        total = len(self._devices)
        compliance_pct = round((compliant / total * 100) if total > 0 else 0.0, 1)
        top_failures = {k: v for k, v in sorted(
            failure_counts.items(), key=lambda x: x[1], reverse=True
        ) if v > 0}

        return FleetHealthReport(
            generated_at=datetime.utcnow(),
            total_devices=total,
            compliant_count=compliant,
            non_compliant_count=non_compliant,
            pending_count=pending,
            stale_devices=stale,
            compliance_pct=compliance_pct,
            top_failures=top_failures,
            warranty_alerts=warranty_alerts,
            soc2_pass=compliance_pct >= self.COMPLIANCE_THRESHOLD,
        )

    def remediate_device(self, device_id: str) -> dict:
        """Simulate MDM push of remediation commands to a non-compliant device."""
        device = self._devices.get(device_id)
        if not device:
            return {"success": False, "message": f"Device {device_id} not found."}

        actions_taken = []
        if not device.filevault_enabled:
            device.filevault_enabled = True
            actions_taken.append("FileVault encryption enabled via MDM profile")
        if not device.gatekeeper_enabled:
            device.gatekeeper_enabled = True
            actions_taken.append("Gatekeeper policy enforced via configuration profile")
        if not device.screen_lock_enabled:
            device.screen_lock_enabled = True
            actions_taken.append("Screen lock timeout set to 15 minutes")
        if not device.sip_enabled:
            actions_taken.append("SIP cannot be re-enabled via MDM — escalated to L2 engineer")

        return {
            "success": True,
            "device_id": device_id,
            "serial": device.serial_number,
            "actions_taken": actions_taken,
            "new_compliance_score": device.compliance_score,
        }

    def asset_lifecycle_report(self) -> list[dict]:
        """Returns asset lifecycle status for all enrolled devices."""
        return [
            {
                "device_id": d.device_id,
                "serial": d.serial_number,
                "model": d.model,
                "user": d.assigned_user,
                "lifecycle_state": d.lifecycle_state.value,
                "compliance_score": d.compliance_score,
                "last_checkin_days_ago": (datetime.utcnow() - d.last_checkin).days,
                "warranty_alert": d.warranty_expiring_soon,
            }
            for d in self._devices.values()
        ]


def demo():
    monitor = JamfFleetHealthMonitor()

    # Enroll sample devices
    now = datetime.utcnow()
    devices = [
        MacDevice(
            device_id="D001", serial_number="C02ZK1ABMD6T",
            model="MacBook Pro 16-inch (M3 Max)", assigned_user="alice.smith@synthesia.io",
            department="engineering", os_version="14.4.1", last_checkin=now - timedelta(hours=2),
            filevault_enabled=True, gatekeeper_enabled=True, screen_lock_enabled=True,
            os_up_to_date=True, mdm_profile_installed=True, sip_enabled=True,
            purchase_date=now - timedelta(days=365),
            warranty_expiry=now + timedelta(days=730),
        ),
        MacDevice(
            device_id="D002", serial_number="C02ZK2ABMD6T",
            model="MacBook Air 13-inch (M2)", assigned_user="bob.jones@synthesia.io",
            department="people", os_version="13.6.0", last_checkin=now - timedelta(days=10),
            filevault_enabled=True, gatekeeper_enabled=False, screen_lock_enabled=False,
            os_up_to_date=False, mdm_profile_installed=True, sip_enabled=True,
            purchase_date=now - timedelta(days=800),
            warranty_expiry=now + timedelta(days=60),
        ),
        MacDevice(
            device_id="D003", serial_number="C02ZK3ABMD6T",
            model="MacBook Pro 14-inch (M3)", assigned_user="carol.white@synthesia.io",
            department="security", os_version="14.4.1", last_checkin=now - timedelta(hours=1),
            filevault_enabled=True, gatekeeper_enabled=True, screen_lock_enabled=True,
            os_up_to_date=True, mdm_profile_installed=True, sip_enabled=True,
            purchase_date=now - timedelta(days=180),
            warranty_expiry=now + timedelta(days=1000),
        ),
    ]
    for d in devices:
        monitor.enroll_device(d)

    # Run compliance scan
    report = monitor.run_compliance_scan()
    print(f"\nFleet Health Report ({report.generated_at.strftime('%Y-%m-%d %H:%M')} UTC)")
    print(f"  Total devices : {report.total_devices}")
    print(f"  Compliant     : {report.compliant_count}")
    print(f"  Non-compliant : {report.non_compliant_count}")
    print(f"  Compliance %  : {report.compliance_pct}%")
    print(f"  SOC 2 pass    : {report.soc2_pass}")
    print(f"  Stale devices : {report.stale_devices}")
    print(f"  Top failures  : {report.top_failures}")
    print(f"  Warranty alerts: {report.warranty_alerts}")

    # Remediate non-compliant device
    remediation = monitor.remediate_device("D002")
    print(f"\nRemediation for D002:")
    for action in remediation["actions_taken"]:
        print(f"  - {action}")
    print(f"  New compliance score: {remediation['new_compliance_score']}%")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    demo()
