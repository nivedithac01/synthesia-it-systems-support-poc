"""
macos_device_manager.py
Simulates macOS MDM / Jamf-style fleet management operations for a
high-growth AI company endpoint environment.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import Dict, List, Optional

# Minimum supported macOS version for compliance
MIN_OS_VERSION = (13, 0)  # macOS Ventura


@dataclass
class Device:
    serial: str
    model: str
    assigned_user: str
    os_version: str  # e.g. "14.4.1"
    enrolled_at: str
    status: str = "active"  # active | decommissioned
    encryption_enabled: bool = True
    sip_enabled: bool = True
    last_check_in: Optional[str] = None


class MacOSDeviceManager:
    """Simulates a Jamf-style MDM controller for a macOS fleet."""

    def __init__(self) -> None:
        self._devices: Dict[str, Device] = {}

    # ------------------------------------------------------------------
    # Enrolment
    # ------------------------------------------------------------------

    def enroll_device(
        self,
        serial: str,
        model: str,
        assigned_user: str,
        os_version: str,
    ) -> Dict:
        """Simulate MDM enrolment of a new macOS device."""
        if serial in self._devices:
            return {"status": "error", "message": f"Device {serial} already enrolled"}

        device = Device(
            serial=serial,
            model=model,
            assigned_user=assigned_user,
            os_version=os_version,
            enrolled_at=datetime.datetime.utcnow().isoformat(),
        )
        self._devices[serial] = device
        return {
            "status": "enrolled",
            "serial": serial,
            "model": model,
            "assigned_user": assigned_user,
            "os_version": os_version,
            "enrolled_at": device.enrolled_at,
        }

    # ------------------------------------------------------------------
    # Compliance
    # ------------------------------------------------------------------

    def check_compliance(self, serial: str) -> Dict:
        """Check whether a device meets configuration baseline requirements."""
        device = self._devices.get(serial)
        if device is None:
            return {"status": "error", "message": f"Device {serial} not found"}

        # Parse OS version
        try:
            parts = [int(x) for x in device.os_version.split(".")[:2]]
            os_tuple = tuple(parts) if len(parts) >= 2 else (parts[0], 0)
        except ValueError:
            os_tuple = (0, 0)

        os_compliant = os_tuple >= MIN_OS_VERSION
        encryption_compliant = device.encryption_enabled
        sip_compliant = device.sip_enabled
        overall = os_compliant and encryption_compliant and sip_compliant

        return {
            "serial": serial,
            "os_version": device.os_version,
            "os_compliant": os_compliant,
            "encryption_enabled": encryption_compliant,
            "sip_enabled": sip_compliant,
            "overall_compliant": overall,
        }

    # ------------------------------------------------------------------
    # Software update
    # ------------------------------------------------------------------

    def run_software_update(self, serial: str) -> Dict:
        """Simulate pushing a software update to a device."""
        device = self._devices.get(serial)
        if device is None:
            return {"status": "error", "message": f"Device {serial} not found"}
        if device.status == "decommissioned":
            return {"status": "error", "message": f"Device {serial} is decommissioned"}

        # Simulate bumping to latest patch
        major_minor = ".".join(device.os_version.split(".")[:2])
        device.os_version = f"{major_minor}.9"  # simulated patch
        device.last_check_in = datetime.datetime.utcnow().isoformat()
        return {
            "status": "update_pushed",
            "serial": serial,
            "new_os_version": device.os_version,
        }

    # ------------------------------------------------------------------
    # Decommission
    # ------------------------------------------------------------------

    def decommission_device(self, serial: str) -> Dict:
        """Simulate offboarding a device from the MDM fleet."""
        device = self._devices.get(serial)
        if device is None:
            return {"status": "error", "message": f"Device {serial} not found"}
        if device.status == "decommissioned":
            return {"status": "error", "message": f"Device {serial} already decommissioned"}

        device.status = "decommissioned"
        device.assigned_user = ""
        return {
            "status": "decommissioned",
            "serial": serial,
            "decommissioned_at": datetime.datetime.utcnow().isoformat(),
        }

    # ------------------------------------------------------------------
    # Fleet summary
    # ------------------------------------------------------------------

    def get_fleet_summary(self) -> Dict:
        """Return compliance statistics across the managed fleet."""
        total = len(self._devices)
        active = sum(1 for d in self._devices.values() if d.status == "active")
        decommissioned = total - active
        compliant = sum(
            1
            for d in self._devices.values()
            if d.status == "active" and self.check_compliance(d.serial).get("overall_compliant")
        )
        return {
            "total_devices": total,
            "active": active,
            "decommissioned": decommissioned,
            "compliant": compliant,
            "non_compliant": active - compliant,
        }
