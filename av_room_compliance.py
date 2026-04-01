"""
av_room_compliance.py — AV Room Compliance and Readiness Checker

Monitors conferencing room AV equipment health, firmware compliance, and
all-hands readiness. Ensures that Zoom Rooms, displays, cameras, and audio
systems meet the compliance baseline before key company events.

Relevant to Synthesia: As a remote-first company with hybrid offices in London
and other locations, reliable AV infrastructure is critical for All Hands,
all-company video calls, and daily hybrid collaboration. The IT engineer owns
AV room health and readiness.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class DeviceType(Enum):
    ZOOM_ROOMS_CONTROLLER = "zoom_rooms_controller"
    DISPLAY_PANEL = "display_panel"
    PTZ_CAMERA = "ptz_camera"
    AUDIO_PROCESSOR = "audio_processor"
    ROOM_PC = "room_pc"
    WIRELESS_PRESENTER = "wireless_presenter"


class DeviceStatus(Enum):
    ONLINE = "online"
    OFFLINE = "offline"
    DEGRADED = "degraded"
    MAINTENANCE = "maintenance"


class RoomReadiness(Enum):
    READY = "ready"
    NEEDS_ATTENTION = "needs_attention"
    NOT_READY = "not_ready"


@dataclass
class AVDevice:
    device_id: str
    name: str
    device_type: DeviceType
    room: str
    ip_address: str
    firmware_version: str
    required_firmware: str
    status: DeviceStatus = DeviceStatus.ONLINE
    last_seen: datetime = field(default_factory=datetime.utcnow)
    last_firmware_check: Optional[datetime] = None

    @property
    def firmware_compliant(self) -> bool:
        return self.firmware_version >= self.required_firmware

    @property
    def is_online(self) -> bool:
        return self.status == DeviceStatus.ONLINE

    @property
    def last_seen_minutes_ago(self) -> int:
        return int((datetime.utcnow() - self.last_seen).total_seconds() / 60)


@dataclass
class ConferenceRoom:
    room_id: str
    name: str
    location: str
    capacity: int
    zoom_room_id: Optional[str] = None
    devices: list[AVDevice] = field(default_factory=list)

    @property
    def readiness(self) -> RoomReadiness:
        if not self.devices:
            return RoomReadiness.NOT_READY
        critical_offline = [
            d for d in self.devices
            if d.status != DeviceStatus.ONLINE and
               d.device_type in (DeviceType.ZOOM_ROOMS_CONTROLLER, DeviceType.PTZ_CAMERA,
                                  DeviceType.AUDIO_PROCESSOR)
        ]
        firmware_violations = [d for d in self.devices if not d.firmware_compliant]
        if critical_offline:
            return RoomReadiness.NOT_READY
        if firmware_violations:
            return RoomReadiness.NEEDS_ATTENTION
        return RoomReadiness.READY


@dataclass
class AllHandsReadinessReport:
    event_name: str
    event_time: datetime
    generated_at: datetime
    ready_rooms: list[str]
    attention_rooms: list[str]
    not_ready_rooms: list[str]
    total_capacity_ready: int
    overall_ready: bool
    action_items: list[str]


class AVRoomComplianceChecker:
    """
    Monitors AV room equipment health and generates readiness reports.
    Tracks firmware compliance, device uptime, and all-hands preparation status.
    """

    def __init__(self):
        self._rooms: dict[str, ConferenceRoom] = {}
        logger.info("AVRoomComplianceChecker initialised")

    def register_room(self, room: ConferenceRoom) -> None:
        self._rooms[room.room_id] = room
        logger.info("Registered room: %s (%d devices)", room.name, len(room.devices))

    def add_device_to_room(self, room_id: str, device: AVDevice) -> bool:
        room = self._rooms.get(room_id)
        if not room:
            logger.warning("Room %s not found", room_id)
            return False
        room.devices.append(device)
        return True

    def get_room_status(self, room_id: str) -> Optional[dict]:
        room = self._rooms.get(room_id)
        if not room:
            return None
        offline_devices = [d.name for d in room.devices if d.status != DeviceStatus.ONLINE]
        firmware_issues = [
            f"{d.name}: {d.firmware_version} (required: {d.required_firmware})"
            for d in room.devices if not d.firmware_compliant
        ]
        return {
            "room_id": room_id,
            "name": room.name,
            "location": room.location,
            "capacity": room.capacity,
            "readiness": room.readiness.value,
            "total_devices": len(room.devices),
            "online_devices": sum(1 for d in room.devices if d.is_online),
            "offline_devices": offline_devices,
            "firmware_issues": firmware_issues,
            "zoom_room_id": room.zoom_room_id,
        }

    def run_compliance_scan(self) -> dict:
        """Scan all rooms and devices for compliance and uptime issues."""
        all_devices = []
        for room in self._rooms.values():
            all_devices.extend(room.devices)

        offline = [d.name for d in all_devices if d.status == DeviceStatus.OFFLINE]
        degraded = [d.name for d in all_devices if d.status == DeviceStatus.DEGRADED]
        firmware_non_compliant = [
            f"{d.name} ({d.room}): {d.firmware_version} < {d.required_firmware}"
            for d in all_devices if not d.firmware_compliant
        ]
        stale_checkin = [
            f"{d.name} ({d.room}): last seen {d.last_seen_minutes_ago}m ago"
            for d in all_devices if d.last_seen_minutes_ago > 30
        ]

        return {
            "scan_time": datetime.utcnow().isoformat() + "Z",
            "total_rooms": len(self._rooms),
            "total_devices": len(all_devices),
            "offline_devices": offline,
            "degraded_devices": degraded,
            "firmware_non_compliant": firmware_non_compliant,
            "stale_checkin": stale_checkin,
            "compliance_pass": len(offline) == 0 and len(firmware_non_compliant) == 0,
            "rooms_ready": sum(
                1 for r in self._rooms.values() if r.readiness == RoomReadiness.READY
            ),
        }

    def generate_all_hands_readiness(
        self, event_name: str, event_time: datetime, required_capacity: int = 0
    ) -> AllHandsReadinessReport:
        """Generate a pre-event readiness check report for all-hands or large meetings."""
        ready, attention, not_ready = [], [], []
        action_items = []
        total_ready_capacity = 0

        for room in self._rooms.values():
            r = room.readiness
            if r == RoomReadiness.READY:
                ready.append(room.name)
                total_ready_capacity += room.capacity
            elif r == RoomReadiness.NEEDS_ATTENTION:
                attention.append(room.name)
                firmware_issues = [
                    d for d in room.devices if not d.firmware_compliant
                ]
                for d in firmware_issues:
                    action_items.append(
                        f"Update {d.name} firmware in {room.name}: "
                        f"{d.firmware_version} → {d.required_firmware}"
                    )
            else:
                not_ready.append(room.name)
                offline_critical = [
                    d for d in room.devices
                    if d.status == DeviceStatus.OFFLINE and
                       d.device_type in (DeviceType.ZOOM_ROOMS_CONTROLLER,
                                          DeviceType.PTZ_CAMERA, DeviceType.AUDIO_PROCESSOR)
                ]
                for d in offline_critical:
                    action_items.append(
                        f"Restore {d.name} in {room.name} — device offline (IP: {d.ip_address})"
                    )

        overall_ready = (
            len(not_ready) == 0 and
            (required_capacity == 0 or total_ready_capacity >= required_capacity)
        )

        return AllHandsReadinessReport(
            event_name=event_name,
            event_time=event_time,
            generated_at=datetime.utcnow(),
            ready_rooms=ready,
            attention_rooms=attention,
            not_ready_rooms=not_ready,
            total_capacity_ready=total_ready_capacity,
            overall_ready=overall_ready,
            action_items=action_items,
        )

    def update_device_status(self, device_id: str, status: DeviceStatus) -> bool:
        for room in self._rooms.values():
            for device in room.devices:
                if device.device_id == device_id:
                    device.status = status
                    device.last_seen = datetime.utcnow()
                    return True
        return False


def demo():
    checker = AVRoomComplianceChecker()
    now = datetime.utcnow()

    # London HQ — Board Room
    board_room = ConferenceRoom(
        room_id="LDN-BR-01", name="Board Room", location="London HQ, Floor 4",
        capacity=14, zoom_room_id="ZR_BOARD_01"
    )
    board_room.devices = [
        AVDevice("D-ZR-01", "Zoom Rooms Controller", DeviceType.ZOOM_ROOMS_CONTROLLER,
                 "Board Room", "192.168.1.10", "5.14.0", "5.14.0",
                 DeviceStatus.ONLINE, now - timedelta(minutes=2)),
        AVDevice("D-CAM-01", "Logitech PTZ Pro Camera", DeviceType.PTZ_CAMERA,
                 "Board Room", "192.168.1.11", "2.1.0", "2.1.0",
                 DeviceStatus.ONLINE, now - timedelta(minutes=2)),
        AVDevice("D-AUD-01", "Shure MXA910 Audio Processor", DeviceType.AUDIO_PROCESSOR,
                 "Board Room", "192.168.1.12", "4.7.21", "4.7.21",
                 DeviceStatus.ONLINE, now - timedelta(minutes=3)),
        AVDevice("D-DSP-01", "Samsung 86-inch Display", DeviceType.DISPLAY_PANEL,
                 "Board Room", "192.168.1.13", "3.2.0", "3.2.0",
                 DeviceStatus.ONLINE, now - timedelta(minutes=2)),
    ]
    checker.register_room(board_room)

    # London HQ — Focus Room (has firmware issue)
    focus_room = ConferenceRoom(
        room_id="LDN-FR-01", name="Focus Room A", location="London HQ, Floor 3",
        capacity=4, zoom_room_id="ZR_FOCUS_01"
    )
    focus_room.devices = [
        AVDevice("D-ZR-02", "Zoom Rooms Controller", DeviceType.ZOOM_ROOMS_CONTROLLER,
                 "Focus Room A", "192.168.1.20", "5.12.0", "5.14.0",  # outdated firmware
                 DeviceStatus.ONLINE, now - timedelta(minutes=5)),
        AVDevice("D-CAM-02", "Logitech Brio Camera", DeviceType.PTZ_CAMERA,
                 "Focus Room A", "192.168.1.21", "1.0.12", "1.0.12",
                 DeviceStatus.OFFLINE, now - timedelta(hours=2)),  # offline
    ]
    checker.register_room(focus_room)

    # Compliance scan
    scan = checker.run_compliance_scan()
    print(f"\nAV Compliance Scan ({scan['scan_time']})")
    print(f"  Rooms: {scan['total_rooms']}, Devices: {scan['total_devices']}")
    print(f"  Offline: {scan['offline_devices']}")
    print(f"  Firmware issues: {scan['firmware_non_compliant']}")
    print(f"  Compliance pass: {scan['compliance_pass']}")
    print(f"  Rooms ready: {scan['rooms_ready']}/{scan['total_rooms']}")

    # All Hands readiness
    event_time = now + timedelta(hours=2)
    report = checker.generate_all_hands_readiness("Q2 All Hands", event_time, required_capacity=10)
    print(f"\nAll Hands Readiness: {report.event_name}")
    print(f"  Overall ready: {report.overall_ready}")
    print(f"  Ready rooms: {report.ready_rooms}")
    print(f"  Needs attention: {report.attention_rooms}")
    print(f"  Not ready: {report.not_ready_rooms}")
    print(f"  Action items:")
    for item in report.action_items:
        print(f"    - {item}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    demo()
