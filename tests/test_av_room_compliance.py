"""Tests for av_room_compliance.py"""
import pytest
from datetime import datetime, timedelta
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from av_room_compliance import (
    AVRoomComplianceChecker, ConferenceRoom, AVDevice,
    DeviceType, DeviceStatus, RoomReadiness
)


def make_room(room_id="R001", all_online=True, firmware_ok=True):
    now = datetime.utcnow()
    status = DeviceStatus.ONLINE if all_online else DeviceStatus.OFFLINE
    fw = "5.14.0" if firmware_ok else "5.12.0"
    devices = [
        AVDevice(f"{room_id}-ZR", "Zoom Controller", DeviceType.ZOOM_ROOMS_CONTROLLER,
                 room_id, "192.168.0.1", fw, "5.14.0", status, now - timedelta(minutes=1)),
        AVDevice(f"{room_id}-CAM", "Camera", DeviceType.PTZ_CAMERA,
                 room_id, "192.168.0.2", "2.1.0", "2.1.0",
                 DeviceStatus.ONLINE, now - timedelta(minutes=1)),
        AVDevice(f"{room_id}-AUD", "Audio", DeviceType.AUDIO_PROCESSOR,
                 room_id, "192.168.0.3", "4.7.21", "4.7.21",
                 DeviceStatus.ONLINE, now - timedelta(minutes=1)),
    ]
    room = ConferenceRoom(room_id=room_id, name=f"Room {room_id}",
                          location="London HQ", capacity=10)
    room.devices = devices
    return room


@pytest.fixture
def checker():
    return AVRoomComplianceChecker()


def test_register_room(checker):
    checker.register_room(make_room("R001"))
    status = checker.get_room_status("R001")
    assert status is not None
    assert status["name"] == "Room R001"


def test_room_readiness_all_online(checker):
    checker.register_room(make_room("R001", all_online=True, firmware_ok=True))
    status = checker.get_room_status("R001")
    assert status["readiness"] == "ready"


def test_room_readiness_offline_critical(checker):
    room = make_room("R002", all_online=False, firmware_ok=True)
    checker.register_room(room)
    status = checker.get_room_status("R002")
    assert status["readiness"] == "not_ready"


def test_room_readiness_firmware_issue(checker):
    room = make_room("R003", all_online=True, firmware_ok=False)
    checker.register_room(room)
    assert room.readiness == RoomReadiness.NEEDS_ATTENTION


def test_compliance_scan_all_ok(checker):
    checker.register_room(make_room("R001", all_online=True, firmware_ok=True))
    scan = checker.run_compliance_scan()
    assert scan["compliance_pass"] is True
    assert scan["rooms_ready"] == 1


def test_compliance_scan_with_issues(checker):
    checker.register_room(make_room("R001", all_online=True, firmware_ok=True))
    checker.register_room(make_room("R002", all_online=False, firmware_ok=True))
    scan = checker.run_compliance_scan()
    assert scan["compliance_pass"] is False
    assert len(scan["offline_devices"]) > 0


def test_all_hands_readiness_ready(checker):
    checker.register_room(make_room("R001", all_online=True, firmware_ok=True))
    event_time = datetime.utcnow() + timedelta(hours=1)
    report = checker.generate_all_hands_readiness("Q2 All Hands", event_time)
    assert report.overall_ready is True
    assert "Room R001" in report.ready_rooms


def test_all_hands_readiness_not_ready(checker):
    checker.register_room(make_room("R001", all_online=False, firmware_ok=True))
    event_time = datetime.utcnow() + timedelta(hours=1)
    report = checker.generate_all_hands_readiness("Q2 All Hands", event_time, required_capacity=5)
    assert report.overall_ready is False
    assert len(report.action_items) > 0


def test_update_device_status(checker):
    checker.register_room(make_room("R001", all_online=True, firmware_ok=True))
    result = checker.update_device_status("R001-ZR", DeviceStatus.OFFLINE)
    assert result is True
    status = checker.get_room_status("R001")
    assert "Zoom Controller" in status["offline_devices"]


def test_add_device_to_room(checker):
    room = make_room("R001")
    room.devices = []
    checker.register_room(room)
    now = datetime.utcnow()
    new_device = AVDevice("D-NEW", "New Display", DeviceType.DISPLAY_PANEL,
                          "R001", "192.168.0.10", "3.0.0", "3.0.0",
                          DeviceStatus.ONLINE, now)
    result = checker.add_device_to_room("R001", new_device)
    assert result is True
    assert len(checker._rooms["R001"].devices) == 1
