"""
tests/test_all.py
Pytest suite for the Synthesia IT Systems & Support Toolkit.
Covers MacOSDeviceManager, OktaIdentityManager, and SaaSOnboardingOrchestrator.
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from macos_device_manager import MacOSDeviceManager
from okta_manager import OktaIdentityManager
from saas_onboarding import SaaSOnboardingOrchestrator


# ===========================================================================
# MacOSDeviceManager tests
# ===========================================================================


class TestMacOSDeviceManager:
    def setup_method(self):
        self.mgr = MacOSDeviceManager()

    def test_enroll_device_success(self):
        result = self.mgr.enroll_device("SN001", "MacBook Pro 14\"", "alice@synthesia.io", "14.4.1")
        assert result["status"] == "enrolled"
        assert result["serial"] == "SN001"
        assert result["assigned_user"] == "alice@synthesia.io"

    def test_enroll_duplicate_returns_error(self):
        self.mgr.enroll_device("SN002", "MacBook Air M2", "bob@synthesia.io", "13.6.0")
        result = self.mgr.enroll_device("SN002", "MacBook Air M2", "bob@synthesia.io", "13.6.0")
        assert result["status"] == "error"

    def test_check_compliance_compliant(self):
        self.mgr.enroll_device("SN003", "MacBook Pro 16\"", "carol@synthesia.io", "14.2.0")
        result = self.mgr.check_compliance("SN003")
        assert result["overall_compliant"] is True
        assert result["os_compliant"] is True
        assert result["encryption_enabled"] is True
        assert result["sip_enabled"] is True

    def test_check_compliance_old_os(self):
        self.mgr.enroll_device("SN004", "MacBook Pro 13\"", "dave@synthesia.io", "12.7.0")
        result = self.mgr.check_compliance("SN004")
        assert result["os_compliant"] is False
        assert result["overall_compliant"] is False

    def test_check_compliance_unknown_serial(self):
        result = self.mgr.check_compliance("UNKNOWN")
        assert result["status"] == "error"

    def test_run_software_update(self):
        self.mgr.enroll_device("SN005", "MacBook Air M3", "eve@synthesia.io", "14.1.0")
        result = self.mgr.run_software_update("SN005")
        assert result["status"] == "update_pushed"
        assert "14.1" in result["new_os_version"]

    def test_decommission_device(self):
        self.mgr.enroll_device("SN006", "MacBook Pro 14\"", "frank@synthesia.io", "14.4.0")
        result = self.mgr.decommission_device("SN006")
        assert result["status"] == "decommissioned"

    def test_decommission_already_decommissioned_returns_error(self):
        self.mgr.enroll_device("SN007", "MacBook Air M2", "grace@synthesia.io", "14.3.0")
        self.mgr.decommission_device("SN007")
        result = self.mgr.decommission_device("SN007")
        assert result["status"] == "error"

    def test_get_fleet_summary(self):
        self.mgr.enroll_device("SN010", "MacBook Pro 14\"", "henry@synthesia.io", "14.4.1")
        self.mgr.enroll_device("SN011", "MacBook Air M3", "ivy@synthesia.io", "14.4.1")
        self.mgr.decommission_device("SN011")
        summary = self.mgr.get_fleet_summary()
        assert summary["total_devices"] == 2
        assert summary["active"] == 1
        assert summary["decommissioned"] == 1


# ===========================================================================
# OktaIdentityManager tests
# ===========================================================================


class TestOktaIdentityManager:
    def setup_method(self):
        self.okta = OktaIdentityManager()

    def test_provision_user_success(self):
        result = self.okta.provision_user(
            "alice", "alice@synthesia.io", ["engineering"], ["Google Workspace", "Slack"]
        )
        assert result["status"] == "provisioned"
        assert result["username"] == "alice"

    def test_provision_duplicate_returns_error(self):
        self.okta.provision_user("bob", "bob@synthesia.io", ["product"], ["Slack"])
        result = self.okta.provision_user("bob", "bob@synthesia.io", ["product"], ["Slack"])
        assert result["status"] == "error"

    def test_deprovision_user(self):
        self.okta.provision_user("carol", "carol@synthesia.io", ["hr"], ["Workday", "Slack"])
        result = self.okta.deprovision_user("carol")
        assert result["status"] == "deprovisioned"
        assert "Slack" in result["revoked_apps"]

    def test_mfa_enroll(self):
        self.okta.provision_user("dave", "dave@synthesia.io", ["engineering"], ["GitHub"])
        result = self.okta.mfa_enroll("dave", "TOTP")
        assert result["status"] == "enrolled"
        assert "TOTP" in result["all_mfa_methods"]

    def test_mfa_enroll_duplicate(self):
        self.okta.provision_user("eve", "eve@synthesia.io", ["sales"], ["Salesforce"])
        self.okta.mfa_enroll("eve", "push")
        result = self.okta.mfa_enroll("eve", "push")
        assert result["status"] == "already_enrolled"

    def test_audit_access(self):
        self.okta.provision_user("frank", "frank@synthesia.io", ["engineering"], ["GitHub", "Slack"])
        result = self.okta.audit_access("frank")
        assert result["username"] == "frank"
        assert "GitHub" in result["apps"]

    def test_get_app_assignments(self):
        self.okta.provision_user("grace", "grace@synthesia.io", ["product"], ["Notion", "Figma"])
        self.okta.provision_user("henry", "henry@synthesia.io", ["product"], ["Notion"])
        result = self.okta.get_app_assignments("Notion")
        assert result["count"] == 2
        assert "grace" in result["assigned_users"]


# ===========================================================================
# SaaSOnboardingOrchestrator tests
# ===========================================================================


class TestSaaSOnboardingOrchestrator:
    def setup_method(self):
        self.orch = SaaSOnboardingOrchestrator()

    def test_onboard_engineering_user(self):
        result = self.orch.onboard_user("alice", "Software Engineer", "engineering")
        assert result["status"] == "onboarded"
        assert "GitHub" in result["apps_provisioned"]
        assert "Slack" in result["apps_provisioned"]

    def test_onboard_duplicate_returns_error(self):
        self.orch.onboard_user("bob", "Product Manager", "product")
        result = self.orch.onboard_user("bob", "Product Manager", "product")
        assert result["status"] == "error"

    def test_offboard_user(self):
        self.orch.onboard_user("carol", "HR Manager", "hr")
        result = self.orch.offboard_user("carol")
        assert result["status"] == "offboarded"
        assert len(result["apps_revoked"]) > 0

    def test_offboard_unknown_user(self):
        result = self.orch.offboard_user("nonexistent")
        assert result["status"] == "error"

    def test_generate_onboarding_checklist(self):
        self.orch.onboard_user("dave", "Data Scientist", "engineering")
        checklist = self.orch.generate_onboarding_checklist("dave")
        assert "steps" in checklist
        assert len(checklist["steps"]) >= 5

    def test_audit_saas_access_after_onboard(self):
        self.orch.onboard_user("eve", "Sales Rep", "sales")
        audit = self.orch.audit_saas_access("eve")
        assert audit["active_count"] > 0
        assert audit["revoked_count"] == 0

    def test_audit_saas_access_after_offboard(self):
        self.orch.onboard_user("frank", "Engineer", "engineering")
        self.orch.offboard_user("frank")
        audit = self.orch.audit_saas_access("frank")
        assert audit["active_count"] == 0
        assert audit["revoked_count"] > 0

    def test_manager_gets_extra_apps(self):
        result = self.orch.onboard_user("grace", "Engineering Lead", "engineering")
        assert "Jira Admin" in result["apps_provisioned"] or "BambooHR" in result["apps_provisioned"]
