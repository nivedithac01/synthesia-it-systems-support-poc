"""Tests for okta_lifecycle.py"""
import pytest
from datetime import datetime, timedelta
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from okta_lifecycle import OktaLifecycleManager, UserStatus, MFAStatus


@pytest.fixture
def mgr():
    return OktaLifecycleManager(org_domain="test.okta.com")


@pytest.fixture
def provisioned_user(mgr):
    mgr.provision_user(
        login="test.user@synthesia.io",
        first_name="Test",
        last_name="User",
        email="test.user@synthesia.io",
        department="engineering",
    )
    return mgr


def test_provision_user_success(mgr):
    result = mgr.provision_user(
        login="alice@synthesia.io",
        first_name="Alice",
        last_name="Smith",
        email="alice@synthesia.io",
        department="engineering",
    )
    assert result.success is True
    assert result.user_id != ""
    assert result.action == "provision"


def test_provision_duplicate_fails(provisioned_user):
    result = provisioned_user.provision_user(
        login="test.user@synthesia.io",
        first_name="Test",
        last_name="User",
        email="test.user@synthesia.io",
        department="engineering",
    )
    assert result.success is False


def test_activate_user(provisioned_user):
    result = provisioned_user.activate_user("test.user@synthesia.io")
    assert result.success is True
    user = provisioned_user.get_user("test.user@synthesia.io")
    assert user.status == UserStatus.ACTIVE
    assert user.mfa_status == MFAStatus.ENROLLED


def test_activate_nonexistent_user(mgr):
    result = mgr.activate_user("nobody@synthesia.io")
    assert result.success is False


def test_deprovision_user(provisioned_user):
    provisioned_user.activate_user("test.user@synthesia.io")
    result = provisioned_user.deprovision_user("test.user@synthesia.io", reason="resignation")
    assert result.success is True
    user = provisioned_user.get_user("test.user@synthesia.io")
    assert user.status == UserStatus.DEPROVISIONED
    assert user.groups == []


def test_deprovision_already_deprovisioned(provisioned_user):
    provisioned_user.activate_user("test.user@synthesia.io")
    provisioned_user.deprovision_user("test.user@synthesia.io")
    result = provisioned_user.deprovision_user("test.user@synthesia.io")
    assert result.success is False


def test_access_review_empty(mgr):
    review = mgr.run_access_review()
    assert review["total_active_users"] == 0
    assert review["stale_accounts"] == []
    assert review["compliance_pass"] is True


def test_access_review_no_mfa(mgr):
    mgr.provision_user(
        login="nomfa@synthesia.io",
        first_name="No",
        last_name="MFA",
        email="nomfa@synthesia.io",
        department="engineering",
    )
    # Manually set active without MFA enrolled
    user = mgr.get_user("nomfa@synthesia.io")
    user.status = UserStatus.ACTIVE
    user.mfa_status = MFAStatus.NOT_ENROLLED
    user.last_login = datetime.utcnow()

    review = mgr.run_access_review()
    assert "nomfa@synthesia.io" in review["no_mfa_accounts"]
    assert review["compliance_pass"] is False


def test_audit_log_populated(provisioned_user):
    assert len(provisioned_user._audit_log) >= 1
    assert provisioned_user._audit_log[0]["action"] == "PROVISION"
