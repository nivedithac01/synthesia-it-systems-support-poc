"""Tests for google_workspace_admin.py"""
import pytest
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from google_workspace_admin import (
    GoogleWorkspaceAdmin, AccountStatus, LicenceType
)


@pytest.fixture
def admin():
    a = GoogleWorkspaceAdmin(domain="synthesia.io")
    a.create_group("eng@synthesia.io", "Engineering")
    a.create_group("all@synthesia.io", "All Staff")
    return a


def test_create_user(admin):
    result = admin.create_user(
        email="alice@synthesia.io",
        first_name="Alice",
        last_name="Smith",
        org_unit="/Engineering",
    )
    assert result.success is True
    user = admin.get_user("alice@synthesia.io")
    assert user is not None
    assert user.status == AccountStatus.ACTIVE


def test_create_duplicate_user_fails(admin):
    admin.create_user("dup@synthesia.io", "Dup", "User", "/IT")
    result = admin.create_user("dup@synthesia.io", "Dup", "User", "/IT")
    assert result.success is False


def test_create_user_with_groups(admin):
    result = admin.create_user(
        email="bob@synthesia.io",
        first_name="Bob",
        last_name="Jones",
        org_unit="/Engineering",
        groups=["eng@synthesia.io", "all@synthesia.io"],
    )
    assert result.success is True
    user = admin.get_user("bob@synthesia.io")
    assert "eng@synthesia.io" in user.groups


def test_suspend_user(admin):
    admin.create_user("carol@synthesia.io", "Carol", "White", "/HR")
    result = admin.suspend_user("carol@synthesia.io", reason="offboarding")
    assert result.success is True
    user = admin.get_user("carol@synthesia.io")
    assert user.status == AccountStatus.SUSPENDED


def test_delete_requires_suspended(admin):
    admin.create_user("dave@synthesia.io", "Dave", "Green", "/IT")
    # Must suspend first
    result = admin.delete_user("dave@synthesia.io")
    assert result.success is False

    admin.suspend_user("dave@synthesia.io")
    result = admin.delete_user("dave@synthesia.io")
    assert result.success is True
    user = admin.get_user("dave@synthesia.io")
    assert user.status == AccountStatus.DELETED


def test_licence_audit_empty_domain(admin):
    audit = admin.run_licence_audit()
    assert "total_users" in audit
    assert "2sv_compliance_pct" in audit


def test_vault_hold_creation(admin):
    result = admin.create_vault_hold(
        "Legal Hold 2025", ["alice@synthesia.io"], corpus="MAIL"
    )
    assert result.success is True
    assert len(admin._vault_holds) == 1


def test_list_active_users(admin):
    admin.create_user("u1@synthesia.io", "U", "One", "/Engineering")
    admin.create_user("u2@synthesia.io", "U", "Two", "/Engineering")
    admin.suspend_user("u2@synthesia.io")
    active = admin.list_active_users()
    emails = [u.email for u in active]
    assert "u1@synthesia.io" in emails
    assert "u2@synthesia.io" not in emails
