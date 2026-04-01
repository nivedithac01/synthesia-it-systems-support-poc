"""
okta_lifecycle.py — Okta User Lifecycle Automation

Demonstrates SCIM 2.0-style provisioning and deprovisioning workflows aligned
to SOC 2 access control requirements. Simulates Okta API interactions for
onboarding, offboarding, access reviews, and MFA enforcement.

Relevant to Synthesia's IT stack: Okta is the primary identity provider
managing SSO and access to Google Workspace, Slack, Notion, Zoom, and
engineering tooling.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class UserStatus(Enum):
    STAGED = "STAGED"
    PROVISIONED = "PROVISIONED"
    ACTIVE = "ACTIVE"
    DEPROVISIONED = "DEPROVISIONED"
    SUSPENDED = "SUSPENDED"


class MFAStatus(Enum):
    ENROLLED = "ENROLLED"
    NOT_ENROLLED = "NOT_ENROLLED"
    PENDING = "PENDING"


@dataclass
class OktaUser:
    """Represents an Okta user profile."""
    id: str
    login: str
    first_name: str
    last_name: str
    email: str
    department: str
    manager_id: Optional[str] = None
    status: UserStatus = UserStatus.STAGED
    mfa_status: MFAStatus = MFAStatus.NOT_ENROLLED
    groups: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_login: Optional[datetime] = None
    deprovisioned_at: Optional[datetime] = None

    @property
    def display_name(self) -> str:
        return f"{self.first_name} {self.last_name}"

    @property
    def is_stale(self) -> bool:
        """User has not logged in for >90 days — SOC 2 stale account indicator."""
        if self.status != UserStatus.ACTIVE:
            return False
        if self.last_login is None:
            return True
        return (datetime.utcnow() - self.last_login).days > 90


@dataclass
class ProvisioningResult:
    success: bool
    user_id: str
    action: str
    message: str
    timestamp: datetime = field(default_factory=datetime.utcnow)
    audit_log: list[str] = field(default_factory=list)


class OktaLifecycleManager:
    """
    Manages Okta user lifecycle operations:
    - Onboarding: create user, assign groups, trigger MFA enrolment
    - Offboarding: deactivate user, revoke tokens, clear group memberships
    - Access reviews: detect stale accounts, unenforced MFA
    - Reporting: compliance summary for SOC 2 evidence
    """

    def __init__(self, org_domain: str = "synthesia.okta.com"):
        self.org_domain = org_domain
        self._users: dict[str, OktaUser] = {}
        self._audit_log: list[dict] = []
        logger.info("OktaLifecycleManager initialised for org: %s", org_domain)

    # ── Onboarding ────────────────────────────────────────────────────────

    def provision_user(
        self,
        login: str,
        first_name: str,
        last_name: str,
        email: str,
        department: str,
        groups: list[str] | None = None,
        manager_id: str | None = None,
    ) -> ProvisioningResult:
        """
        Provision a new user via SCIM 2.0 POST /Users.
        Assigns to department groups, sets status PROVISIONED, queues MFA enrolment.
        """
        if login in self._users:
            return ProvisioningResult(
                success=False,
                user_id="",
                action="provision",
                message=f"User {login} already exists.",
            )

        user_id = f"00u{abs(hash(login)) % 10**12:012d}"
        user_groups = groups or self._default_groups_for_department(department)

        user = OktaUser(
            id=user_id,
            login=login,
            first_name=first_name,
            last_name=last_name,
            email=email,
            department=department,
            manager_id=manager_id,
            status=UserStatus.PROVISIONED,
            mfa_status=MFAStatus.PENDING,
            groups=user_groups,
        )
        self._users[login] = user
        audit_entries = [
            f"User {user.display_name} ({login}) created with ID {user_id}",
            f"Assigned to groups: {', '.join(user_groups)}",
            "MFA enrolment email queued",
            f"Status set to PROVISIONED at {datetime.utcnow().isoformat()}Z",
        ]
        self._write_audit(login, "PROVISION", audit_entries)
        logger.info("Provisioned user %s (id=%s)", login, user_id)
        return ProvisioningResult(
            success=True,
            user_id=user_id,
            action="provision",
            message=f"User {login} provisioned successfully.",
            audit_log=audit_entries,
        )

    def activate_user(self, login: str) -> ProvisioningResult:
        """Activate a PROVISIONED user after MFA enrolment confirmation."""
        user = self._users.get(login)
        if not user:
            return ProvisioningResult(False, "", "activate", f"User {login} not found.")
        if user.status not in (UserStatus.PROVISIONED, UserStatus.STAGED):
            return ProvisioningResult(
                False, user.id, "activate",
                f"Cannot activate user in status {user.status.value}."
            )
        user.status = UserStatus.ACTIVE
        user.mfa_status = MFAStatus.ENROLLED
        user.last_login = datetime.utcnow()
        entries = [
            f"User {login} activated",
            "MFA status set to ENROLLED",
            f"Status ACTIVE at {datetime.utcnow().isoformat()}Z",
        ]
        self._write_audit(login, "ACTIVATE", entries)
        return ProvisioningResult(True, user.id, "activate",
                                  f"User {login} activated.", audit_log=entries)

    # ── Offboarding ───────────────────────────────────────────────────────

    def deprovision_user(self, login: str, reason: str = "offboarding") -> ProvisioningResult:
        """
        Deprovision a user (SOC 2 AC-2 requirement: remove access within 24 h of departure).
        Steps: deactivate, revoke all tokens, clear group memberships, log audit trail.
        """
        user = self._users.get(login)
        if not user:
            return ProvisioningResult(False, "", "deprovision", f"User {login} not found.")
        if user.status == UserStatus.DEPROVISIONED:
            return ProvisioningResult(False, user.id, "deprovision",
                                      f"User {login} already deprovisioned.")

        removed_groups = list(user.groups)
        user.groups = []
        user.status = UserStatus.DEPROVISIONED
        user.mfa_status = MFAStatus.NOT_ENROLLED
        user.deprovisioned_at = datetime.utcnow()

        entries = [
            f"User {login} deprovisioned — reason: {reason}",
            f"Removed from groups: {', '.join(removed_groups)}",
            "All active sessions and tokens revoked",
            "MFA factors cleared",
            f"Status DEPROVISIONED at {datetime.utcnow().isoformat()}Z",
        ]
        self._write_audit(login, "DEPROVISION", entries)
        logger.info("Deprovisioned user %s", login)
        return ProvisioningResult(True, user.id, "deprovision",
                                  f"User {login} deprovisioned.", audit_log=entries)

    # ── Access Reviews ────────────────────────────────────────────────────

    def run_access_review(self) -> dict:
        """
        Quarterly access review aligned to SOC 2 CC6.1 and ISO 27001 A.9.
        Identifies: stale accounts, users without MFA, deprovisioned but not removed.
        """
        stale_accounts = []
        no_mfa_accounts = []
        over_privileged = []

        for login, user in self._users.items():
            if user.status == UserStatus.ACTIVE:
                if user.is_stale:
                    stale_accounts.append(login)
                if user.mfa_status != MFAStatus.ENROLLED:
                    no_mfa_accounts.append(login)
                if "everyone" in user.groups and len(user.groups) > 5:
                    over_privileged.append(login)

        report = {
            "review_date": datetime.utcnow().isoformat() + "Z",
            "total_active_users": sum(
                1 for u in self._users.values() if u.status == UserStatus.ACTIVE
            ),
            "stale_accounts": stale_accounts,
            "stale_count": len(stale_accounts),
            "no_mfa_accounts": no_mfa_accounts,
            "no_mfa_count": len(no_mfa_accounts),
            "over_privileged_accounts": over_privileged,
            "compliance_pass": len(stale_accounts) == 0 and len(no_mfa_accounts) == 0,
        }
        self._write_audit("SYSTEM", "ACCESS_REVIEW", [
            f"Access review completed: {len(stale_accounts)} stale, "
            f"{len(no_mfa_accounts)} no-MFA, {len(over_privileged)} over-privileged"
        ])
        return report

    def get_user(self, login: str) -> Optional[OktaUser]:
        return self._users.get(login)

    def list_active_users(self) -> list[OktaUser]:
        return [u for u in self._users.values() if u.status == UserStatus.ACTIVE]

    # ── Internals ─────────────────────────────────────────────────────────

    def _default_groups_for_department(self, department: str) -> list[str]:
        base = ["everyone", "google-workspace-users", "zoom-users", "slack-users"]
        dept_map = {
            "engineering": base + ["github-org", "aws-dev", "notion-engineering"],
            "people": base + ["bamboohr-admins", "notion-people", "greenhouse-admins"],
            "security": base + ["okta-admins", "crowdstrike-admins", "notion-security"],
            "it": base + ["okta-admins", "jamf-admins", "google-workspace-admins"],
        }
        return dept_map.get(department.lower(), base)

    def _write_audit(self, actor: str, action: str, entries: list[str]) -> None:
        self._audit_log.append({
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "actor": actor,
            "action": action,
            "entries": entries,
        })


def demo():
    mgr = OktaLifecycleManager()

    # Onboard a new engineer
    result = mgr.provision_user(
        login="alice.smith@synthesia.io",
        first_name="Alice",
        last_name="Smith",
        email="alice.smith@synthesia.io",
        department="engineering",
    )
    print(f"Provision: {result.message}")

    # Activate after MFA enrolment
    result = mgr.activate_user("alice.smith@synthesia.io")
    print(f"Activate: {result.message}")

    # Run access review
    review = mgr.run_access_review()
    print(f"Access review — pass: {review['compliance_pass']}, "
          f"stale: {review['stale_count']}, no-MFA: {review['no_mfa_count']}")

    # Offboard
    result = mgr.deprovision_user("alice.smith@synthesia.io", reason="employee departure")
    print(f"Deprovision: {result.message}")
    for entry in result.audit_log:
        print(f"  [AUDIT] {entry}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    demo()
