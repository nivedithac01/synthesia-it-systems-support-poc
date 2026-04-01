"""
google_workspace_admin.py — Google Workspace Administration Module

Demonstrates Google Workspace Admin SDK-style operations for user management,
group administration, licence hygiene, and Vault hold management.

Relevant to Synthesia: Google Workspace is the primary email, calendar, Drive,
and collaboration platform. Admins manage provisioning, OU structure, shared
drives, group memberships, and licence allocation at scale.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class AccountStatus(Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    ARCHIVED = "archived"
    DELETED = "deleted"


class LicenceType(Enum):
    WORKSPACE_ENTERPRISE_PLUS = "workspace_enterprise_plus"
    WORKSPACE_BUSINESS_STARTER = "workspace_business_starter"
    FRONTLINE_WORKER = "frontline_worker"
    UNASSIGNED = "unassigned"


@dataclass
class WorkspaceUser:
    user_id: str
    email: str
    first_name: str
    last_name: str
    org_unit: str                       # e.g. "/Engineering/Backend"
    status: AccountStatus = AccountStatus.ACTIVE
    licence: LicenceType = LicenceType.WORKSPACE_ENTERPRISE_PLUS
    groups: list[str] = field(default_factory=list)
    shared_drives: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_login: Optional[datetime] = None
    two_step_verified: bool = False
    is_admin: bool = False
    recovery_email: Optional[str] = None


@dataclass
class GroupMembership:
    group_email: str
    group_name: str
    member_emails: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class AdminOperationResult:
    success: bool
    operation: str
    target: str
    message: str
    timestamp: datetime = field(default_factory=datetime.utcnow)


class GoogleWorkspaceAdmin:
    """
    Manages Google Workspace administration operations:
    - User provisioning and deprovisioning
    - Organisational unit management
    - Group membership administration
    - Licence hygiene and optimisation
    - Shared Drive access management
    - Vault hold creation for compliance holds
    - 2-Step Verification enforcement reporting
    """

    def __init__(self, domain: str = "synthesia.io"):
        self.domain = domain
        self._users: dict[str, WorkspaceUser] = {}
        self._groups: dict[str, GroupMembership] = {}
        self._vault_holds: list[dict] = []
        logger.info("GoogleWorkspaceAdmin initialised for domain: %s", domain)

    # ── User Management ───────────────────────────────────────────────────

    def create_user(
        self,
        email: str,
        first_name: str,
        last_name: str,
        org_unit: str,
        licence: LicenceType = LicenceType.WORKSPACE_ENTERPRISE_PLUS,
        groups: list[str] | None = None,
        is_admin: bool = False,
    ) -> AdminOperationResult:
        if email in self._users:
            return AdminOperationResult(False, "create_user", email,
                                        f"User {email} already exists.")

        user_id = f"ws_{abs(hash(email)) % 10**10:010d}"
        user = WorkspaceUser(
            user_id=user_id,
            email=email,
            first_name=first_name,
            last_name=last_name,
            org_unit=org_unit,
            licence=licence,
            groups=groups or [],
            is_admin=is_admin,
        )
        self._users[email] = user

        # Auto-add to relevant groups for the OU
        for group_email in (groups or []):
            self._add_to_group(group_email, email)

        logger.info("Created Workspace user: %s (OU: %s)", email, org_unit)
        return AdminOperationResult(True, "create_user", email,
                                    f"User {email} created in OU {org_unit} with {licence.value} licence.")

    def suspend_user(self, email: str, reason: str = "offboarding") -> AdminOperationResult:
        user = self._users.get(email)
        if not user:
            return AdminOperationResult(False, "suspend_user", email, f"User {email} not found.")
        user.status = AccountStatus.SUSPENDED
        logger.info("Suspended Workspace user: %s (reason: %s)", email, reason)
        return AdminOperationResult(True, "suspend_user", email,
                                    f"User {email} suspended — {reason}.")

    def delete_user(self, email: str, transfer_to: str | None = None) -> AdminOperationResult:
        """
        Delete a Workspace user. Optionally transfer Drive content to another user
        before deletion (required for data retention compliance).
        """
        user = self._users.get(email)
        if not user:
            return AdminOperationResult(False, "delete_user", email, f"User {email} not found.")
        if user.status != AccountStatus.SUSPENDED:
            return AdminOperationResult(False, "delete_user", email,
                                        f"User must be suspended before deletion (currently {user.status.value}).")
        transfer_msg = f" Drive content transferred to {transfer_to}." if transfer_to else ""
        user.status = AccountStatus.DELETED
        # Remove from all groups
        for group in list(user.groups):
            self._remove_from_group(group, email)
        user.groups = []
        logger.info("Deleted Workspace user: %s", email)
        return AdminOperationResult(True, "delete_user", email,
                                    f"User {email} deleted.{transfer_msg}")

    # ── Group Administration ──────────────────────────────────────────────

    def create_group(self, group_email: str, group_name: str,
                     description: str = "") -> AdminOperationResult:
        if group_email in self._groups:
            return AdminOperationResult(False, "create_group", group_email,
                                        f"Group {group_email} already exists.")
        self._groups[group_email] = GroupMembership(
            group_email=group_email,
            group_name=group_name,
            description=description,
        )
        return AdminOperationResult(True, "create_group", group_email,
                                    f"Group {group_email} created.")

    def add_member_to_group(self, group_email: str, member_email: str) -> AdminOperationResult:
        if group_email not in self._groups:
            return AdminOperationResult(False, "add_to_group", group_email,
                                        f"Group {group_email} not found.")
        self._add_to_group(group_email, member_email)
        return AdminOperationResult(True, "add_to_group", group_email,
                                    f"Added {member_email} to {group_email}.")

    def remove_member_from_group(self, group_email: str, member_email: str) -> AdminOperationResult:
        if group_email not in self._groups:
            return AdminOperationResult(False, "remove_from_group", group_email,
                                        f"Group {group_email} not found.")
        self._remove_from_group(group_email, member_email)
        return AdminOperationResult(True, "remove_from_group", group_email,
                                    f"Removed {member_email} from {group_email}.")

    # ── Licence Hygiene ───────────────────────────────────────────────────

    def run_licence_audit(self) -> dict:
        """
        Identify licence waste: suspended users with Enterprise Plus licences,
        inactive users who could be downgraded, unassigned licences.
        """
        suspended_with_premium: list[str] = []
        inactive_premium: list[str] = []
        unverified_2sv: list[str] = []

        for email, user in self._users.items():
            if user.status == AccountStatus.SUSPENDED and \
               user.licence == LicenceType.WORKSPACE_ENTERPRISE_PLUS:
                suspended_with_premium.append(email)
            if user.status == AccountStatus.ACTIVE and \
               not user.two_step_verified and not user.is_admin:
                unverified_2sv.append(email)

        return {
            "audit_date": datetime.utcnow().isoformat() + "Z",
            "total_users": len(self._users),
            "active_users": sum(1 for u in self._users.values()
                                if u.status == AccountStatus.ACTIVE),
            "suspended_with_premium_licence": suspended_with_premium,
            "estimated_monthly_waste_gbp": len(suspended_with_premium) * 18,
            "users_without_2sv": unverified_2sv,
            "2sv_compliance_pct": round(
                (1 - len(unverified_2sv) / max(len(self._users), 1)) * 100, 1
            ),
        }

    # ── Vault Compliance ──────────────────────────────────────────────────

    def create_vault_hold(self, hold_name: str, user_emails: list[str],
                          corpus: str = "MAIL") -> AdminOperationResult:
        """Place a Google Vault litigation or compliance hold on user accounts."""
        hold = {
            "hold_id": f"hold_{abs(hash(hold_name)) % 10**8:08d}",
            "hold_name": hold_name,
            "corpus": corpus,
            "accounts": user_emails,
            "created_at": datetime.utcnow().isoformat() + "Z",
        }
        self._vault_holds.append(hold)
        return AdminOperationResult(True, "create_vault_hold", hold_name,
                                    f"Vault hold '{hold_name}' created for {len(user_emails)} account(s).")

    # ── Reporting ─────────────────────────────────────────────────────────

    def get_user(self, email: str) -> Optional[WorkspaceUser]:
        return self._users.get(email)

    def list_active_users(self) -> list[WorkspaceUser]:
        return [u for u in self._users.values() if u.status == AccountStatus.ACTIVE]

    # ── Internals ─────────────────────────────────────────────────────────

    def _add_to_group(self, group_email: str, member_email: str) -> None:
        if group_email in self._groups:
            if member_email not in self._groups[group_email].member_emails:
                self._groups[group_email].member_emails.append(member_email)
        user = self._users.get(member_email)
        if user and group_email not in user.groups:
            user.groups.append(group_email)

    def _remove_from_group(self, group_email: str, member_email: str) -> None:
        if group_email in self._groups:
            grp = self._groups[group_email]
            if member_email in grp.member_emails:
                grp.member_emails.remove(member_email)
        user = self._users.get(member_email)
        if user and group_email in user.groups:
            user.groups.remove(group_email)


def demo():
    admin = GoogleWorkspaceAdmin()

    # Create groups
    admin.create_group("engineering@synthesia.io", "Engineering", "Engineering team")
    admin.create_group("all-staff@synthesia.io", "All Staff", "All Synthesia employees")

    # Provision new employee
    result = admin.create_user(
        email="dan.lee@synthesia.io",
        first_name="Dan",
        last_name="Lee",
        org_unit="/Engineering/Backend",
        groups=["engineering@synthesia.io", "all-staff@synthesia.io"],
    )
    print(f"Create user: {result.message}")

    # Run licence audit
    audit = admin.run_licence_audit()
    print(f"Licence audit: {audit['active_users']} active users, "
          f"2SV compliance: {audit['2sv_compliance_pct']}%")

    # Offboard: suspend then delete with Drive transfer
    result = admin.suspend_user("dan.lee@synthesia.io", reason="resignation")
    print(f"Suspend: {result.message}")
    result = admin.delete_user("dan.lee@synthesia.io", transfer_to="it-admin@synthesia.io")
    print(f"Delete: {result.message}")

    # Vault hold for compliance
    result = admin.create_vault_hold("Legal Hold Q2 2025", ["alice@synthesia.io"])
    print(f"Vault hold: {result.message}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    demo()
