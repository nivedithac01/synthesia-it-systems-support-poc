"""
okta_manager.py
Simulates Okta identity lifecycle management: SCIM provisioning,
SSO/MFA operations, and access auditing for a SaaS-heavy AI company.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class OktaUser:
    username: str
    email: str
    groups: List[str]
    apps: List[str]
    mfa_methods: List[str]
    status: str = "active"  # active | deprovisioned
    provisioned_at: str = ""

    def __post_init__(self):
        if not self.provisioned_at:
            self.provisioned_at = datetime.datetime.utcnow().isoformat()


class OktaIdentityManager:
    """Simulates Okta SCIM / identity lifecycle operations."""

    def __init__(self) -> None:
        self._users: Dict[str, OktaUser] = {}
        # app -> list of usernames
        self._app_assignments: Dict[str, List[str]] = {}

    # ------------------------------------------------------------------
    # Provisioning
    # ------------------------------------------------------------------

    def provision_user(
        self,
        username: str,
        email: str,
        groups: List[str],
        apps: List[str],
    ) -> Dict:
        """Provision a new SSO user and assign them to groups and apps."""
        if username in self._users:
            return {"status": "error", "message": f"User {username} already exists"}

        user = OktaUser(username=username, email=email, groups=list(groups), apps=list(apps), mfa_methods=[])
        self._users[username] = user

        for app in apps:
            self._app_assignments.setdefault(app, [])
            if username not in self._app_assignments[app]:
                self._app_assignments[app].append(username)

        return {
            "status": "provisioned",
            "username": username,
            "email": email,
            "groups": user.groups,
            "apps": user.apps,
            "provisioned_at": user.provisioned_at,
        }

    # ------------------------------------------------------------------
    # Deprovisioning
    # ------------------------------------------------------------------

    def deprovision_user(self, username: str) -> Dict:
        """Deprovision a user — deactivate all app assignments."""
        user = self._users.get(username)
        if user is None:
            return {"status": "error", "message": f"User {username} not found"}
        if user.status == "deprovisioned":
            return {"status": "error", "message": f"User {username} already deprovisioned"}

        revoked_apps = list(user.apps)

        # Remove from app assignments
        for app in revoked_apps:
            if app in self._app_assignments and username in self._app_assignments[app]:
                self._app_assignments[app].remove(username)

        user.apps = []
        user.groups = []
        user.status = "deprovisioned"

        return {
            "status": "deprovisioned",
            "username": username,
            "revoked_apps": revoked_apps,
            "deprovisioned_at": datetime.datetime.utcnow().isoformat(),
        }

    # ------------------------------------------------------------------
    # MFA
    # ------------------------------------------------------------------

    def mfa_enroll(self, username: str, method: str) -> Dict:
        """Enrol a user in an MFA method (e.g. 'TOTP', 'push', 'WebAuthn')."""
        user = self._users.get(username)
        if user is None:
            return {"status": "error", "message": f"User {username} not found"}
        if user.status == "deprovisioned":
            return {"status": "error", "message": f"User {username} is deprovisioned"}
        if method in user.mfa_methods:
            return {"status": "already_enrolled", "username": username, "method": method}

        user.mfa_methods.append(method)
        return {
            "status": "enrolled",
            "username": username,
            "method": method,
            "all_mfa_methods": user.mfa_methods,
        }

    # ------------------------------------------------------------------
    # Audit
    # ------------------------------------------------------------------

    def audit_access(self, username: str) -> Dict:
        """Return an access audit record for a user."""
        user = self._users.get(username)
        if user is None:
            return {"status": "error", "message": f"User {username} not found"}

        return {
            "username": username,
            "email": user.email,
            "status": user.status,
            "groups": user.groups,
            "apps": user.apps,
            "mfa_methods": user.mfa_methods,
            "provisioned_at": user.provisioned_at,
        }

    # ------------------------------------------------------------------
    # App assignments
    # ------------------------------------------------------------------

    def get_app_assignments(self, app_name: str) -> Dict:
        """Return all active users assigned to an application."""
        users_with_app = self._app_assignments.get(app_name, [])
        # Filter out deprovisioned users
        active_users = [
            u for u in users_with_app
            if self._users.get(u) and self._users[u].status == "active"
        ]
        return {
            "app": app_name,
            "assigned_users": active_users,
            "count": len(active_users),
        }
