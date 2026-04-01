"""
saas_onboarding.py
Orchestrates end-to-end SaaS onboarding and offboarding for a fast-growing
AI company: Okta, Google Workspace, Slack, and GitHub access provisioning.
"""

from __future__ import annotations

import datetime
from typing import Dict, List


# Default app bundles per department
DEPARTMENT_APPS: Dict[str, List[str]] = {
    "engineering": ["Okta", "Google Workspace", "Slack", "GitHub", "Notion", "Zoom"],
    "product": ["Okta", "Google Workspace", "Slack", "Notion", "Zoom", "Figma"],
    "sales": ["Okta", "Google Workspace", "Slack", "Salesforce", "Zoom"],
    "hr": ["Okta", "Google Workspace", "Slack", "Workday", "Zoom"],
    "default": ["Okta", "Google Workspace", "Slack", "Zoom"],
}


class SaaSOnboardingOrchestrator:
    """Manages SaaS lifecycle provisioning and offboarding for all staff."""

    def __init__(self) -> None:
        # username -> {app: status}
        self._user_access: Dict[str, Dict[str, str]] = {}

    def _get_apps_for_role(self, role: str, department: str) -> List[str]:
        """Determine app list based on department; role can add extras."""
        apps = list(DEPARTMENT_APPS.get(department.lower(), DEPARTMENT_APPS["default"]))
        # Managers get additional admin tools
        if "manager" in role.lower() or "lead" in role.lower():
            extras = ["BambooHR", "Jira Admin"]
            for e in extras:
                if e not in apps:
                    apps.append(e)
        return apps

    # ------------------------------------------------------------------
    # Onboarding
    # ------------------------------------------------------------------

    def onboard_user(self, username: str, role: str, department: str) -> Dict:
        """Provision a new hire across all relevant SaaS platforms."""
        if username in self._user_access:
            return {"status": "error", "message": f"User {username} already onboarded"}

        apps = self._get_apps_for_role(role, department)
        self._user_access[username] = {app: "provisioned" for app in apps}

        return {
            "status": "onboarded",
            "username": username,
            "role": role,
            "department": department,
            "apps_provisioned": apps,
            "onboarded_at": datetime.datetime.utcnow().isoformat(),
        }

    # ------------------------------------------------------------------
    # Offboarding
    # ------------------------------------------------------------------

    def offboard_user(self, username: str) -> Dict:
        """Revoke all SaaS access for a departing user."""
        if username not in self._user_access:
            return {"status": "error", "message": f"User {username} not found"}

        revoked = [app for app, status in self._user_access[username].items() if status != "revoked"]

        for app in self._user_access[username]:
            self._user_access[username][app] = "revoked"

        return {
            "status": "offboarded",
            "username": username,
            "apps_revoked": revoked,
            "offboarded_at": datetime.datetime.utcnow().isoformat(),
        }

    # ------------------------------------------------------------------
    # Checklist
    # ------------------------------------------------------------------

    def generate_onboarding_checklist(self, username: str) -> Dict:
        """Generate a checklist of onboarding steps for a user."""
        if username not in self._user_access:
            return {"status": "error", "message": f"User {username} not found"}

        apps = [app for app, s in self._user_access[username].items() if s == "provisioned"]
        checklist = {
            "username": username,
            "steps": [
                {"step": 1, "task": "Verify Okta SSO login", "complete": "Okta" in apps},
                {"step": 2, "task": "Confirm Google Workspace email active", "complete": "Google Workspace" in apps},
                {"step": 3, "task": "Join Slack workspace and onboarding channels", "complete": "Slack" in apps},
                {"step": 4, "task": "Accept GitHub org invitation", "complete": "GitHub" in apps},
                {"step": 5, "task": "Enrol MFA on Okta", "complete": False},  # always manual
                {"step": 6, "task": "Book macOS device from IT", "complete": False},  # always manual
                {"step": 7, "task": "Complete security awareness training", "complete": False},
            ],
            "generated_at": datetime.datetime.utcnow().isoformat(),
        }
        return checklist

    # ------------------------------------------------------------------
    # Audit
    # ------------------------------------------------------------------

    def audit_saas_access(self, username: str) -> Dict:
        """Return all SaaS app assignments and their current status."""
        if username not in self._user_access:
            return {"status": "error", "message": f"User {username} not found"}

        return {
            "username": username,
            "apps": self._user_access[username],
            "active_count": sum(1 for s in self._user_access[username].values() if s == "provisioned"),
            "revoked_count": sum(1 for s in self._user_access[username].values() if s == "revoked"),
        }
