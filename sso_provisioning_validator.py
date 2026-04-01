"""
sso_provisioning_validator.py — SaaS SSO Provisioning Validator

Validates SAML assertion structure, SCIM endpoint availability, and SSO
integration health across SaaS applications. Helps IT engineers identify
misconfigured or broken SSO integrations before they cause access failures.

Relevant to Synthesia: SSO is enforced across all SaaS apps (Google Workspace,
Slack, Notion, Zoom, GitHub, etc.) via Okta. Broken SAML mappings or expired
SCIM tokens cause login failures that block engineers.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class SSOProtocol(Enum):
    SAML2 = "SAML2"
    OIDC = "OIDC"
    SCIM = "SCIM"


class IntegrationHealth(Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    BROKEN = "broken"
    UNKNOWN = "unknown"


@dataclass
class SAMLAssertion:
    """Represents a parsed SAML 2.0 assertion for validation."""
    issuer: str
    subject_email: str
    audience: str
    not_before: datetime
    not_on_or_after: datetime
    attributes: dict[str, str] = field(default_factory=dict)
    signature_valid: bool = True


@dataclass
class SCIMEndpointConfig:
    base_url: str
    token: str
    supported_schemas: list[str] = field(default_factory=list)
    token_expiry: Optional[datetime] = None

    @property
    def token_expired(self) -> bool:
        if not self.token_expiry:
            return False
        return datetime.utcnow() > self.token_expiry


@dataclass
class SSOIntegration:
    app_name: str
    app_id: str
    protocol: SSOProtocol
    entity_id: Optional[str] = None                 # SAML SP entity ID
    acs_url: Optional[str] = None                    # SAML ACS URL
    scim_config: Optional[SCIMEndpointConfig] = None
    attribute_mapping: dict[str, str] = field(default_factory=dict)
    last_successful_login: Optional[datetime] = None
    error_count_24h: int = 0
    health: IntegrationHealth = IntegrationHealth.UNKNOWN


@dataclass
class ValidationResult:
    app_name: str
    overall_health: IntegrationHealth
    checks: list[dict]
    warnings: list[str]
    errors: list[str]
    remediation_steps: list[str]
    validated_at: datetime = field(default_factory=datetime.utcnow)


class SSOProvisioningValidator:
    """
    Validates SSO and SCIM integrations across registered SaaS applications.
    Checks:
    - SAML assertion structure and attribute completeness
    - SCIM token validity and endpoint schema compliance
    - Required attribute mappings (email, firstName, lastName, department)
    - SSO session health based on error counts
    """

    REQUIRED_SAML_ATTRIBUTES = {"email", "firstName", "lastName", "department"}
    REQUIRED_SCIM_SCHEMAS = [
        "urn:ietf:params:scim:schemas:core:2.0:User",
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
    ]
    EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")

    def __init__(self):
        self._integrations: dict[str, SSOIntegration] = {}

    def register_integration(self, integration: SSOIntegration) -> None:
        self._integrations[integration.app_name] = integration
        logger.info("Registered SSO integration: %s (%s)",
                    integration.app_name, integration.protocol.value)

    def validate_integration(self, app_name: str) -> ValidationResult:
        """Run full validation of a registered SSO integration."""
        integration = self._integrations.get(app_name)
        if not integration:
            return ValidationResult(
                app_name=app_name,
                overall_health=IntegrationHealth.UNKNOWN,
                checks=[],
                warnings=[],
                errors=[f"Integration '{app_name}' not registered."],
                remediation_steps=["Register the integration via register_integration()"],
            )

        checks, warnings, errors, remediation = [], [], [], []

        if integration.protocol == SSOProtocol.SAML2:
            self._validate_saml(integration, checks, warnings, errors, remediation)
        elif integration.protocol == SSOProtocol.SCIM:
            self._validate_scim(integration, checks, warnings, errors, remediation)
        elif integration.protocol == SSOProtocol.OIDC:
            self._validate_oidc(integration, checks, warnings, errors, remediation)

        # Health from error count
        if integration.error_count_24h > 10:
            errors.append(f"High error rate: {integration.error_count_24h} SSO errors in last 24 h")
            remediation.append("Review Okta System Log for error details and check IDP/SP metadata sync")

        # Determine overall health
        if errors:
            overall = IntegrationHealth.BROKEN
        elif warnings:
            overall = IntegrationHealth.DEGRADED
        else:
            overall = IntegrationHealth.HEALTHY

        integration.health = overall
        return ValidationResult(
            app_name=app_name,
            overall_health=overall,
            checks=checks,
            warnings=warnings,
            errors=errors,
            remediation_steps=remediation,
        )

    def validate_saml_assertion(self, assertion: SAMLAssertion) -> dict:
        """Validate a SAML 2.0 assertion against Synthesia's IdP requirements."""
        issues = []
        now = datetime.utcnow()

        # Time validity
        if now < assertion.not_before:
            issues.append(f"Assertion not yet valid (not_before: {assertion.not_before.isoformat()}Z)")
        if now >= assertion.not_on_or_after:
            issues.append(f"Assertion expired (not_on_or_after: {assertion.not_on_or_after.isoformat()}Z)")

        # Signature
        if not assertion.signature_valid:
            issues.append("SAML signature validation failed — possible metadata mismatch")

        # Email format
        if not self.EMAIL_REGEX.match(assertion.subject_email):
            issues.append(f"Invalid email in assertion subject: {assertion.subject_email}")

        # Required attributes
        missing_attrs = self.REQUIRED_SAML_ATTRIBUTES - set(assertion.attributes.keys())
        if missing_attrs:
            issues.append(f"Missing required SAML attributes: {', '.join(sorted(missing_attrs))}")

        return {
            "valid": len(issues) == 0,
            "issuer": assertion.issuer,
            "subject": assertion.subject_email,
            "issues": issues,
        }

    def run_fleet_validation(self) -> dict:
        """Validate all registered integrations and return a summary."""
        results = {}
        healthy, degraded, broken = 0, 0, 0
        for name in self._integrations:
            result = self.validate_integration(name)
            results[name] = {
                "health": result.overall_health.value,
                "errors": len(result.errors),
                "warnings": len(result.warnings),
            }
            if result.overall_health == IntegrationHealth.HEALTHY:    healthy += 1
            elif result.overall_health == IntegrationHealth.DEGRADED: degraded += 1
            else:                                                       broken  += 1

        return {
            "validated_at": datetime.utcnow().isoformat() + "Z",
            "total_integrations": len(self._integrations),
            "healthy": healthy,
            "degraded": degraded,
            "broken": broken,
            "integrations": results,
        }

    # ── Private validators ────────────────────────────────────────────────

    def _validate_saml(self, i: SSOIntegration, checks, warnings, errors, remediation):
        checks.append({"check": "entity_id_set", "pass": bool(i.entity_id)})
        if not i.entity_id:
            errors.append("SAML Entity ID not configured")
            remediation.append("Set SP Entity ID in Okta SAML app settings")

        checks.append({"check": "acs_url_set", "pass": bool(i.acs_url)})
        if not i.acs_url:
            errors.append("Assertion Consumer Service (ACS) URL not configured")
            remediation.append("Set ACS URL in Okta SAML app settings")

        missing = self.REQUIRED_SAML_ATTRIBUTES - set(i.attribute_mapping.keys())
        checks.append({"check": "attribute_mapping_complete",
                        "pass": len(missing) == 0, "missing": list(missing)})
        if missing:
            warnings.append(f"Missing attribute mappings: {', '.join(sorted(missing))}")
            remediation.append(
                f"Add attribute mappings for {', '.join(sorted(missing))} in Okta app profile editor"
            )

    def _validate_scim(self, i: SSOIntegration, checks, warnings, errors, remediation):
        cfg = i.scim_config
        checks.append({"check": "scim_config_present", "pass": cfg is not None})
        if not cfg:
            errors.append("SCIM configuration missing")
            remediation.append("Configure SCIM 2.0 endpoint URL and token in Okta provisioning settings")
            return

        checks.append({"check": "token_not_expired", "pass": not cfg.token_expired})
        if cfg.token_expired:
            errors.append("SCIM bearer token has expired")
            remediation.append("Regenerate SCIM token in the SaaS app and update Okta provisioning settings")

        missing_schemas = set(self.REQUIRED_SCIM_SCHEMAS) - set(cfg.supported_schemas)
        checks.append({"check": "schemas_supported",
                        "pass": len(missing_schemas) == 0, "missing": list(missing_schemas)})
        if missing_schemas:
            warnings.append(f"SCIM endpoint missing schemas: {', '.join(sorted(missing_schemas))}")

    def _validate_oidc(self, i: SSOIntegration, checks, warnings, errors, remediation):
        checks.append({"check": "entity_id_as_client_id", "pass": bool(i.entity_id)})
        if not i.entity_id:
            errors.append("OIDC Client ID not set")
            remediation.append("Configure OIDC client ID in Okta app settings")


def demo():
    validator = SSOProvisioningValidator()

    # Register Slack SAML integration (healthy)
    slack = SSOIntegration(
        app_name="Slack",
        app_id="slack_prod",
        protocol=SSOProtocol.SAML2,
        entity_id="https://slack.com/synthesia",
        acs_url="https://synthesia.slack.com/sso/saml",
        attribute_mapping={
            "email": "user.email",
            "firstName": "user.firstName",
            "lastName": "user.lastName",
            "department": "user.department",
        },
        last_successful_login=datetime.utcnow() - timedelta(minutes=5),
        error_count_24h=0,
    )
    validator.register_integration(slack)

    # Register Notion SCIM integration (token expired)
    notion = SSOIntegration(
        app_name="Notion",
        app_id="notion_prod",
        protocol=SSOProtocol.SCIM,
        scim_config=SCIMEndpointConfig(
            base_url="https://api.notion.com/scim/v2",
            token="expired_token_abc123",
            supported_schemas=[
                "urn:ietf:params:scim:schemas:core:2.0:User",
            ],
            token_expiry=datetime.utcnow() - timedelta(days=5),
        ),
        error_count_24h=3,
    )
    validator.register_integration(notion)

    # Validate fleet
    fleet_report = validator.run_fleet_validation()
    print(f"\nSSO Fleet Validation ({fleet_report['validated_at']})")
    print(f"  Healthy : {fleet_report['healthy']}")
    print(f"  Degraded: {fleet_report['degraded']}")
    print(f"  Broken  : {fleet_report['broken']}")
    for name, summary in fleet_report["integrations"].items():
        print(f"  {name}: {summary['health']} — {summary['errors']} errors, {summary['warnings']} warnings")

    # Validate individual SAML assertion
    assertion = SAMLAssertion(
        issuer="https://synthesia.okta.com",
        subject_email="alice.smith@synthesia.io",
        audience="https://slack.com/synthesia",
        not_before=datetime.utcnow() - timedelta(minutes=2),
        not_on_or_after=datetime.utcnow() + timedelta(minutes=10),
        attributes={
            "email": "alice.smith@synthesia.io",
            "firstName": "Alice",
            "lastName": "Smith",
            "department": "Engineering",
        },
        signature_valid=True,
    )
    result = validator.validate_saml_assertion(assertion)
    print(f"\nSAML assertion valid: {result['valid']}")
    if result["issues"]:
        for issue in result["issues"]:
            print(f"  [ISSUE] {issue}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    demo()
