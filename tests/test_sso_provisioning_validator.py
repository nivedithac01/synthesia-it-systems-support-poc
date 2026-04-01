"""Tests for sso_provisioning_validator.py"""
import pytest
from datetime import datetime, timedelta
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sso_provisioning_validator import (
    SSOProvisioningValidator, SSOIntegration, SAMLAssertion, SCIMEndpointConfig,
    SSOProtocol, IntegrationHealth
)


@pytest.fixture
def validator():
    return SSOProvisioningValidator()


def make_saml_integration(error_count=0, missing_attrs=None):
    attrs = {
        "email": "user.email",
        "firstName": "user.firstName",
        "lastName": "user.lastName",
        "department": "user.department",
    }
    if missing_attrs:
        for a in missing_attrs:
            attrs.pop(a, None)
    return SSOIntegration(
        app_name="TestApp",
        app_id="test_001",
        protocol=SSOProtocol.SAML2,
        entity_id="https://testapp.com/sp",
        acs_url="https://testapp.com/acs",
        attribute_mapping=attrs,
        error_count_24h=error_count,
    )


def test_validate_healthy_saml_integration(validator):
    validator.register_integration(make_saml_integration())
    result = validator.validate_integration("TestApp")
    assert result.overall_health == IntegrationHealth.HEALTHY
    assert result.errors == []


def test_validate_missing_attribute_mapping(validator):
    validator.register_integration(make_saml_integration(missing_attrs=["department"]))
    result = validator.validate_integration("TestApp")
    assert result.overall_health == IntegrationHealth.DEGRADED
    assert any("department" in w for w in result.warnings)


def test_validate_missing_entity_id(validator):
    integration = SSOIntegration(
        app_name="BrokenApp",
        app_id="broken_001",
        protocol=SSOProtocol.SAML2,
        entity_id=None,  # missing
        acs_url="https://broken.com/acs",
        attribute_mapping={},
    )
    validator.register_integration(integration)
    result = validator.validate_integration("BrokenApp")
    assert result.overall_health == IntegrationHealth.BROKEN
    assert len(result.errors) > 0


def test_validate_high_error_rate(validator):
    validator.register_integration(make_saml_integration(error_count=15))
    result = validator.validate_integration("TestApp")
    assert result.overall_health == IntegrationHealth.BROKEN


def test_validate_scim_expired_token(validator):
    scim = SSOIntegration(
        app_name="ScimApp",
        app_id="scim_001",
        protocol=SSOProtocol.SCIM,
        scim_config=SCIMEndpointConfig(
            base_url="https://api.scimapp.com/v2",
            token="expired",
            token_expiry=datetime.utcnow() - timedelta(days=1),
            supported_schemas=[
                "urn:ietf:params:scim:schemas:core:2.0:User",
                "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
            ],
        ),
    )
    validator.register_integration(scim)
    result = validator.validate_integration("ScimApp")
    assert result.overall_health == IntegrationHealth.BROKEN
    assert any("expired" in e.lower() for e in result.errors)


def test_saml_assertion_valid(validator):
    assertion = SAMLAssertion(
        issuer="https://synthesia.okta.com",
        subject_email="alice@synthesia.io",
        audience="https://testapp.com/sp",
        not_before=datetime.utcnow() - timedelta(minutes=2),
        not_on_or_after=datetime.utcnow() + timedelta(minutes=10),
        attributes={
            "email": "alice@synthesia.io",
            "firstName": "Alice",
            "lastName": "Smith",
            "department": "Engineering",
        },
        signature_valid=True,
    )
    result = validator.validate_saml_assertion(assertion)
    assert result["valid"] is True
    assert result["issues"] == []


def test_saml_assertion_expired(validator):
    assertion = SAMLAssertion(
        issuer="https://synthesia.okta.com",
        subject_email="alice@synthesia.io",
        audience="https://testapp.com/sp",
        not_before=datetime.utcnow() - timedelta(hours=2),
        not_on_or_after=datetime.utcnow() - timedelta(hours=1),  # expired
        attributes={"email": "alice@synthesia.io", "firstName": "A",
                    "lastName": "S", "department": "Eng"},
        signature_valid=True,
    )
    result = validator.validate_saml_assertion(assertion)
    assert result["valid"] is False
    assert any("expired" in i.lower() for i in result["issues"])


def test_fleet_validation_summary(validator):
    validator.register_integration(make_saml_integration())
    summary = validator.run_fleet_validation()
    assert summary["total_integrations"] == 1
    assert "healthy" in summary


def test_unknown_integration(validator):
    result = validator.validate_integration("DoesNotExist")
    assert result.overall_health == IntegrationHealth.UNKNOWN
