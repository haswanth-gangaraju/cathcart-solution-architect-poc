"""Tests for AWSArchitectureValidator."""
import pytest
from solution_architect_toolkit.aws_architecture_validator import (
    AWSArchitectureValidator, ArchitectureComponent, RiskLevel, WAPillar
)


@pytest.fixture
def validator():
    return AWSArchitectureValidator()


def compliant_storage():
    return ArchitectureComponent(
        name="finance-data-bucket", service_type="storage",
        config={"encryption_enabled": True, "public_access_blocked": True, "versioning_enabled": True},
    )


def compliant_database():
    return ArchitectureComponent(
        name="finance-rds", service_type="database",
        config={"encryption_at_rest": True, "multi_az": True, "automated_backups": True},
    )


def compliant_api():
    return ArchitectureComponent(
        name="finance-api-gw", service_type="api",
        config={"auth_enabled": True, "throttling_enabled": True},
    )


def compliant_messaging():
    return ArchitectureComponent(
        name="order-queue", service_type="messaging",
        config={"dlq_configured": True, "encryption_enabled": True},
    )


def compliant_compute():
    return ArchitectureComponent(
        name="finance-lambda", service_type="compute",
        config={"iam_role_attached": True, "in_vpc": True},
    )


def test_fully_compliant_architecture(validator):
    components = [
        compliant_storage(), compliant_database(), compliant_api(),
        compliant_messaging(), compliant_compute(),
    ]
    result = validator.validate("FinancePlatform", components)
    assert result.critical_count == 0
    assert result.is_production_ready is True


def test_unencrypted_storage_is_critical(validator):
    comp = ArchitectureComponent(
        "bucket", "storage",
        {"encryption_enabled": False, "public_access_blocked": True, "versioning_enabled": True},
    )
    result = validator.validate("test", [comp])
    critical = [f for f in result.findings if f.risk_level == RiskLevel.CRITICAL]
    assert len(critical) >= 1


def test_public_s3_access_is_critical(validator):
    comp = ArchitectureComponent(
        "bucket", "storage",
        {"encryption_enabled": True, "public_access_blocked": False, "versioning_enabled": True},
    )
    result = validator.validate("test", [comp])
    assert result.is_production_ready is False


def test_single_az_database_is_high(validator):
    comp = ArchitectureComponent(
        "rds", "database",
        {"encryption_at_rest": True, "multi_az": False, "automated_backups": True},
    )
    result = validator.validate("test", [comp])
    high = [f for f in result.findings if f.risk_level == RiskLevel.HIGH]
    assert len(high) >= 1


def test_no_db_backups_is_high(validator):
    comp = ArchitectureComponent(
        "rds", "database",
        {"encryption_at_rest": True, "multi_az": True, "automated_backups": False},
    )
    result = validator.validate("test", [comp])
    high = [f for f in result.findings if f.risk_level == RiskLevel.HIGH]
    assert len(high) >= 1


def test_api_no_auth_is_critical(validator):
    comp = ArchitectureComponent(
        "api", "api",
        {"auth_enabled": False, "throttling_enabled": True},
    )
    result = validator.validate("test", [comp])
    assert result.is_production_ready is False


def test_no_dlq_on_messaging_is_high(validator):
    comp = ArchitectureComponent(
        "queue", "messaging",
        {"dlq_configured": False, "encryption_enabled": True},
    )
    result = validator.validate("test", [comp])
    high = [f for f in result.findings if f.risk_level == RiskLevel.HIGH]
    assert len(high) >= 1


def test_component_count_in_result(validator):
    comps = [compliant_storage(), compliant_database()]
    result = validator.validate("test", comps)
    assert result.components_checked == 2


def test_passed_checks_recorded_for_compliant(validator):
    result = validator.validate("test", [compliant_storage()])
    assert len(result.passed_checks) > 0


def test_findings_by_pillar_structure(validator):
    comp = ArchitectureComponent(
        "bucket", "storage",
        {"encryption_enabled": False, "public_access_blocked": False, "versioning_enabled": False},
    )
    result = validator.validate("test", [comp])
    by_pillar = result.findings_by_pillar
    assert WAPillar.SECURITY.value in by_pillar
