"""
aws_architecture_validator.py
------------------------------
AWS solution architecture validator aligned with Well-Architected Framework pillars.
Checks component configurations for security, reliability, cost, and operational
excellence compliance for finance and back-office platform architectures.

Demonstrates: AWS architecture design for Cathcart Technology Solution Architect role.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import Enum


class WAPillar(str, Enum):
    SECURITY = "Security"
    RELIABILITY = "Reliability"
    COST_OPTIMISATION = "Cost Optimisation"
    OPERATIONAL_EXCELLENCE = "Operational Excellence"
    PERFORMANCE_EFFICIENCY = "Performance Efficiency"


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class ArchitectureComponent:
    name: str
    service_type: str    # e.g. "compute", "storage", "database", "messaging", "api"
    config: Dict         # component-specific configuration dict


@dataclass
class ArchitectureFinding:
    pillar: WAPillar
    risk_level: RiskLevel
    component: str
    issue: str
    recommendation: str


@dataclass
class ArchitectureValidationResult:
    architecture_name: str
    components_checked: int
    findings: List[ArchitectureFinding] = field(default_factory=list)
    passed_checks: List[str] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.risk_level == RiskLevel.CRITICAL)

    @property
    def is_production_ready(self) -> bool:
        return self.critical_count == 0

    @property
    def findings_by_pillar(self) -> Dict[str, int]:
        result: Dict[str, int] = {}
        for f in self.findings:
            result[f.pillar.value] = result.get(f.pillar.value, 0) + 1
        return result


class AWSArchitectureValidator:
    """
    Validates AWS architecture component configs against Well-Architected
    principles for finance and back-office solution delivery.
    """

    def validate(self, architecture_name: str, components: List[ArchitectureComponent]) -> ArchitectureValidationResult:
        result = ArchitectureValidationResult(
            architecture_name=architecture_name,
            components_checked=len(components),
        )
        for component in components:
            self._validate_component(component, result)
        return result

    def _validate_component(self, comp: ArchitectureComponent, result: ArchitectureValidationResult) -> None:
        stype = comp.service_type.lower()
        if stype == "storage":
            self._check_storage(comp, result)
        elif stype == "database":
            self._check_database(comp, result)
        elif stype == "compute":
            self._check_compute(comp, result)
        elif stype == "api":
            self._check_api(comp, result)
        elif stype == "messaging":
            self._check_messaging(comp, result)

    def _check_storage(self, comp: ArchitectureComponent, result: ArchitectureValidationResult) -> None:
        cfg = comp.config
        if not cfg.get("encryption_enabled", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.SECURITY,
                risk_level=RiskLevel.CRITICAL,
                component=comp.name,
                issue="S3 bucket encryption not enabled.",
                recommendation="Enable SSE-S3 or SSE-KMS on all buckets containing finance data.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: S3 encryption enabled")

        if cfg.get("public_access_blocked") is not True:
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.SECURITY,
                risk_level=RiskLevel.CRITICAL,
                component=comp.name,
                issue="S3 public access not explicitly blocked.",
                recommendation="Enable Block Public Access on all S3 buckets for finance data.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: S3 public access blocked")

        if not cfg.get("versioning_enabled", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.RELIABILITY,
                risk_level=RiskLevel.MEDIUM,
                component=comp.name,
                issue="S3 versioning not enabled.",
                recommendation="Enable versioning for finance data recovery and audit trail.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: S3 versioning enabled")

    def _check_database(self, comp: ArchitectureComponent, result: ArchitectureValidationResult) -> None:
        cfg = comp.config
        if not cfg.get("encryption_at_rest", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.SECURITY,
                risk_level=RiskLevel.CRITICAL,
                component=comp.name,
                issue="RDS/Aurora encryption at rest not enabled.",
                recommendation="Enable storage encryption for all finance database instances.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: DB encryption at rest enabled")

        if not cfg.get("multi_az", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.RELIABILITY,
                risk_level=RiskLevel.HIGH,
                component=comp.name,
                issue="Database not Multi-AZ — single point of failure.",
                recommendation="Enable Multi-AZ for finance databases to meet availability SLAs.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: Multi-AZ enabled")

        if not cfg.get("automated_backups", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.RELIABILITY,
                risk_level=RiskLevel.HIGH,
                component=comp.name,
                issue="Automated backups not configured.",
                recommendation="Enable automated backups with minimum 7-day retention for finance DB.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: automated backups enabled")

    def _check_compute(self, comp: ArchitectureComponent, result: ArchitectureValidationResult) -> None:
        cfg = comp.config
        if not cfg.get("iam_role_attached", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.SECURITY,
                risk_level=RiskLevel.HIGH,
                component=comp.name,
                issue="No IAM role attached — using root credentials or no auth.",
                recommendation="Attach least-privilege IAM role; never use root credentials.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: IAM role attached")

        if not cfg.get("in_vpc", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.SECURITY,
                risk_level=RiskLevel.MEDIUM,
                component=comp.name,
                issue="Compute resource not deployed inside VPC.",
                recommendation="Place compute within private subnets of a VPC for finance workloads.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: deployed in VPC")

    def _check_api(self, comp: ArchitectureComponent, result: ArchitectureValidationResult) -> None:
        cfg = comp.config
        if not cfg.get("auth_enabled", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.SECURITY,
                risk_level=RiskLevel.CRITICAL,
                component=comp.name,
                issue="API Gateway has no authentication configured.",
                recommendation="Require IAM auth, Cognito, or Lambda authoriser on all API endpoints.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: API auth configured")

        if not cfg.get("throttling_enabled", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.COST_OPTIMISATION,
                risk_level=RiskLevel.MEDIUM,
                component=comp.name,
                issue="API throttling not configured — risk of unbounded cost and abuse.",
                recommendation="Configure usage plans and throttle limits on API Gateway stages.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: API throttling configured")

    def _check_messaging(self, comp: ArchitectureComponent, result: ArchitectureValidationResult) -> None:
        cfg = comp.config
        if not cfg.get("dlq_configured", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.RELIABILITY,
                risk_level=RiskLevel.HIGH,
                component=comp.name,
                issue="No Dead Letter Queue (DLQ) configured for messaging component.",
                recommendation="Attach DLQ to SQS queues and EventBridge rules to capture failed messages.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: DLQ configured")

        if not cfg.get("encryption_enabled", False):
            result.findings.append(ArchitectureFinding(
                pillar=WAPillar.SECURITY,
                risk_level=RiskLevel.MEDIUM,
                component=comp.name,
                issue="Messaging component encryption not enabled.",
                recommendation="Enable SQS/SNS server-side encryption with KMS for finance event data.",
            ))
        else:
            result.passed_checks.append(f"{comp.name}: messaging encryption enabled")
