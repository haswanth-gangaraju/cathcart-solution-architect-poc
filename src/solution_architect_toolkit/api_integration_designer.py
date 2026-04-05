"""
api_integration_designer.py
----------------------------
API and integration pattern designer for finance and back-office platform architectures.
Models REST endpoints, event-driven patterns (EventBridge/SQS), middleware routing,
and produces integration design specifications aligned with AWS API Gateway standards.

Demonstrates: API/integration design for Cathcart Technology Solution Architect role.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Optional, Dict
from enum import Enum


class IntegrationPattern(str, Enum):
    REST_SYNC = "REST_SYNC"
    EVENT_DRIVEN = "EVENT_DRIVEN"
    MIDDLEWARE_ROUTING = "MIDDLEWARE_ROUTING"
    BATCH_FILE = "BATCH_FILE"
    WEBHOOK = "WEBHOOK"


class AuthStrategy(str, Enum):
    API_KEY = "API_KEY"
    OAUTH2 = "OAUTH2"
    IAM_ROLE = "IAM_ROLE"
    MUTUAL_TLS = "MUTUAL_TLS"
    NONE = "NONE"


@dataclass
class APIEndpoint:
    path: str
    method: str                  # GET, POST, PUT, PATCH, DELETE
    service: str                 # source service name
    target: str                  # target service name
    pattern: IntegrationPattern
    auth: AuthStrategy
    payload_format: str          # JSON, XML, CSV, binary
    rate_limit_rps: Optional[int] = None
    timeout_ms: int = 30000


@dataclass
class IntegrationSpec:
    integration_name: str
    domain: str                  # e.g. "finance", "supply_chain", "hr"
    endpoints: List[APIEndpoint] = field(default_factory=list)
    event_topics: List[str] = field(default_factory=list)

    @property
    def endpoint_count(self) -> int:
        return len(self.endpoints)

    @property
    def uses_event_driven(self) -> bool:
        return any(e.pattern == IntegrationPattern.EVENT_DRIVEN for e in self.endpoints)


@dataclass
class IntegrationDesignResult:
    integration_name: str
    domain: str
    pattern_summary: Dict[str, int]   # pattern -> count
    auth_methods_used: List[str]
    risk_flags: List[str]
    aws_services_recommended: List[str]
    design_notes: List[str]


class APIIntegrationDesigner:
    """
    Evaluates an integration spec and produces a design recommendation
    including AWS service selection, risk flags, and architecture notes.
    """

    AWS_SERVICE_MAP = {
        IntegrationPattern.REST_SYNC: ["API Gateway (REST)", "Lambda", "ALB"],
        IntegrationPattern.EVENT_DRIVEN: ["EventBridge", "SQS", "SNS", "Lambda"],
        IntegrationPattern.MIDDLEWARE_ROUTING: ["API Gateway (HTTP)", "Lambda", "Step Functions"],
        IntegrationPattern.BATCH_FILE: ["S3", "Lambda", "Glue", "SQS"],
        IntegrationPattern.WEBHOOK: ["API Gateway (HTTP)", "Lambda", "SQS"],
    }

    def design(self, spec: IntegrationSpec) -> IntegrationDesignResult:
        pattern_counts: Dict[str, int] = {}
        auth_methods: set = set()
        risk_flags: List[str] = []
        aws_services: set = set()
        notes: List[str] = []

        for ep in spec.endpoints:
            pattern_counts[ep.pattern.value] = pattern_counts.get(ep.pattern.value, 0) + 1
            auth_methods.add(ep.auth.value)
            for svc in self.AWS_SERVICE_MAP.get(ep.pattern, []):
                aws_services.add(svc)

        self._check_auth_risks(spec.endpoints, risk_flags)
        self._check_timeout_risks(spec.endpoints, risk_flags)
        self._check_rate_limits(spec.endpoints, risk_flags)
        self._build_design_notes(spec, notes, pattern_counts)

        return IntegrationDesignResult(
            integration_name=spec.integration_name,
            domain=spec.domain,
            pattern_summary=pattern_counts,
            auth_methods_used=sorted(auth_methods),
            risk_flags=risk_flags,
            aws_services_recommended=sorted(aws_services),
            design_notes=notes,
        )

    def _check_auth_risks(self, endpoints: List[APIEndpoint], flags: List[str]) -> None:
        no_auth = [ep for ep in endpoints if ep.auth == AuthStrategy.NONE]
        if no_auth:
            flags.append(
                f"{len(no_auth)} endpoint(s) have no authentication — "
                "review before production deployment: "
                f"{[ep.path for ep in no_auth]}"
            )
        api_key_only = [
            ep for ep in endpoints
            if ep.auth == AuthStrategy.API_KEY and ep.pattern == IntegrationPattern.REST_SYNC
        ]
        if api_key_only:
            flags.append(
                f"{len(api_key_only)} REST endpoint(s) use API Key auth only — "
                "consider OAuth2 or mTLS for finance domain integrations."
            )

    def _check_timeout_risks(self, endpoints: List[APIEndpoint], flags: List[str]) -> None:
        high_timeout = [ep for ep in endpoints if ep.timeout_ms > 29000]
        if high_timeout:
            flags.append(
                f"{len(high_timeout)} endpoint(s) approach Lambda 30s limit — "
                "consider async/event-driven patterns for long-running operations."
            )

    def _check_rate_limits(self, endpoints: List[APIEndpoint], flags: List[str]) -> None:
        no_rate_limit = [ep for ep in endpoints if ep.rate_limit_rps is None]
        if no_rate_limit:
            flags.append(
                f"{len(no_rate_limit)} endpoint(s) have no rate limit defined — "
                "required for finance platform APIs to prevent abuse and cost overruns."
            )

    def _build_design_notes(
        self,
        spec: IntegrationSpec,
        notes: List[str],
        pattern_counts: Dict[str, int],
    ) -> None:
        if spec.uses_event_driven:
            notes.append(
                "Event-driven patterns detected — use EventBridge for decoupled integration; "
                "add DLQ (SQS Dead Letter Queue) to all event consumers for resilience."
            )
        if "finance" in spec.domain.lower():
            notes.append(
                "Finance domain: enforce audit logging on all API Gateway endpoints via "
                "CloudWatch Logs and X-Ray tracing for compliance traceability."
            )
        if len(spec.event_topics) > 0:
            notes.append(
                f"Event topics defined: {spec.event_topics}. "
                "Recommend EventBridge schema registry for event contract governance."
            )
        if pattern_counts.get(IntegrationPattern.BATCH_FILE.value, 0) > 0:
            notes.append(
                "Batch file patterns: use S3 event notifications to Lambda/Glue — "
                "avoid polling; enable S3 server-side encryption for finance data files."
            )
