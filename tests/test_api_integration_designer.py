"""Tests for APIIntegrationDesigner."""
import pytest
from solution_architect_toolkit.api_integration_designer import (
    APIIntegrationDesigner, IntegrationSpec, APIEndpoint,
    IntegrationPattern, AuthStrategy
)


@pytest.fixture
def designer():
    return APIIntegrationDesigner()


def make_endpoint(path="/api/v1/orders", method="POST",
                  src="ERP", tgt="Finance", pattern=IntegrationPattern.REST_SYNC,
                  auth=AuthStrategy.OAUTH2, fmt="JSON", rps=100, timeout=5000):
    return APIEndpoint(
        path=path, method=method, service=src, target=tgt,
        pattern=pattern, auth=auth, payload_format=fmt,
        rate_limit_rps=rps, timeout_ms=timeout,
    )


def make_spec(name="Finance Integration", domain="finance", endpoints=None, topics=None):
    return IntegrationSpec(
        integration_name=name,
        domain=domain,
        endpoints=endpoints or [make_endpoint()],
        event_topics=topics or [],
    )


def test_basic_rest_design_produces_api_gateway(designer):
    result = designer.design(make_spec())
    assert "API Gateway (REST)" in result.aws_services_recommended


def test_event_driven_endpoint_recommends_eventbridge(designer):
    ep = make_endpoint(pattern=IntegrationPattern.EVENT_DRIVEN)
    spec = make_spec(endpoints=[ep])
    result = designer.design(spec)
    assert "EventBridge" in result.aws_services_recommended


def test_no_auth_endpoint_flags_risk(designer):
    ep = make_endpoint(auth=AuthStrategy.NONE)
    result = designer.design(make_spec(endpoints=[ep]))
    assert any("no authentication" in f for f in result.risk_flags)


def test_api_key_only_finance_rest_flags_risk(designer):
    ep = make_endpoint(auth=AuthStrategy.API_KEY)
    result = designer.design(make_spec(endpoints=[ep]))
    assert any("API Key" in f for f in result.risk_flags)


def test_no_rate_limit_flagged(designer):
    ep = make_endpoint(rps=None)
    result = designer.design(make_spec(endpoints=[ep]))
    assert any("rate limit" in f.lower() for f in result.risk_flags)


def test_high_timeout_flagged(designer):
    ep = make_endpoint(timeout=29500)
    result = designer.design(make_spec(endpoints=[ep]))
    assert any("30s limit" in f or "Lambda" in f for f in result.risk_flags)


def test_finance_domain_adds_compliance_note(designer):
    result = designer.design(make_spec(domain="finance"))
    assert any("audit" in n.lower() or "compliance" in n.lower() for n in result.design_notes)


def test_event_topics_note_generated(designer):
    spec = make_spec(topics=["order.created", "invoice.paid"])
    result = designer.design(spec)
    assert any("EventBridge schema registry" in n for n in result.design_notes)


def test_pattern_summary_counts_correctly(designer):
    endpoints = [
        make_endpoint(pattern=IntegrationPattern.REST_SYNC),
        make_endpoint(path="/events", pattern=IntegrationPattern.EVENT_DRIVEN),
        make_endpoint(path="/events2", pattern=IntegrationPattern.EVENT_DRIVEN),
    ]
    result = designer.design(make_spec(endpoints=endpoints))
    assert result.pattern_summary[IntegrationPattern.REST_SYNC.value] == 1
    assert result.pattern_summary[IntegrationPattern.EVENT_DRIVEN.value] == 2


def test_batch_file_pattern_recommends_s3(designer):
    ep = make_endpoint(pattern=IntegrationPattern.BATCH_FILE)
    result = designer.design(make_spec(endpoints=[ep]))
    assert "S3" in result.aws_services_recommended


def test_integration_spec_uses_event_driven_flag(designer):
    ep_rest = make_endpoint(pattern=IntegrationPattern.REST_SYNC)
    ep_event = make_endpoint(path="/ev", pattern=IntegrationPattern.EVENT_DRIVEN)
    spec_mixed = make_spec(endpoints=[ep_rest, ep_event])
    spec_rest_only = make_spec(endpoints=[ep_rest])
    assert spec_mixed.uses_event_driven is True
    assert spec_rest_only.uses_event_driven is False
