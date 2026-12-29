"""实验八：CSRFPlugin 三条规则的正常 / 边界 / 异常场景测试。"""

import asyncio
import re

import pytest

from vulnscanner.plugins.base import InjectionPoint
from vulnscanner.plugins.csrf import CSRFPlugin

HTML_NO_TOKEN = '<form method="POST" action="/login"><input name="username"></form>'
HTML_TOKEN = (
    '<form method="POST" action="/login">'
    '<input type="hidden" name="csrf_token" value="a1b2c3">'
    '<input name="username"></form>'
)


def _run(plugin, ip):
    return asyncio.run(plugin.check(ip))


def _post_ip(method="POST", form_action="http://target.local/login.php"):
    return InjectionPoint(
        url="http://target.local/login.php",
        method=method,
        param_name="username",
        param_type="body",
        form_action=form_action,
    )


def test_post_without_form_action_returns_empty_without_requests(make_client):
    plugin = CSRFPlugin(make_client(page_html=HTML_NO_TOKEN))
    findings = _run(plugin, _post_ip(form_action=""))
    assert findings == []
    assert plugin.client.calls == []


def test_get_form_is_not_treated_as_post_form(make_client):
    html = '<form method="get" action="/search"><input name="q"></form>'
    plugin = CSRFPlugin(make_client(page_html=html, post_status=403))
    findings = _run(plugin, _post_ip())
    assert findings == []
    assert plugin.client.calls[0] == ("GET", "http://target.local/login.php")


def test_form_without_method_attribute_is_ignored(make_client):
    html = '<form action="/login"><input name="username"></form>'
    plugin = CSRFPlugin(make_client(page_html=html, post_status=403))
    assert _run(plugin, _post_ip()) == []


def test_uppercase_post_form_method_is_checked(make_client):
    html = '<form method="PoSt" action="/login"><input name="username"></form>'
    plugin = CSRFPlugin(make_client(page_html=html, post_status=403))
    findings = _run(plugin, _post_ip())
    assert [f.payload for f in findings] == ["missing_csrf_token"]


def test_multiple_missing_token_forms_produce_multiple_findings(make_client):
    html = (
        '<form method="POST" action="/login"><input name="username"></form>'
        '<form method="POST" action="/register"><input name="email"></form>'
    )
    plugin = CSRFPlugin(make_client(page_html=html, post_status=403))
    findings = _run(plugin, _post_ip())
    assert len(findings) == 2
    assert [f.payload for f in findings] == ["missing_csrf_token", "missing_csrf_token"]
    assert all(f.parameter == "(form)" for f in findings)
    assert any('action=/login' in f.response_evidence for f in findings)
    assert any('action=/register' in f.response_evidence for f in findings)


@pytest.mark.parametrize(
    "field_name",
    [
        "csrf_token",
        "_csrf",
        "_token",
        "authenticity_token",
        "xsrf",
        "__RequestVerificationToken",
        "nonce",
        "CSRF",
    ],
)
def test_all_supported_csrf_field_names_are_recognized(make_client, field_name):
    html = (
        '<form method="POST" action="/login">'
        f'<input type="hidden" name="{field_name}" value="abc">'
        '<input name="username"></form>'
    )
    plugin = CSRFPlugin(make_client(page_html=html, post_status=403))
    assert _run(plugin, _post_ip()) == []


def test_token_on_non_hidden_input_is_still_recognized(make_client):
    html = (
        '<form method="POST" action="/login">'
        '<input type="text" name="csrf_token" value="abc">'
        '<input name="username"></form>'
    )
    plugin = CSRFPlugin(make_client(page_html=html, post_status=403))
    assert _run(plugin, _post_ip()) == []


def test_missing_token_finding_fields(make_client):
    plugin = CSRFPlugin(make_client(page_html=HTML_NO_TOKEN, post_status=403))
    findings = _run(plugin, _post_ip())
    finding = findings[0]
    assert finding.vuln_type == "csrf"
    assert finding.severity == "medium"
    assert finding.confidence == 0.75
    assert finding.endpoint == "http://target.local/login.php"
    assert finding.parameter == "(form)"
    assert finding.method == "POST"
    assert finding.payload == "missing_csrf_token"
    assert finding.payload_variant == "direct"
    assert "action=/login" in finding.response_evidence
    assert "POST" in finding.poc
    assert finding.description
    assert finding.remediation


@pytest.mark.parametrize(
    "set_cookie",
    [
        "sessionid=abc123; Path=/; SameSite=Strict",
        "sessionid=abc123; Path=/; samesite=Lax",
    ],
)
def test_samesite_present_suppresses_low_finding(make_client, set_cookie):
    plugin = CSRFPlugin(
        make_client(page_html=HTML_TOKEN, post_status=403, set_cookie=set_cookie)
    )
    assert _run(plugin, _post_ip()) == []


def test_missing_samesite_finding_fields(make_client):
    plugin = CSRFPlugin(
        make_client(page_html=HTML_TOKEN, post_status=403, set_cookie="sessionid=abc123; Path=/")
    )
    findings = _run(plugin, _post_ip())
    assert [f.payload for f in findings] == ["missing_samesite"]
    finding = findings[0]
    assert finding.vuln_type == "csrf"
    assert finding.severity == "low"
    assert finding.confidence == 0.60
    assert finding.endpoint == "http://target.local/login.php"
    assert finding.parameter == "(cookie)"
    assert finding.method == "GET"
    assert finding.payload_variant == "direct"
    assert finding.response_evidence == "Cookie 缺少 SameSite 属性"
    assert finding.poc.startswith("Set-Cookie: sessionid=abc123")
    assert finding.description
    assert finding.remediation


def test_missing_samesite_and_origin_200_both_reported(make_client):
    plugin = CSRFPlugin(
        make_client(page_html=HTML_TOKEN, post_status=200, set_cookie="sessionid=abc123; Path=/")
    )
    findings = _run(plugin, _post_ip())
    assert [f.payload for f in findings] == ["missing_samesite", "cross_origin_accepted"]


def test_cross_origin_finding_fields(make_client):
    plugin = CSRFPlugin(make_client(page_html=HTML_TOKEN, post_status=200))
    findings = _run(plugin, _post_ip())
    assert [f.payload for f in findings] == ["cross_origin_accepted"]
    finding = findings[0]
    assert finding.vuln_type == "csrf"
    assert finding.severity == "medium"
    assert finding.confidence == 0.70
    assert finding.endpoint == "http://target.local/login.php"
    assert finding.parameter == "(origin)"
    assert finding.method == "POST"
    assert finding.payload_variant == "direct"
    assert "evil.com" in finding.response_evidence
    assert "curl -X POST" in finding.poc
    assert finding.description
    assert finding.remediation


@pytest.mark.parametrize("status", [201, 302, 403, 500])
def test_cross_origin_non_200_is_not_flagged(make_client, status):
    plugin = CSRFPlugin(make_client(page_html=HTML_TOKEN, post_status=status))
    assert _run(plugin, _post_ip()) == []


def test_post_request_carries_form_field_and_evil_origin(make_client):
    plugin = CSRFPlugin(make_client(page_html=HTML_TOKEN, post_status=403))
    _run(plugin, _post_ip())
    assert plugin.client.calls == [
        ("GET", "http://target.local/login.php"),
        ("POST", "http://target.local/login.php"),
    ]
    kwargs = plugin.client.post_kwargs
    assert kwargs["data"] == {"username": "test"}
    assert kwargs["headers"] == {
        "Origin": "https://evil.com",
        "Referer": "https://evil.com/fake",
    }


def test_empty_page_with_200_cross_origin_detected(make_client):
    plugin = CSRFPlugin(make_client(page_html="", post_status=200))
    findings = _run(plugin, _post_ip())
    assert [f.payload for f in findings] == ["cross_origin_accepted"]


def test_get_exception_is_swallowed_and_returns_empty(make_client):
    plugin = CSRFPlugin(make_client(page_html=HTML_NO_TOKEN, fail_get=True))
    assert _run(plugin, _post_ip()) == []


def test_post_exception_keeps_findings_collected_before_error(make_client):
    plugin = CSRFPlugin(make_client(page_html=HTML_NO_TOKEN, fail_post=True))
    findings = _run(plugin, _post_ip())
    assert [f.payload for f in findings] == ["missing_csrf_token"]


def test_form_action_is_used_for_post_when_different_from_page_url(make_client):
    plugin = CSRFPlugin(make_client(page_html=HTML_TOKEN, post_status=403))
    ip = _post_ip(form_action="http://target.local/do-login")
    _run(plugin, ip)
    assert plugin.client.calls == [
        ("GET", "http://target.local/login.php"),
        ("POST", "http://target.local/do-login"),
    ]
