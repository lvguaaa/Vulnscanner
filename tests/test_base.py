"""实验八：接口层与数据契约的单元测试（base.py）。

覆盖 InjectionPoint / Finding 的字段与默认值、BasePlugin 的抽象约束与
构造注入、请求/响应格式化（含空 reason phrase 与 5000 字符截断）。
"""

import asyncio

import pytest

from vulnscanner.plugins.base import BasePlugin, Finding, InjectionPoint
from vulnscanner.plugins.csrf import CSRFPlugin


def _plugin(make_client, **kwargs):
    return CSRFPlugin(make_client(), **kwargs)


def test_injection_point_defaults():
    ip = InjectionPoint(url="http://target.local/a")
    assert ip.method == "GET"
    assert ip.param_name == ""
    assert ip.param_type == "query"
    assert ip.form_action == ""
    assert ip.form_inputs == []
    assert ip.headers == {}
    assert ip.cookies == {}


def test_injection_point_mutable_defaults_are_independent():
    first = InjectionPoint(url="http://target.local/a")
    second = InjectionPoint(url="http://target.local/b")
    first.form_inputs.append("username")
    first.headers["X-Test"] = "1"
    first.cookies["session"] = "abc"
    assert second.form_inputs == []
    assert second.headers == {}
    assert second.cookies == {}


def test_finding_defaults():
    finding = Finding(vuln_type="csrf", severity="medium")
    assert finding.confidence == 0.8
    assert finding.endpoint == ""
    assert finding.parameter == ""
    assert finding.method == "GET"
    assert finding.payload == ""
    assert finding.payload_variant == ""
    assert finding.request_raw == ""
    assert finding.response_raw == ""
    assert finding.response_evidence == ""
    assert finding.poc == ""
    assert finding.description == ""
    assert finding.remediation == ""


def test_finding_to_dict_maps_all_fourteen_fields():
    finding = Finding(
        vuln_type="csrf",
        severity="low",
        confidence=0.6,
        endpoint="http://target.local/login.php",
        parameter="(cookie)",
        method="GET",
        payload="missing_samesite",
        payload_variant="direct",
        request_raw="GET / HTTP/1.1",
        response_raw="HTTP/1.1 200 OK",
        response_evidence="Cookie 缺少 SameSite 属性",
        poc="Set-Cookie: session=abc",
        description="Cookie 缺少 SameSite",
        remediation="设置 SameSite=Lax",
    )
    assert finding.to_dict() == {
        "type": "csrf",
        "severity": "low",
        "confidence": 0.6,
        "endpoint": "http://target.local/login.php",
        "parameter": "(cookie)",
        "method": "GET",
        "payload": "missing_samesite",
        "payload_variant": "direct",
        "request_raw": "GET / HTTP/1.1",
        "response_raw": "HTTP/1.1 200 OK",
        "response_evidence": "Cookie 缺少 SameSite 属性",
        "poc": "Set-Cookie: session=abc",
        "description": "Cookie 缺少 SameSite",
        "remediation": "设置 SameSite=Lax",
    }


def test_base_plugin_cannot_be_instantiated(make_client):
    with pytest.raises(TypeError):
        BasePlugin(make_client())


def test_base_plugin_constructor_defaults(make_client):
    client = make_client()
    plugin = CSRFPlugin(client)
    assert plugin.client is client
    assert plugin.waf_info == {}
    assert plugin.custom_payloads == []
    plugin.custom_payloads.append("payload-1")
    assert plugin.custom_payloads == ["payload-1"]


def test_base_plugin_keeps_waf_info(make_client):
    waf_info = {"name": "ModSecurity", "bypass_methods": ["case", "comment"]}
    plugin = CSRFPlugin(make_client(), waf_info=waf_info)
    assert plugin.waf_info == waf_info


def test_abstract_check_placeholder_returns_none():
    result = asyncio.run(BasePlugin.check(None, InjectionPoint(url="http://target.local")))
    assert result is None


def test_format_request_get(make_client):
    plugin = _plugin(make_client)
    text = plugin.format_request(
        "GET",
        "http://target.local/a?x=1",
        {"Host": "target.local", "User-Agent": "tester"},
    )
    assert text == (
        "GET http://target.local/a?x=1 HTTP/1.1\n"
        "Host: target.local\n"
        "User-Agent: tester"
    )


def test_format_request_post_with_body(make_client):
    plugin = _plugin(make_client)
    text = plugin.format_request(
        "POST",
        "http://target.local/login",
        {"Content-Type": "application/x-www-form-urlencoded"},
        body="username=admin&password=1",
    )
    assert text == (
        "POST http://target.local/login HTTP/1.1\n"
        "Content-Type: application/x-www-form-urlencoded\n"
        "\n"
        "username=admin&password=1"
    )


def test_format_response_with_reason_and_headers(make_client, response_factory):
    plugin = _plugin(make_client)
    response = response_factory(
        text="<html>ok</html>",
        status_code=200,
        headers={"Content-Type": "text/html", "Set-Cookie": "a=b"},
        reason_phrase="OK",
    )
    assert plugin.format_response(response) == (
        "HTTP/1.1 200 OK\n"
        "Content-Type: text/html\n"
        "Set-Cookie: a=b\n"
        "\n"
        "<html>ok</html>"
    )


def test_format_response_empty_reason_phrase(make_client, response_factory):
    plugin = _plugin(make_client)
    response = response_factory(text="x", status_code=503, reason_phrase="")
    text = plugin.format_response(response)
    assert text.splitlines()[0] == "HTTP/1.1 503 "
    assert text.endswith("\n\nx")


def test_format_response_truncates_text_to_5000(make_client, response_factory):
    plugin = _plugin(make_client)
    response = response_factory(text="a" * 6000)
    body = plugin.format_response(response).split("\n\n", 1)[1]
    assert len(body) == 5000
    assert body == "a" * 5000
