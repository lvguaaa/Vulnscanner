"""CSRFPlugin 的回归测试。

覆盖三条检测规则的命中与不命中，以及"非 POST 注入点直接返回"这条
前置过滤分支。插件是 async 的，测试里用 asyncio.run 驱动，避免引入
pytest-asyncio 这一额外依赖。
"""

import asyncio

from vulnscanner.plugins.base import BasePlugin
from vulnscanner.plugins.csrf import CSRFPlugin

HTML_NO_TOKEN = '<form method="POST" action="/login"><input name="username"></form>'
HTML_WITH_TOKEN = (
    '<form method="POST" action="/login">'
    '<input type="hidden" name="csrf_token" value="a1b2c3">'
    '<input name="username"></form>'
)


def test_plugin_implements_base_contract(make_client):
    """插件必须能被当作 BasePlugin 使用（接口契约）"""
    plugin = CSRFPlugin(make_client())
    assert isinstance(plugin, BasePlugin)
    assert (CSRFPlugin.name, CSRFPlugin.vuln_type) == ("csrf", "csrf")


def test_missing_token_hits_two_rules(make_client, post_ip):
    """无 Token 的表单：命中缺 Token + 跨域被接受"""
    plugin = CSRFPlugin(make_client(page_html=HTML_NO_TOKEN))

    findings = asyncio.run(plugin.check(post_ip))

    assert {f.payload for f in findings} == {"missing_csrf_token", "cross_origin_accepted"}
    assert all(f.vuln_type == "csrf" for f in findings)
    assert all(f.endpoint == post_ip.url for f in findings)
    confidence = {f.payload: f.confidence for f in findings}
    assert confidence["missing_csrf_token"] == 0.75
    assert confidence["cross_origin_accepted"] == 0.70
    assert plugin.client.calls == [
        ("GET", post_ip.url),
        ("POST", post_ip.form_action),
    ]


def test_token_present_and_cross_origin_rejected(make_client, post_ip):
    """有 Token 且跨域返回 403：三项规则均不触发"""
    plugin = CSRFPlugin(make_client(page_html=HTML_WITH_TOKEN, post_status=403))

    assert asyncio.run(plugin.check(post_ip)) == []


def test_missing_samesite_cookie(make_client, post_ip):
    """Cookie 缺 SameSite：仅命中低危规则"""
    plugin = CSRFPlugin(
        make_client(
            page_html=HTML_WITH_TOKEN,
            post_status=403,
            set_cookie="sessionid=abc123; Path=/",
        )
    )

    findings = asyncio.run(plugin.check(post_ip))

    assert [f.payload for f in findings] == ["missing_samesite"]
    assert findings[0].severity == "low"
    assert findings[0].confidence == 0.60
    assert findings[0].parameter == "(cookie)"


def test_non_post_injection_point_skipped(make_client, get_ip):
    """非 POST 注入点：直接返回空列表，且不发起任何请求"""
    plugin = CSRFPlugin(make_client(page_html=HTML_NO_TOKEN))

    assert asyncio.run(plugin.check(get_ip)) == []
    assert plugin.client.calls == []


def test_finding_serialization_keeps_all_fields(make_client, post_ip):
    """Finding.to_dict() 必须输出全部 14 个字段，供落库与前端直接消费"""
    plugin = CSRFPlugin(make_client(page_html=HTML_NO_TOKEN))

    findings = asyncio.run(plugin.check(post_ip))
    data = findings[0].to_dict()

    assert len(data) == 14
    assert set(data) == {
        "type", "severity", "confidence", "endpoint", "parameter", "method",
        "payload", "payload_variant", "request_raw", "response_raw",
        "response_evidence", "poc", "description", "remediation",
    }
    assert data["type"] == "csrf"
