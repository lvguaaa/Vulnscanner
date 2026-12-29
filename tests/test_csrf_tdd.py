"""实验八 TDD 用例：先写测试，再修改 csrf.py 让它们通过。

这些用例最初全部/部分失败（红），暴露出两个真实缺陷：
1. InjectionPoint.method 为小写 "post" 时被前置过滤跳过（漏报）；
2. CSRF 字段存在但 value 为空/空白时被误判为已有有效 Token（漏报）。
修复 csrf.py 后，本文件与其余用例一起通过（绿）。
"""

import asyncio

from vulnscanner.plugins.base import InjectionPoint
from vulnscanner.plugins.csrf import CSRFPlugin

FORM_NO_TOKEN = '<form method="POST" action="/login"><input name="username"></form>'
FORM_EMPTY_TOKEN = (
    '<form method="POST" action="/login">'
    '<input type="hidden" name="csrf_token" value="">'
    '<input name="username"></form>'
)
FORM_BLANK_TOKEN = (
    '<form method="POST" action="/login">'
    '<input type="hidden" name="csrf_token" value="   ">'
    '<input name="username"></form>'
)
FORM_TOKEN_WITHOUT_VALUE = (
    '<form method="POST" action="/login">'
    '<input type="hidden" name="csrf_token">'
    '<input name="username"></form>'
)
FORM_VALID_TOKEN = (
    '<form method="POST" action="/login">'
    '<input type="hidden" name="csrf_token" value="a1b2c3">'
    '<input name="username"></form>'
)


def _post_ip(method: str = "POST") -> InjectionPoint:
    return InjectionPoint(
        url="http://target.local/login.php",
        method=method,
        param_name="username",
        param_type="body",
        form_action="http://target.local/login.php",
    )


def test_lowercase_method_post_is_checked(make_client):
    """method 应大小写不敏感：小写 post 不能被前置过滤跳过"""
    plugin = CSRFPlugin(make_client(page_html=FORM_NO_TOKEN, post_status=403))

    findings = asyncio.run(plugin.check(_post_ip(method="post")))

    assert [f.payload for f in findings] == ["missing_csrf_token"]


def test_empty_csrf_token_value_is_missing(make_client):
    """CSRF 字段存在但 value 为空：应判定为缺少有效 Token"""
    plugin = CSRFPlugin(make_client(page_html=FORM_EMPTY_TOKEN, post_status=403))

    findings = asyncio.run(plugin.check(_post_ip()))

    assert [f.payload for f in findings] == ["missing_csrf_token"]


def test_whitespace_csrf_token_value_is_missing(make_client):
    """仅含空白的 value 不是有效 Token"""
    plugin = CSRFPlugin(make_client(page_html=FORM_BLANK_TOKEN, post_status=403))

    findings = asyncio.run(plugin.check(_post_ip()))

    assert [f.payload for f in findings] == ["missing_csrf_token"]


def test_csrf_input_without_value_attribute_is_missing(make_client):
    """没有 value 属性的 CSRF 隐藏域同样视为无效"""
    plugin = CSRFPlugin(make_client(page_html=FORM_TOKEN_WITHOUT_VALUE, post_status=403))

    findings = asyncio.run(plugin.check(_post_ip()))

    assert [f.payload for f in findings] == ["missing_csrf_token"]


def test_valid_csrf_token_value_still_passes(make_client):
    """有非空 value 的 Token 仍应被识别，不产生误报"""
    plugin = CSRFPlugin(make_client(page_html=FORM_VALID_TOKEN, post_status=403))

    findings = asyncio.run(plugin.check(_post_ip()))

    assert findings == []
