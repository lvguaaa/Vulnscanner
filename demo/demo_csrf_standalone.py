"""CSRF 插件的独立运行演示（不依赖 pytest）。

用法：
    python demo/demo_csrf_standalone.py

脚本用 FakeClient 替代真实的 httpx.AsyncClient，因此不需要启动 Web 服务、
不需要数据库与 Redis，即可直接观察插件的判定过程。退出码 0 表示全部断言
通过，非 0 表示有场景不符合预期。
"""

import asyncio
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vulnscanner.plugins.base import InjectionPoint  # noqa: E402
from vulnscanner.plugins.csrf import CSRFPlugin  # noqa: E402


@dataclass
class FakeResponse:
    text: str = ""
    status_code: int = 200
    headers: dict = field(default_factory=dict)
    reason_phrase: str = "OK"


class FakeClient:
    """httpx.AsyncClient 的最小替身"""

    def __init__(self, page_html: str = "", post_status: int = 200, set_cookie: str = ""):
        self.page_html = page_html
        self.post_status = post_status
        self.set_cookie = set_cookie
        self.calls: list[tuple[str, str]] = []

    async def get(self, url: str, **kwargs):
        self.calls.append(("GET", url))
        headers = {"set-cookie": self.set_cookie} if self.set_cookie else {}
        return FakeResponse(text=self.page_html, status_code=200, headers=headers)

    async def post(self, url: str, **kwargs):
        self.calls.append(("POST", url))
        return FakeResponse(text="", status_code=self.post_status)


def show(title: str, findings: list) -> None:
    print(f"[{title}] 检出 {len(findings)} 条")
    for f in findings:
        print(f"        - {f.vuln_type} | 置信度 {f.confidence:.2f} | {f.payload}")
    if not findings:
        print("        （无，符合预期）")


def case_without_token() -> int:
    """场景 A：表单无 Token 且跨域 POST 被接受"""
    ip = InjectionPoint(
        url="http://target.local/login.php",
        method="POST",
        param_name="username",
        form_action="http://target.local/login.php",
    )
    client = FakeClient(page_html='<form method="POST" action="/login"><input name="username"></form>')
    findings = asyncio.run(CSRFPlugin(client).check(ip))
    show("场景A 无 Token 的表单", findings)
    assert len(findings) == 2, findings
    assert {f.payload for f in findings} == {"missing_csrf_token", "cross_origin_accepted"}
    return len(findings)


def case_with_token() -> int:
    """场景 B：表单含 Token 且跨域 POST 被拒绝"""
    ip = InjectionPoint(
        url="http://target.local/login.php",
        method="POST",
        param_name="username",
        form_action="http://target.local/login.php",
    )
    html = ('<form method="POST" action="/login">'
            '<input type="hidden" name="csrf_token" value="a1b2c3"></form>')
    client = FakeClient(page_html=html, post_status=403)
    findings = asyncio.run(CSRFPlugin(client).check(ip))
    show("场景B 带 Token + 跨域被拒", findings)
    assert findings == [], findings
    return len(findings)


def case_non_post() -> int:
    """场景 C：非 POST 注入点应被前置过滤"""
    ip = InjectionPoint(url="http://target.local/list.php?id=1", method="GET", param_name="id")
    client = FakeClient(page_html='<form method="POST" action="/login"></form>')
    findings = asyncio.run(CSRFPlugin(client).check(ip))
    show("场景C GET 注入点", findings)
    assert findings == [] and client.calls == [], (findings, client.calls)
    return len(findings)


def main() -> int:
    print("===== CSRF 插件独立运行演示 =====")
    total = case_without_token() + case_with_token() + case_non_post()
    print(f"断言结果： 全部通过        退出码: 0")
    return 0 if total == 2 else 1


if __name__ == "__main__":
    sys.exit(main())
