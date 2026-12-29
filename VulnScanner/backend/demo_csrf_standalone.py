"""实验六 演示脚本：CSRFPlugin 模块独立运行验证

用途：验证 backend/app/scanner/plugins/csrf.py 不依赖 Web 层 / 数据库，
      仅靠注入的 httpx 客户端即可独立运行（实验要求 2：模块独立，可单独编译运行）。

运行：在 backend 容器内执行
      python demo_csrf_standalone.py
"""
import asyncio
import sys

from app.scanner.plugins.base import InjectionPoint
from app.scanner.plugins.csrf import CSRFPlugin


class FakeResponse:
    """最小化的响应对象，模拟 httpx.Response 的常用属性"""

    def __init__(self, text="", status_code=200, headers=None):
        self.text = text
        self.status_code = status_code
        self.headers = headers or {}


class FakeClient:
    """最小化的 httpx.AsyncClient 替身，按预设内容返回"""

    def __init__(self, page_html, post_status=200, set_cookie=None):
        self.page_html = page_html
        self.post_status = post_status
        self.set_cookie = set_cookie
        self.calls = []

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        headers = {}
        if self.set_cookie:
            headers["set-cookie"] = self.set_cookie
        return FakeResponse(text=self.page_html, headers=headers)

    async def post(self, url, **kwargs):
        self.calls.append(("POST", url))
        return FakeResponse(status_code=self.post_status)


async def case_without_token():
    """场景 A：POST 表单缺少 CSRF Token —— 应检出"""
    html = """
    <html><body>
      <form action="/submit" method="POST">
        <input type="text" name="title">
        <input type="submit" name="go">
      </form>
    </body></html>
    """
    ip = InjectionPoint(url="http://target.local/page", method="POST",
                        param_name="title", form_action="/submit")
    plugin = CSRFPlugin(FakeClient(html, post_status=200))
    findings = await plugin.check(ip)
    print("[场景A] 无 Token 的表单 -> 检出 %d 条" % len(findings))
    for f in findings:
        print("        - %s | 置信度 %.2f | %s" % (f.vuln_type, f.confidence, f.payload))
    return findings


async def case_with_token():
    """场景 B：POST 表单带 CSRF Token —— 该规则不应检出，但跨域规则仍可能命中"""
    html = """
    <html><body>
      <form action="/submit" method="POST">
        <input type="text" name="title">
        <input type="hidden" name="csrf_token" value="abc123">
        <input type="submit" name="go">
      </form>
    </body></html>
    """
    ip = InjectionPoint(url="http://target.local/page", method="POST",
                        param_name="title", form_action="/submit")
    plugin = CSRFPlugin(FakeClient(html, post_status=403))
    findings = await plugin.check(ip)
    print("[场景B] 带 Token + 跨域被拒 -> 检出 %d 条" % len(findings))
    for f in findings:
        print("        - %s | 置信度 %.2f | %s" % (f.vuln_type, f.confidence, f.payload))
    return findings


async def case_non_post():
    """场景 C：非 POST 注入点 —— 应直接返回空列表（前置条件过滤）"""
    ip = InjectionPoint(url="http://target.local/page", method="GET",
                        param_name="q", param_type="query")
    plugin = CSRFPlugin(FakeClient("<html></html>"))
    findings = await plugin.check(ip)
    print("[场景C] GET 注入点 -> 检出 %d 条（应为 0）" % len(findings))
    return findings


async def main():
    print("=" * 60)
    print("CSRFPlugin 模块独立运行验证")
    print("=" * 60)
    a = await case_without_token()
    b = await case_with_token()
    c = await case_non_post()

    ok = True
    if not any(f.payload == "missing_csrf_token" for f in a):
        print("断言失败：场景A 应检出 missing_csrf_token")
        ok = False
    if any(f.payload == "missing_csrf_token" for f in b):
        print("断言失败：场景B 不应检出 missing_csrf_token")
        ok = False
    if c:
        print("断言失败：场景C 应为空")
        ok = False

    print("-" * 60)
    print("断言结果：", "全部通过" if ok else "存在失败")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
