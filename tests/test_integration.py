"""实验九：集成测试。

聚焦三层接口交互：
1. 插件接口层（BasePlugin / InjectionPoint / Finding）与 CSRFPlugin 实现层的契约交互；
2. CSRFPlugin 经真实 HTTP 适配器访问本地 HTTP 服务（stdlib ThreadingHTTPServer）的交互；
3. 独立演示脚本作为 CLI 入口的进程级交互。
"""

import asyncio
import os
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vulnscanner.plugins import BasePlugin, CSRFPlugin, Finding, InjectionPoint

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_SCRIPT = REPO_ROOT / "demo" / "demo_csrf_standalone.py"

VULNERABLE_HTML = (
    '<form method="POST" action="/vulnerable-submit">'
    '<input name="username"></form>'
)
SECURE_HTML = (
    '<form method="POST" action="/secure-submit">'
    '<input type="hidden" name="csrf_token" value="a1b2c3">'
    '<input name="username"></form>'
)
SAMESITE_ONLY_HTML = (
    '<form method="POST" action="/login">'
    '<input name="username"></form>'
)


@dataclass
class HTTPResponse:
    """真实 HTTP 响应到插件响应接口的适配对象"""

    text: str
    status_code: int
    headers: dict


class UrllibHTTPClient:
    """基于标准库 urllib 的真实 HTTP 客户端适配器。

    方法名与异步签名与主项目使用的 httpx.AsyncClient 保持一致，从而使
    CSRFPlugin 不需要任何修改即可在集成测试中走真实网络栈。
    """

    def __init__(self):
        self.calls = []

    async def get(self, url: str, **kwargs):
        return await asyncio.to_thread(self._request, "GET", url, None, {})

    async def post(self, url: str, data=None, headers=None, **kwargs):
        return await asyncio.to_thread(self._request, "POST", url, data, headers or {})

    def _request(self, method, url, data, headers):
        body = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        self.calls.append({"method": method, "url": url, "data": data, "headers": headers})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                raw = response.read()
                return HTTPResponse(
                    raw.decode("utf-8", "replace"),
                    response.status,
                    {k.lower(): v for k, v in response.headers.items()},
                )
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return HTTPResponse(
                raw.decode("utf-8", "replace"),
                exc.code,
                {k.lower(): v for k, v in exc.headers.items()},
            )


class _TargetHandler(BaseHTTPRequestHandler):
    """本地被测 HTTP 服务：提供漏洞页面、安全页面与跨域 POST 端点"""

    def log_message(self, *args):
        pass

    def _send(self, status, body, headers=None):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def _record(self, method, body=""):
        self.server.requests.append({
            "method": method,
            "path": self.path,
            "body": body,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })

    def do_GET(self):
        self._record("GET")
        if self.path == "/vulnerable":
            self._send(
                200,
                VULNERABLE_HTML,
                {"Set-Cookie": "sessionid=abc123; Path=/"},
            )
        elif self.path == "/secure":
            self._send(
                200,
                SECURE_HTML,
                {"Set-Cookie": "sessionid=abc123; SameSite=Strict; Path=/"},
            )
        elif self.path == "/samesite-only":
            self._send(
                200,
                SAMESITE_ONLY_HTML,
                {"Set-Cookie": "sessionid=abc123; SameSite=Lax; Path=/"},
            )
        else:
            self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", "replace")
        self._record("POST", body)
        if self.path == "/secure-submit":
            self._send(403, "forbidden")
        else:
            self._send(200, "accepted")


@pytest.fixture
def server():
    """启动绑定随机回环端口的被测 HTTP 服务"""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    httpd.daemon_threads = True
    httpd.requests = []
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield base, httpd
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_http_interface_detects_all_three_rules_on_vulnerable_page(server):
    base, httpd = server
    ip = InjectionPoint(
        url=f"{base}/vulnerable",
        method="POST",
        param_name="username",
        param_type="body",
        form_action=f"{base}/vulnerable-submit",
    )
    client = UrllibHTTPClient()
    findings = asyncio.run(CSRFPlugin(client).check(ip))
    assert {f.payload for f in findings} == {
        "missing_csrf_token",
        "missing_samesite",
        "cross_origin_accepted",
    }
    assert len(findings) == 3
    assert all(isinstance(f, Finding) for f in findings)
    assert [r["method"] for r in httpd.requests] == ["GET", "POST"]
    post_request = httpd.requests[1]
    assert post_request["path"] == "/vulnerable-submit"
    assert post_request["body"] == "username=test"
    assert post_request["headers"].get("origin") == "https://evil.com"
    assert post_request["headers"].get("referer") == "https://evil.com/fake"


def test_http_interface_secure_page_returns_no_findings(server):
    base, httpd = server
    ip = InjectionPoint(
        url=f"{base}/secure",
        method="POST",
        param_name="username",
        param_type="body",
        form_action=f"{base}/secure-submit",
    )
    client = UrllibHTTPClient()
    findings = asyncio.run(CSRFPlugin(client).check(ip))
    assert findings == []
    assert [r["method"] for r in httpd.requests] == ["GET", "POST"]
    assert httpd.requests[1]["path"] == "/secure-submit"
    assert httpd.requests[1]["headers"].get("origin") == "https://evil.com"


def test_http_interface_rule_independence_with_samesite_cookie(server):
    base, httpd = server
    ip = InjectionPoint(
        url=f"{base}/samesite-only",
        method="POST",
        param_name="username",
        param_type="body",
        form_action=f"{base}/login",
    )
    findings = asyncio.run(CSRFPlugin(UrllibHTTPClient()).check(ip))
    assert {f.payload for f in findings} == {"missing_csrf_token", "cross_origin_accepted"}
    assert "missing_samesite" not in {f.payload for f in findings}
    assert [r["method"] for r in httpd.requests] == ["GET", "POST"]


def test_http_interface_non_post_skips_transport(server):
    base, httpd = server
    ip = InjectionPoint(
        url=f"{base}/vulnerable",
        method="GET",
        param_name="id",
        form_action=f"{base}/vulnerable-submit",
    )
    findings = asyncio.run(CSRFPlugin(UrllibHTTPClient()).check(ip))
    assert findings == []
    assert httpd.requests == []


def test_http_interface_connection_refused_is_graceful():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    ip = InjectionPoint(
        url=f"http://127.0.0.1:{port}/unreachable",
        method="POST",
        param_name="username",
        form_action=f"http://127.0.0.1:{port}/submit",
    )
    assert asyncio.run(CSRFPlugin(UrllibHTTPClient()).check(ip)) == []


def test_cli_demo_end_to_end():
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    completed = subprocess.run(
        [sys.executable, str(DEMO_SCRIPT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(REPO_ROOT),
        timeout=30,
        env=env,
    )
    assert completed.returncode == 0, completed.stderr
    for marker in (
        "场景A 无 Token 的表单",
        "场景B 带 Token + 跨域被拒",
        "场景C GET 注入点",
        "断言结果： 全部通过",
    ):
        assert marker in completed.stdout


def test_plugin_registry_integration_and_finding_serialization(make_client, post_ip, get_ip):
    registry = {
        "csrf": CSRFPlugin(
            make_client(
                page_html='<form method="POST" action="/login"><input name="username"></form>',
                post_status=403,
            )
        )
    }
    findings = []
    for injection_point in (post_ip, get_ip):
        for plugin in registry.values():
            findings.extend(asyncio.run(plugin.check(injection_point)))
    assert [f.payload for f in findings] == ["missing_csrf_token"]
    payload = findings[0].to_dict()
    assert set(payload) == {
        "type",
        "severity",
        "confidence",
        "endpoint",
        "parameter",
        "method",
        "payload",
        "payload_variant",
        "request_raw",
        "response_raw",
        "response_evidence",
        "poc",
        "description",
        "remediation",
    }
    assert payload["type"] == "csrf"
    assert payload["severity"] == "medium"


def test_public_package_import_boundary():
    import vulnscanner.plugins as plugins

    assert issubclass(CSRFPlugin, BasePlugin)
    assert set(plugins.__all__) == {
        "BasePlugin",
        "Finding",
        "InjectionPoint",
        "CSRFPlugin",
    }
