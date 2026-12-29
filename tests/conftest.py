"""测试夹具：用最小替身替代 httpx.AsyncClient。

`BasePlugin.__init__` 把 HTTP 客户端作为构造参数注入，因此无需启动服务、
无需连接数据库与消息队列，即可单独驱动任意插件——这也是本模块能够
"独立编译、单独运行"的根本原因。

实验八补充：替身支持模拟 GET/POST 异常、记录 POST 请求参数，
供正常场景与异常场景的单元测试使用。
"""

from dataclasses import dataclass, field

import pytest

from vulnscanner.plugins.base import InjectionPoint


@dataclass
class FakeResponse:
    """httpx.Response 的最小替身"""

    text: str = ""
    status_code: int = 200
    headers: dict = field(default_factory=dict)
    reason_phrase: str = "OK"


class FakeClient:
    """httpx.AsyncClient 的最小替身，并记录被调用的请求"""

    def __init__(
        self,
        page_html: str = "",
        post_status: int = 200,
        set_cookie: str = "",
        fail_get: bool = False,
        fail_post: bool = False,
        get_status: int = 200,
    ):
        self.page_html = page_html
        self.post_status = post_status
        self.set_cookie = set_cookie
        self.fail_get = fail_get
        self.fail_post = fail_post
        self.get_status = get_status
        self.calls: list[tuple[str, str]] = []
        self.post_kwargs: dict | None = None

    async def get(self, url: str, **kwargs):
        self.calls.append(("GET", url))
        if self.fail_get:
            raise RuntimeError("simulated GET failure")
        headers = {"set-cookie": self.set_cookie} if self.set_cookie else {}
        return FakeResponse(text=self.page_html, status_code=self.get_status, headers=headers)

    async def post(self, url: str, **kwargs):
        self.calls.append(("POST", url))
        self.post_kwargs = kwargs
        if self.fail_post:
            raise RuntimeError("simulated POST failure")
        return FakeResponse(text="", status_code=self.post_status)


@pytest.fixture
def make_client():
    """按场景构造替身客户端"""

    def _make(
        page_html: str = "",
        post_status: int = 200,
        set_cookie: str = "",
        fail_get: bool = False,
        fail_post: bool = False,
        get_status: int = 200,
    ) -> FakeClient:
        return FakeClient(page_html, post_status, set_cookie, fail_get, fail_post, get_status)

    return _make


@pytest.fixture
def response_factory():
    """构造任意状态的响应替身，用于测试 BasePlugin.format_response"""

    def _make(text: str = "", status_code: int = 200, headers: dict | None = None, reason_phrase: str = "OK"):
        return FakeResponse(text=text, status_code=status_code, headers=headers or {}, reason_phrase=reason_phrase)

    return _make


@pytest.fixture
def post_ip() -> InjectionPoint:
    """带 POST 表单的注入点"""
    return InjectionPoint(
        url="http://target.local/login.php",
        method="POST",
        param_name="username",
        param_type="body",
        form_action="http://target.local/login.php",
    )


@pytest.fixture
def get_ip() -> InjectionPoint:
    """GET 注入点，用于验证前置过滤"""
    return InjectionPoint(
        url="http://target.local/list.php?id=1",
        method="GET",
        param_name="id",
    )
