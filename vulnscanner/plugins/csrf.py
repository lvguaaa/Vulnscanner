"""CSRF 跨站请求伪造检测插件"""

from bs4 import BeautifulSoup

from vulnscanner.plugins.base import BasePlugin, InjectionPoint, Finding


class CSRFPlugin(BasePlugin):
    """CSRF 检测插件"""

    name = "csrf"
    vuln_type = "csrf"

    # CSRF Token 字段名关键字（统一小写，匹配前字段名也转小写）
    CSRF_FIELD_KEYWORDS = (
        "csrf",
        "_token",
        "authenticity_token",
        "xsrf",
        "__requestverificationtoken",
        "nonce",
    )

    async def check(self, ip: InjectionPoint) -> list[Finding]:
        """检测 POST 表单缺少 CSRF 防护的三类风险。

        前置条件：method 为 POST（大小写不敏感）且提供 form_action；
        不满足时直接返回空列表，不发起请求。
        返回的 Finding.payload 取值：missing_csrf_token / missing_samesite /
        cross_origin_accepted。
        """
        findings = []

        # 只检查 POST 表单（HTTP 方法大小写不敏感）
        if (ip.method or "").upper() != "POST" or not ip.form_action:
            return findings

        try:
            resp = await self.client.get(ip.url)

            # 1) 检查表单中是否缺少 CSRF token
            soup = BeautifulSoup(resp.text, "lxml")
            forms = soup.find_all("form", method=lambda m: m and m.upper() == "POST")

            for form in forms:
                if not self._has_csrf_token(form):
                    findings.append(Finding(
                        vuln_type="csrf",
                        severity="medium",
                        confidence=0.75,
                        endpoint=ip.url,
                        parameter="(form)",
                        method="POST",
                        payload="missing_csrf_token",
                        payload_variant="direct",
                        response_evidence=f"表单 action={form.get('action','')} 缺少 CSRF Token",
                        poc=f"POST {ip.url} — 表单未包含防CSRF字段",
                        description="CSRF: POST 表单缺少 CSRF Token 防护",
                        remediation="为所有状态变更的表单添加 CSRF Token",
                    ))

            # 2) 检查 Cookie 的 SameSite 属性
            set_cookie = resp.headers.get("set-cookie", "")
            if set_cookie and "samesite" not in set_cookie.lower():
                findings.append(Finding(
                    vuln_type="csrf",
                    severity="low",
                    confidence=0.60,
                    endpoint=ip.url,
                    parameter="(cookie)",
                    method="GET",
                    payload="missing_samesite",
                    payload_variant="direct",
                    response_evidence=f"Cookie 缺少 SameSite 属性",
                    poc=f"Set-Cookie: {set_cookie[:100]}",
                    description="CSRF: Session Cookie 缺少 SameSite 属性",
                    remediation="为 Session Cookie 设置 SameSite=Lax 或 Strict",
                ))

            # 3) 检查是否缺少 CORS/Origin 校验头
            test_resp = await self.client.post(
                ip.form_action or ip.url,
                data={ip.param_name: "test"},
                headers={"Origin": "https://evil.com", "Referer": "https://evil.com/fake"},
            )
            if test_resp.status_code == 200:
                findings.append(Finding(
                    vuln_type="csrf",
                    severity="medium",
                    confidence=0.70,
                    endpoint=ip.url,
                    parameter="(origin)",
                    method="POST",
                    payload="cross_origin_accepted",
                    payload_variant="direct",
                    response_evidence=f"跨域 POST 请求被接受 (Origin: evil.com → 200)",
                    poc=f"curl -X POST '{ip.url}' -H 'Origin: https://evil.com' -d '{ip.param_name}=test'",
                    description="CSRF: 跨域请求未被拦截，缺少 Origin/Referer 校验",
                    remediation="验证 Origin/Referer 请求头，拒绝跨域 POST",
                ))

        except Exception:
            pass

        return findings

    def _has_csrf_token(self, form) -> bool:
        """检查表单是否包含有效的 CSRF token。

        字段名需命中关键字（大小写不敏感），且 value 去空白后非空，
        以避免空隐藏域被误判为已开启 CSRF 防护。
        """
        for inp in form.find_all("input"):
            name = (inp.get("name") or "").lower()
            value = (inp.get("value") or "").strip()
            if value and any(k in name for k in self.CSRF_FIELD_KEYWORDS):
                return True
        return False
