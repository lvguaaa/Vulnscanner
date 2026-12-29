# VulnScanner

Web 应用漏洞扫描器的 **CSRF 检测模块**，从 VulnScanner 项目中抽取为可独立运行的 Python 包。

它不依赖 Web 框架、数据库与消息队列，只依赖 `beautifulsoup4` 与 `lxml`，用不到 20 行的测试替身即可替换真实 HTTP 客户端，因此既能作为扫描引擎的插件运行，也能单独编译、单独测试。

> 本仓库是《软件工程》实验六"编码规范与模块化编程"的交付物：聚焦一个核心模块，完整展示接口契约、模块实现、模块间接口调用、可读性与可维护性验证，以及提交与文档规范。

---

## 目录结构

```
Vulnscanner/
├── vulnscanner/                  # 包源码
│   ├── __init__.py
│   └── plugins/
│       ├── __init__.py           # 统一导出，对外只暴露接口与实现
│       ├── base.py               # 接口层：InjectionPoint / Finding / BasePlugin
│       └── csrf.py               # 实现层：CSRFPlugin，三条检测规则
├── tests/
│   ├── conftest.py               # 测试替身 FakeClient、注入点与响应夹具
│   ├── test_base.py              # 接口层与数据契约测试
│   ├── test_csrf_plugin.py       # 基础命中 / 不命中 / 前置过滤测试
│   ├── test_csrf_rules.py        # 三条规则的正常 / 边界 / 异常场景
│   ├── test_csrf_tdd.py          # TDD 先行测试（红 → 绿）
│   └── test_integration.py       # 实验九：接口交互集成测试（8 个用例）
├── reports/                      # 覆盖率与 JUnit 报告（生成物）
│   └── integration/junit.xml     # 实验九集成测试 JUnit
├── docs/                         # 各实验报告与红绿/集成测试日志
├── VulnScanner/               # 实验十：完整项目源码（后端/前端/靶场/部署）
│   ├── backend/                  # FastAPI + Celery + 扫描引擎/插件/Payload
│   ├── frontend/                 # Vue 3 + Element Plus + Vite
│   ├── targets/                  # 9 个 PHP 漏洞靶场
│   ├── nginx/                    # 开发/生产 Nginx 配置
│   ├── docker-compose.prod.yml   # 生产编排（nginx/backend/worker/redis/targets）
│   └── docs/实验十-综合项目实战报告.docx
├── demo/
│   └── demo_csrf_standalone.py   # 独立运行演示，退出码即结果
├── requirements.txt              # 运行时依赖
├── requirements-dev.txt          # 测试依赖
├── pyproject.toml                # 打包与 pytest 配置
└── README.md
```

---

## 环境要求

| 项 | 要求 |
|---|---|
| Python | 3.10 及以上（代码使用了 `dict \| None` 与 `list[str]` 写法） |
| 运行时依赖 | `beautifulsoup4 >= 4.12`、`lxml >= 5.0` |
| 测试依赖 | `pytest >= 8.0`、`pytest-cov >= 5.0`、`coverage >= 7.0`（仅开发时使用） |
| 其他 | 无需 Docker、数据库、Redis、消息队列 |

---

## 快速开始

```bash
# 1. 安装依赖（建议先建虚拟环境）
pip install -r requirements.txt
pip install -r requirements-dev.txt

# 2. 单独运行演示（不装 pytest 也可以）
python demo/demo_csrf_standalone.py

# 3. 运行测试
pytest -v

# 4. 运行测试并生成覆盖率与 JUnit 报告
pytest --cov=vulnscanner --cov-report=term-missing \
       --cov-report=html:reports/coverage \
       --cov-report=xml:reports/coverage.xml \
       --junitxml=reports/junit.xml
```

演示脚本的输出：

```
===== CSRF 插件独立运行演示 =====
[场景A 无 Token 的表单] 检出 2 条
        - csrf | 置信度 0.75 | missing_csrf_token
        - csrf | 置信度 0.70 | cross_origin_accepted
[场景B 带 Token + 跨域被拒] 检出 0 条
        （无，符合预期）
[场景C GET 注入点] 检出 0 条
        （无，符合预期）
断言结果： 全部通过        退出码: 0
```

---

## 模块设计

模块分接口层与实现层两个文件，依赖方向严格单向：实现层依赖接口层，接口层只依赖标准库。

| 类 | 位置 | 职责 |
|---|---|---|
| `InjectionPoint` | `vulnscanner/plugins/base.py` | 值对象。描述一个待测注入点：URL、方法、参数名与位置、表单 action 与字段、请求头、Cookie |
| `Finding` | `vulnscanner/plugins/base.py` | 值对象。描述一条漏洞结果，提供 `to_dict()` 供落库与前端消费 |
| `BasePlugin` | `vulnscanner/plugins/base.py` | 抽象接口。声明类属性与 `check()` 抽象方法，构造时注入 HTTP 客户端与 WAF 信息 |
| `CSRFPlugin` | `vulnscanner/plugins/csrf.py` | 具体实现。覆写 `check()`，三条规则判定 CSRF 风险 |

接口层只固定两件事：**依赖怎么进**（构造注入）与**结果长什么样**（`Finding` 结构）。因此：

- 替换真实客户端为测试替身时，插件代码一行不用改；
- 新增插件时，引擎的调度代码一行不用改。

```python
class BasePlugin(ABC):
    name: str = "base"
    vuln_type: str = "unknown"
    severity: str = "info"

    def __init__(self, http_client, waf_info: dict | None = None):
        self.client = http_client
        self.waf_info = waf_info or {}
        self.custom_payloads: list[str] = []

    @abstractmethod
    async def check(self, injection_point: InjectionPoint) -> list[Finding]:
        """检测注入点是否存在漏洞，空列表表示安全"""
```

---

## 检测规则

`CSRFPlugin.check()` 先用第 18 行的前置判断过滤掉非 POST 的表单注入点，再依次执行三条规则：

| 规则 | Payload 标识 | 严重度 | 置信度 | 判定依据 |
|---|---|---|---|---|
| 表单缺少 CSRF Token | `missing_csrf_token` | medium | 0.75 | POST 表单中不存在名称含 `csrf` / `xsrf` / `nonce` 等字段的 input |
| Cookie 缺少 SameSite | `missing_samesite` | low | 0.60 | 响应 `Set-Cookie` 中不含 `SameSite` 属性 |
| 跨域请求被接受 | `cross_origin_accepted` | medium | 0.70 | 带 `Origin: https://evil.com` 的 POST 返回 200 |

`Finding` 共 14 个字段，其中对使用方最关键的是：

| 字段 | 说明 |
|---|---|
| `vuln_type` | 漏洞类型，本模块固定为 `csrf` |
| `severity` | `critical` / `high` / `medium` / `low` / `info` |
| `confidence` | 置信度 0~1，用于结果去重时保留最高值 |
| `endpoint` / `parameter` | 漏洞所在 URL 与参数 |
| `response_evidence` | 响应中的证据片段，供人工复核 |
| `poc` / `remediation` | 可复现命令与修复建议 |

---

## 新增一个检测插件

以 `CSRFPlugin` 为模板，四步即可：

1. **继承接口**：`class MyPlugin(BasePlugin)`；
2. **声明标识**：类属性 `name`、`vuln_type`、`severity`；
3. **实现 `check()`**：签名为 `async def check(self, injection_point: InjectionPoint) -> list[Finding]`，安全时返回空列表；
4. **注册导出**：在 `vulnscanner/plugins/__init__.py` 中导出，并在主项目的引擎映射表中登记。

```python
from vulnscanner.plugins.base import BasePlugin, Finding, InjectionPoint


class MyPlugin(BasePlugin):
    """一句话说明这个插件查什么"""

    name = "my"
    vuln_type = "my"

    async def check(self, ip: InjectionPoint) -> list[Finding]:
        findings = []
        # 1) 前置过滤：不关心的注入点直接返回
        # 2) 发起请求：self.client.get / post
        # 3) 判定并构造 Finding，没有命中就返回空列表
        return findings
```

同时补一个 `tests/test_my_plugin.py`，用 `conftest.py` 里的 `make_client` 与注入点夹具覆盖命中与不命中两条路径。

---

## 集成回主项目

本模块从主项目抽取时**只改了一处**：`csrf.py` 第 5 行的导入路径。

```diff
- from app.scanner.plugins.base import BasePlugin, InjectionPoint, Finding
+ from vulnscanner.plugins.base import BasePlugin, InjectionPoint, Finding
```

检测逻辑、字段命名、置信度取值均与主项目保持一致，因此把该行改回 `app.scanner.plugins.base` 即可原地替换回 `backend/app/scanner/plugins/`。主项目侧调用链为：

```
api/tasks.py → Celery → scan_task.py → engine.py: _create_plugins() → plugin.check(ip) → 去重落库
```

---

## 已知限制

实验八通过测试驱动的修复已在代码中解决：请求方法大小写敏感、CSRF 字段名大小写敏感、空 Token 值误判、冗余隐藏域分支、`check()` 缺少 docstring。以下问题记录在案供后续改进：

| 问题 | 位置 | 建议 |
|---|---|---|
| 静默吞掉全部异常 | `csrf.py` 第 102-103 行 `except Exception: pass` | 改为 `logger.warning(..., exc_info=True)` |
| 置信度魔法数字硬编码 | `csrf.py` 第 50、68、90 行 | 提取为类常量，便于统一调整与测试引用 |
| `Finding` 构造三处重复 | `csrf.py` 第 47-60、65-78、87-100 行 | 抽私有工厂方法，避免新增字段时漏改 |

---

## 实验八：单元测试与 TDD

实验八在实验六的 core 模块（`vulnscanner/plugins/base.py` 与 `csrf.py`）上完成单元测试、覆盖率度量、TDD 与缺陷修复闭环。

### 1. TDD：先写测试，再补全代码

新建 `tests/test_csrf_tdd.py`，先针对三条待修复缺陷写 5 个测试用例，运行得到 **红**：

- `method="post"` 小写表单未被检查（期望检出 `missing_csrf_token`，实际空列表）；
- `csrf_token` 的 `value=""`、`value="   "`、缺少 `value` 属性三种空 Token 被误判为已有 CSRF 防护。

随后修改 `vulnscanner/plugins/csrf.py` 使其通过，重新运行得到 **绿**。红/绿运行输出保存在 `docs/lab8_tdd_red.txt` 与 `docs/lab8_tdd_green.txt`，完整实验报告见 `docs/实验八-单元测试报告.docx`。

### 2. 修复的缺陷

| 缺陷 | 根因 | 修复 |
|---|---|---|
| HTTP 方法大小写敏感 | `ip.method != "POST"` 直接比较 | 改为 `(ip.method or "").upper() != "POST"` |
| Token 字段名大小写敏感 | 关键字表包含 `__RequestVerificationToken`，而字段名未转小写 | 关键字全部小写，比较前 `name.lower()` |
| 空 Token 被误判为已防护 | 仅判断字段名存在，不校验 `value` | 要求 `(value or "").strip()` 非空 |
| 冗余隐藏域分支 | 第 98-99 行与第 96 行条件重复 | 删除死分支 |
| `check()` 缺少 docstring | 无前置条件与返回值说明 | 补充前置条件与三种 Payload 标识 |

### 3. 测试结果与覆盖率

实验八时全量测试 **53 passed**，语句覆盖率 **100%**（94/94）；截至实验九新增 8 个集成用例后全量 **61 passed**：

| 模块 | 语句数 | 覆盖 | 覆盖率 |
|---|---|---|---|
| `vulnscanner/__init__.py` | 1 | 1 | 100% |
| `vulnscanner/plugins/__init__.py` | 3 | 3 | 100% |
| `vulnscanner/plugins/base.py` | 57 | 57 | 100% |
| `vulnscanner/plugins/csrf.py` | 33 | 33 | 100% |

测试报告生成物：

- `reports/coverage/index.html`（覆盖率 HTML）
- `reports/coverage.xml`（覆盖率 XML）
- `reports/junit.xml`（JUnit 结果）

---

## 实验九：集成测试与缺陷跟踪

实验九在 `tests/test_integration.py` 中新增 8 个集成测试用例，聚焦三个接口交互边界：

| 集成层次 | 参与组件 | 覆盖场景 |
|---|---|---|
| 接口层—实现层 | `BasePlugin` / `InjectionPoint` / `Finding` / `CSRFPlugin` | 契约继承、注册表调度、`Finding.to_dict()` 14 字段序列化、包导出边界 |
| 插件—HTTP 服务 | `CSRFPlugin` + `UrllibHTTPClient` + `ThreadingHTTPServer` | 真实回环 HTTP GET/POST、三条规则联动与独立性、跨域请求头、非 POST 短路、连接拒绝容错 |
| CLI 进程级 | `demo/demo_csrf_standalone.py` | 子进程退出码、三场景输出、断言结果 |

运行集成测试：

```bash
pytest tests/test_integration.py -v
```

结果：集成测试 **8 passed**（4.45s），全量测试 **61 passed**，vulnscanner 包语句覆盖率 **100%**（94/94）。
生成物：`reports/integration/junit.xml`、`docs/lab9_integration_run.txt`，完整报告见 `docs/实验九-集成测试报告.docx`。

### 缺陷跟踪（GitHub Issues）

3 个缺陷（基于修复前提交 b4bc1be）均已创建 Issue，评论关联修复提交 `474518a` 并关闭为 completed：

| Issue | 缺陷 | 预期 | 实际 |
|---|---|---|---|
| [#1](https://github.com/lvguaaa/Vulnscanner/issues/1) | 小写 `method="post"` 表单被跳过 | 检出 `missing_csrf_token` | 返回空列表，漏报 |
| [#2](https://github.com/lvguaaa/Vulnscanner/issues/2) | 空 `csrf_token` value 被误判为已防护 | 检出 `missing_csrf_token` | 返回空列表，漏报 |
| [#3](https://github.com/lvguaaa/Vulnscanner/issues/3) | `__RequestVerificationToken` 大小写不匹配 | 识别为已防护，返回 `[]` | 误报 `missing_csrf_token` |

---

## 实验十：综合项目实战

从本实验起，课程交付的完整项目源码纳入 `VulnScanner/` 目录，与前期抽取的 CSRF 独立模块、测试和报告共同组成实验仓库。完整报告见 `docs/实验十-综合项目实战报告.docx`（同时保留在 `VulnScanner/docs/` 中，报告预留了 7 处系统界面截图占位）。

完整项目为 **VulnScanner 自动化 Web 漏洞扫描系统**，包含：

- 后端：FastAPI 接口、JWT 认证、Celery 异步任务、扫描引擎与 12 个注册插件（11 类漏洞检测 + nuclei 模板）、10 个 Payload 库、CVSS/CWE 计算、JSON/HTML 报告生成；
- 前端：Vue 3 + Element Plus + ECharts，包含登录、仪表盘、创建任务、任务列表、任务详情、漏洞详情等页面，支持 WebSocket 实时进度与暗色模式；
- 靶场：`targets/` 下 9 个 PHP 靶场与 `router.php`；
- 部署：`docker-compose.prod.yml` 编排 nginx、backend、worker、redis、targets 5 个服务，入口为 `http://localhost:8082`。

运行方式（在 `VulnScanner/` 目录）：

```bash
# 准备环境变量
copy .env.example .env
# 构建前端
cd frontend && npm install && npm run build && cd ..
# 启动生产编排
docker compose -f docker-compose.prod.yml up -d --build
# 健康检查
curl http://localhost:8082/api/health
```

说明：默认演示 Token `vulnscanner2024` 仅用于本地课程演示，生产部署前应通过 `.env` 修改 `SCANNER_TOKEN` 与 `JWT_SECRET`。实验八/九的独立模块测试结果（53 个单元测试 + 8 个集成测试，合计 61 passed，语句覆盖率 100%）仍可在本仓库根目录复现。

---

## 实验六要求对照

| 实验要求 | 本仓库的落实 |
|---|---|
| ① 学习 Java/Python 编码规范 | 按 PEP 8 / PEP 257 / PEP 484 收敛为六类可判定条款并逐项自查 |
| ② 编写核心模块代码 | `vulnscanner/plugins/csrf.py`（100 行）+ 接口层 `base.py`（104 行） |
| ③ 实现模块间接口调用 | 实现层继承接口层，引擎侧只依赖 `BasePlugin.check()`；测试与演示均通过该契约驱动 |
| ③ 测试可读性与可维护性 | 6 个 pytest 用例 + 独立运行演示 + 行数/函数长度/docstring/行宽四项度量（实验八扩充至 53 个用例、语句覆盖率 100%） |
| ④ 提交代码至 Git 仓库 | 本仓库，提交信息遵循 Conventional Commits |
| ④ 编写 README 说明 | 即本文件 |

---

## 提交规范

提交信息采用 [Conventional Commits](https://www.conventionalcommits.org/)：`type(scope): subject`。

| 类型 | 用途 |
|---|---|
| `feat` | 新增功能，如新增插件 |
| `fix` | 修复缺陷 |
| `test` | 新增或修改测试 |
| `docs` | 文档变更 |
| `refactor` | 不改变行为的重构 |
| `chore` | 脚手架、依赖、配置 |

示例：

```
feat(plugins): add CSRF plugin with three detection rules
fix(plugins): log exception instead of silent pass in CSRF plugin
test(plugins): cover cross-origin accepted path
docs(readme): add plugin development guide
```

---

## 致谢

模块的接口设计与代码逻辑来自 VulnScanner 项目，本仓库仅做抽取、包化与测试补充。
