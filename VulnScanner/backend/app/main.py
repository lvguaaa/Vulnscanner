"""FastAPI 应用入口"""
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.auth import AuthMiddleware, create_token
from app.config import settings
from app.models import init_db
from app.api.tasks import router as tasks_router
from app.api.results import router as results_router
from app.api.websocket import router as ws_router

# 速率限制：每分钟最多 20 次请求
limiter = Limiter(key_func=get_remote_address, default_limits=["20/minute"])


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期：启动时初始化数据库"""
    await init_db()
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="自动化 Web 漏洞扫描器 — SQL注入 / XSS / 文件上传检测",
    lifespan=lifespan,
)

# 认证中间件
# 注意顺序：Starlette 的 add_middleware 是「后添加者位于最外层」，
# 因此必须先注册 AuthMiddleware、再注册 CORSMiddleware，
# 否则认证失败的 401 响应不会经过 CORS 中间件，浏览器只会看到跨域错误。
app.add_middleware(AuthMiddleware)

# CORS 中间件（后注册 = 最外层，保证所有响应都带上 CORS 头）
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://localhost:8082",
        "http://121.43.231.191:8082",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 速率限制
app.state.limiter = limiter

# 注册路由
app.include_router(tasks_router, prefix="/api")
app.include_router(results_router, prefix="/api")
app.include_router(ws_router, prefix="/ws")


@app.get("/api/health")
async def health_check():
    """健康检查 — 无需认证"""
    return {"status": "ok", "app": settings.app_name}


@app.post("/api/auth/login")
@limiter.limit("5/minute")
async def login(request: Request, data: dict):
    """JWT 登录：验证密码后返回 JWT Token"""
    password = data.get("token", "")
    legacy_token = os.getenv("SCANNER_TOKEN", "vulnscanner2024")
    if password == legacy_token:
        jwt_token = create_token()
        return {"success": True, "token": jwt_token, "expires_in": 86400}
    return {"success": False, "detail": "Token 无效"}


