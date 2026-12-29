"""Celery 应用配置"""

from celery import Celery
from app.config import settings

celery_app = Celery(
    "vuln_scanner",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    # 显式声明任务模块。
    # 不能用 autodiscover_tasks(["app.tasks"])：该方法的语义是在 app.tasks 包下
    # 再查找名为 "tasks" 的子模块（即 app.tasks.tasks），与实际文件
    # app/tasks/scan_task.py 不符，会导致任务未注册、Worker 报
    # "Received unregistered task of type 'scan_task'"。
    include=["app.tasks.scan_task"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="Asia/Shanghai",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
)

# 显式导入，确保 @celery_app.task 装饰器在 Worker 启动时执行并完成注册。
# （autodiscover_tasks 对 app.tasks 这种"平铺模块"结构不适用，故移除）
from app.tasks import scan_task  # noqa: E402,F401
