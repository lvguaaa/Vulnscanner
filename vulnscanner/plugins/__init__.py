"""检测插件集合。

新增插件时在此导出，便于 `from vulnscanner.plugins import CSRFPlugin` 的
统一引用方式。
"""

from vulnscanner.plugins.base import BasePlugin, Finding, InjectionPoint
from vulnscanner.plugins.csrf import CSRFPlugin

__all__ = ["BasePlugin", "Finding", "InjectionPoint", "CSRFPlugin"]
