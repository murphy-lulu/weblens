"""WebLens 的核心数据模型。"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    """风险级别。继承 str 方便以后直接序列化成 JSON 字符串。"""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Finding:
    """一条检查结果。

    passed=True 表示该项检查通过；passed=False 表示发现了一个需要关注的问题。
    """

    check_id: str
    title: str
    severity: Severity
    passed: bool = False
    evidence: str = ""
    description: str = ""
    remediation: str = ""
