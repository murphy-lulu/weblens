"""检查器（Check）的统一接口约定。"""

from __future__ import annotations

from collections.abc import Callable

import requests

from weblens.models import Finding

# 每个检查器都接收一个 requests.Response，返回零条或多条 Finding。
Check = Callable[[requests.Response], list[Finding]]
