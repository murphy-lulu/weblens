"""检查器注册表：新增检查时，在这里导入并加入 CHECKS 列表。"""

from weblens.checks.base import Check
from weblens.checks.headers import check_hsts

CHECKS: list[Check] = [check_hsts]
