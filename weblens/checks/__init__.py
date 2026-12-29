"""检查器注册表：新增检查时，在这里导入并加入 CHECKS 列表。"""

from weblens.checks.base import Check
from weblens.checks.headers import (
    check_csp,
    check_hsts,
    check_permissions_policy,
    check_referrer_policy,
    check_x_content_type_options,
    check_x_frame_options,
)

CHECKS: list[Check] = [
    check_hsts,
    check_csp,
    check_x_content_type_options,
    check_x_frame_options,
    check_referrer_policy,
    check_permissions_policy,
]
