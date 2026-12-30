"""检查器注册表：新增检查时，在这里导入并加入 CHECKS 列表。"""

from weblens.checks.base import Check
from weblens.checks.cookies import (
    check_cookie_httponly,
    check_cookie_samesite,
    check_cookie_secure,
)
from weblens.checks.cors import check_cors
from weblens.checks.disclosure import (
    check_server_header,
    check_tech_stack_headers,
)
from weblens.checks.headers import (
    check_csp,
    check_hsts,
    check_permissions_policy,
    check_referrer_policy,
    check_x_content_type_options,
    check_x_frame_options,
)
from weblens.checks.transport import check_https

CHECKS: list[Check] = [
    check_hsts,
    check_csp,
    check_x_content_type_options,
    check_x_frame_options,
    check_referrer_policy,
    check_permissions_policy,
    check_https,
    check_cookie_secure,
    check_cookie_httponly,
    check_cookie_samesite,
    check_cors,
    check_server_header,
    check_tech_stack_headers,
]
