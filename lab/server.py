"""本地演示靶场：故意返回不安全配置，仅用于演示和端到端测试。

运行：
    python lab/server.py
然后另开一个终端：
    python -m weblens http://127.0.0.1:8000/
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECURITY_TXT = (
    "Contact: mailto:security@example.test\n"
    "Expires: 2030-01-01T00:00:00Z\n"
    "Preferred-Languages: zh, en\n"
    "Canonical: https://example.test/.well-known/security.txt\n"
)

ROBOTS_TXT = (
    "User-agent: *\n"
    "Disallow: /admin\n"
    "Disallow: /backup/\n"
    "Disallow: /public/\n"
)

LAB_COOKIE = "session=lab-secret-demo-value; Path=/"
LAB_HTML = (
    "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
    "<title>WebLens 本地靶场</title></head>"
    "<body><h1>WebLens 本地演示靶场</h1>"
    "<p>这个站点故意缺少安全配置，仅用于本地演示与测试。</p>"
    "</body></html>"
)


class LabHandler(BaseHTTPRequestHandler):
    """返回一组故意不安全的响应，覆盖 WebLens 的大部分检查项。"""

    server_version = "LabServer/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]

        if path == "/.well-known/security.txt":
            self._send_text(200, SECURITY_TXT, "text/plain; charset=utf-8")
        elif path == "/robots.txt":
            self._send_text(200, ROBOTS_TXT, "text/plain; charset=utf-8")
        elif path in ("/", "/login"):
            self._send_text(
                200,
                LAB_HTML,
                "text/html; charset=utf-8",
                {
                    "X-Powered-By": "LabFramework/1.2.3",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                    "Set-Cookie": LAB_COOKIE,
                },
            )
        else:
            self._send_text(404, "Not Found\n", "text/plain; charset=utf-8")

    def _send_text(
        self,
        status: int,
        body: str,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)


def create_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """创建（但不启动）一个本地靶场服务器，port=0 表示由系统分配端口。"""
    return ThreadingHTTPServer((host, port), LabHandler)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="启动 WebLens 本地演示靶场（仅 HTTP，故意不安全）"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    server = create_server(args.host, args.port)
    host, port = server.server_address[:2]
    print(f"本地靶场已启动：http://{host}:{port}/")
    print("按 Ctrl+C 停止。然后可在另一个终端运行：")
    print(f"  python -m weblens http://{host}:{port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
