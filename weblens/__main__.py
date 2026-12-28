"""支持 `python -m weblens` 的方式运行。"""

import sys

from weblens.cli import main

# Windows 下通过管道/重定向输出时，默认会用系统代码页（GBK），这里统一成 UTF-8，避免中文乱码。
for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8")

if __name__ == "__main__":
    raise SystemExit(main())
