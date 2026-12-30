"""支持 `python -m weblens` 的方式运行。"""

from weblens.cli import console_main

if __name__ == "__main__":
    raise SystemExit(console_main())
