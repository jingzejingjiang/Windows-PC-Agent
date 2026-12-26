# Windows PC Agent 使用说明

这是基于 [AmajinXLab 的 Gemini PC Agent](https://github.com/AmajinXLab/gemini-pc-agent) 维护的独立版本，保留原 MIT 许可。适合用可信 MCP 客户端读取本机项目、查看后台任务，并按需启用桌面操作。

## 在 Windows 上运行

使用普通用户账户和 Python 3.12。先检查脚本内容，再从 PowerShell 进入项目目录执行。

```powershell
.\setup.ps1
.\start.ps1 -Mode none
```

1. 打开 [本地管理面板](http://127.0.0.1:8768)，使用 `admin-token.txt` 中的管理令牌登录。
2. 添加一个允许访问的项目目录。保留默认拒绝策略，先单独允许 `read_file`、`list_directory` 和 `batch_read`。首次启动时，客户端看不到工具属于正常情况。
3. 在客户端选择 Streamable HTTP，地址填 `http://127.0.0.1:8767/mcp`。从客户端的凭据管理功能设置 Bearer 令牌，内容取自 `secret-token.txt`。管理令牌应只用于管理面板。
4. 用 `.\start.ps1 -Status` 检查状态，遇到问题运行 `.\start.ps1 -Doctor`，需要停止时执行 `.\start.ps1 -Stop`。

默认不启用公网隧道。远程访问优先使用受控私网，始终保留身份验证。不要把管理面板、令牌、运行日志或含令牌的网址发布出去。命令和桌面操作拥有当前系统用户的权限，项目路径检查无法提供操作系统级隔离。详见[安全说明](SECURITY.md)。

可选浏览器工具会优先尝试本机 Chrome。如需安装与 Playwright 匹配的 Chromium，可在项目目录运行 `.\.venv\Scripts\python.exe -m playwright install chromium`。

## 减少往返次数

多个独立的读取请求可合并到 `batch_read`，一次 1 至 32 项，每批最多同时运行 4 项。返回顺序与请求顺序一致，逐项检查权限、限流、审批和审计。支持读文件、列目录、列任务和查任务输出。查看每项的 `ok`、`error` 和 `truncated`，必要时单独补读。

按行读取较大的 UTF-8 文件时，Windows 可按需调用 Go 程序。没有安装 Go 也能使用 Python 读取。源码编译方法和调用示例见 [README](README.md)。

后台管理程序会尝试恢复退出的服务。重启可能中断任务，重新连接后先检查任务状态，避免重复执行写操作。当前公开版本不包含任何个人隧道、第三方服务账号或机器专属配置。
