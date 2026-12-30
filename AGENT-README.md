# Windows PC Agent 一键演示

适用于 Windows 10/11 和支持 **远程 MCP、Streamable HTTP、Bearer 令牌** 的可信客户端。正式发布包下载、校验与 MCP 连接器安装步骤见 [INSTALL.md](INSTALL.md)。整个演示只需一份示例目录，无需 Cloudflare 账号、域名、管理员面板或已有的 Agent 配置。默认运行方式仍是本机访问。只有明确确认后才会创建临时公网入口。

## 双击启动

1. 安装 Python 3.12（含 Tk，`python` 在 PATH 中）和 [cloudflared](https://developers.cloudflare.com/tunnel/downloads/)。可在 PowerShell 执行 `winget install --id Cloudflare.cloudflared -e`，安装后重新打开终端。
2. 下载并解压仓库，审阅脚本后用普通 Windows 用户双击 [Quick-Tunnel.cmd](Quick-Tunnel.cmd)。首次运行会在项目内创建或复用 `.venv`，缺少依赖时会联网安装。
3. 选中默认的 [demo-orders](demo-orders) 文件夹，核对范围后确认。若自行换目录，请使用项目外、仅含可公开样例的独立本地目录。持有地址和令牌的客户端能读取所选目录下的文件，包括新增文件。
4. 在可信客户端添加远程 MCP 服务，名称填 `Windows PC Agent`，传输选 Streamable HTTP，地址粘贴窗口显示的完整 HTTPS 地址（以 `/mcp` 结尾）。点击显示令牌，只把临时令牌填到 Bearer 凭据栏。客户端若要求完整请求头，填 `Authorization: Bearer <临时令牌>`。勿将令牌放进网址、聊天、截屏或代码中。
5. 测试后在演示窗口按 Enter 或关闭窗口，临时 Agent 和隧道一起退出。从客户端移除连接和临时凭据。再次演示时重新填写地址和令牌。

## 一句话验收

在支持应用选择的客户端选中 Windows PC Agent，然后发送以下文字。

> 用一次 batch_read 并发读取订单汇总.csv、缺图清单.csv、补货清单.csv。合计订单数和金额，列出缺图及待补货款数。只读，不改文件。

示例数据为虚构数据。预期 **1,280 笔，86,420 元，3 款缺图，7 款待补货**。允许的工具只有 `list_directory`、`read_file` 和 `batch_read`。用 `.` 列目录，文件名使用相对路径。批量读取一次最多 32 项，最多同时处理 4 项。客户端决定实际调用方式，工具不会改变模型额度。

## Gemini 网页端

按 [Google 的自定义应用说明](https://support.google.com/gemini/answer/17209137)，当前限美国、已满 18 岁、开启历史记录的个人 Google 账号，且仅支持英文。符合条件时从网页的 Settings → Connected Apps → Custom apps 添加 MCP 地址。连接成功后，在输入框键入 `@` 并选中已连接的应用。

**先核对客户端的认证方式。** Google 的说明没有保证支持直接填写任意 Bearer 请求头。若界面仅支持 OAuth 或没有兼容的凭据栏，请改用支持 Bearer 的可信 MCP 客户端。不要关闭鉴权，也不要把令牌当作 OAuth 客户端密钥。

**路由与故障转移提示：** 委派本机任务时，请以 `@WindowsPCAgent` 开头，确保平台稳定挂载连接器；若同时挂载了多个连接器槽位，请在报告通道故障前自动跨 `@WindowsPCAgent2`–`@WindowsPCAgent5` 依次故障转移。

*Updated via WindowsPCAgent & Gemini Web.*

## 交给本地编码助手

可以将下面这段交给有本机操作权限的助手。仍由本人确认共享范围和填写凭据。

> 从仓库根目录检查 Python 3.12、Tk 与 cloudflared。告知我缺失的依赖及安装方法。核对 Quick-Tunnel.cmd 内容后启动它，使用 demo-orders 示例目录。公网确认和令牌填写由我完成。不要读取、记录或输出凭据，不改现有配置，不启用自启动。连接后用上面的提示词验收并提醒我关闭窗口。

## 连接与排查

- [Cloudflare Quick Tunnel](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) 面向开发测试，不支持 SSE。启动器为 `/mcp` 提供 JSON 响应，勿选旧版 `/sse`。长期使用请单独规划受保护的固定隧道，仅转发 MCP 端口。
- 启动器在独立临时目录和随机回环端口启动服务，检查本机匿名请求收到 401、带令牌能发现三项工具，再用无凭据请求确认临时公网入口返回 401。客户端的首次实际读取才是最终验收。连接超时时请检查 cloudflared 和网络。认证失败时先检查令牌、地址和客户端支持情况。
- 演示不启动管理面板、不复用已有令牌，也不修改日常 Agent 的权限。高级参数 `start.ps1 -Mode cloudflare` 使用日常配置和后台守护进程，可能公开已授权的其他工具。演示请用上面的独立入口。详见[安全说明](SECURITY.md)。

开发者可在安装依赖后运行 `.\.venv\Scripts\python.exe tests\test_quick_tunnel.py`。该测试用模拟连接器和真实本地 MCP 服务，不创建公网地址。

## 视频里的文件是怎么生成的？

[本地并发示例](examples/orders/README.md)用三个受审阅的脚本生成上面的 CSV。临时隧道只允许查询已生成的文件。请在本机单独运行示例，不要给公网演示开放命令权限。
