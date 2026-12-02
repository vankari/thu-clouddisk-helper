# 中文快速开始

这是可自行托管使用的 CLI、Skill 和可选本地 MCP 工具集。它备份、完整核验及恢复文件，
不会删除原文件，也不会开放 HTTP 端口。不要把已有的研究回执、账号或生产配置一起上传 GitHub。

## 安装与配置

在新建虚拟环境中运行 `python -m pip install .`；需要 MCP 时安装 `'.[mcp]'`。
复制 `examples/config.local.json` 或 `config.windows.json` 到不纳入 Git 的私有位置，
填写自己的服务地址、资料库编号、输入目录、恢复目录和私有状态目录。

示例默认关闭读写。只给所需输入别名开启 `read`，只给所需恢复别名开启 `write`，
并按需要开启 `allow_backup` / `allow_restore`。活动实验、密钥、共享环境、备份等
放进 `protected_paths`。配置自身和状态目录自动受保护。

认证通过启动进程的环境变量注入，推荐 `SEAFILE_API_TOKEN`。已有官方 SSO 登录可用
`SEAFILE_SESSION_ID`，创建目录还需要 `SEAFILE_CSRF_TOKEN`。不要把值写进配置、
Git、命令参数、MCP 工具参数或聊天。学校专用 SSO 和第三方加密 JS 没有打进公开包。

登录过期会安全停止；通过官方登录重新认证，再用更新后的进程凭证启动。需要学校验证码时，
仍由用户完成。每次传输申请新短期链接；永久记录的是库编号、云路径、文件 ID 和大小。

## 使用

每条命令都加 `seafile-coldstore --config 私有配置路径` 前缀：

```text
status
inspect input checkpoint.bin
plan input checkpoint.bin
backup 返回的archive_id
archive-status 返回的archive_id
verify 返回的archive_id
restore 返回的archive_id restored recovered.bin
```

备份成功必须从零完整回读并逐字节一致，源文件身份未变、最终云 ID/大小一致，
恢复清单也完整回读。历史 `VERIFIED` 回执带核验时间，不代表以后永远可用；
需要重新核对时运行 `verify`，计入传输预算。原文件一直保留，不要据此声称释放了配额。

需要远端直传时，在远端安装同一个固定 worker，并设置独立的远端私有配置；
本机 `config.ssh.json` 只引用 SSH 配置别名、固定解释器和远端目录别名。
远端拿到的是短期文件能力链接，不是本机账号凭证。

远端无法直接下载时，使用恢复命令的 `--mode relay`，本机 GET 后直接流入 SSH，
每块 1 MiB，不落地完整文件。已有目标一律拒绝覆盖。公开接口不接收任意断点、
URL、目录根、命令或删除参数；失败部分文件保留供管理员核查，不能自动清空未知文件。

## Skill / MCP

将 `skills/seafile-cold-storage` 复制到自己 agent 的 skills 目录，即可使用
`$seafile-cold-storage`。工具执行仍受代码配置约束，不依赖模型遵守提示词。

MCP 配置参考 `examples/mcp.json`，填写本机安装后的启动器和私有配置位置；
真实凭证在外部注入，不能提交到该 JSON。MCP 仅使用本机 stdin/stdout，不监听端口。

## 安全边界

默认 1 GiB 单文件、10 GiB 累计备份/核验、10 GiB 累计恢复、256 条记录、16 MiB
状态总量、900 秒工作流总时限及 64 MiB 文件系统空间余量。失败尝试也占预算，工具
不能重置；同一归档重试每次实际传输都有新的计费尝试。只有管理员能调整策略。

文件系统余量不等于账户配额，项目原有依赖保护也不由这个工具自行解除。
Windows 需要操作者设置私有 ACL；同权限恶意本机进程、管理员、SSH/云端服务被攻陷，
以及未来云数据损坏不在保证范围。完整威胁模型和已修复问题见根目录 `SECURITY.md`。
