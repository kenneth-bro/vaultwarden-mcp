# Vaultwarden MCP（kenneth-bro 分支）

基于 [metodex-tech/vaultwarden-mcp](https://github.com/metodex-tech/vaultwarden-mcp) 0.3.2 改造，在原有"默认拒绝、按字段放行、不暴露明文"的基础上，增加了条目的创建、修改、删除，以及文件夹、SSH、Send 等常用功能。上游说明见 [README.md](README.md)。

## 两种后端

| | `bw`（默认） | `direct`（直连） |
|---|---|---|
| 依赖 | 本机装 `bw` 命令行 | 只要 Node 24 以上，不装 `bw` |
| 数据来源 | `bw` 的本地加密缓存，靠同步更新 | 直接请求服务端，读到的就是最新数据 |
| 解锁材料 | `bw unlock` 生成的会话文件 | 状态文件 `direct-state.json`（权限 600，含 API 密钥和用户密钥） |
| 开关 | 默认 | 环境变量 `VW_BACKEND=direct`，并设置 `VW_DIRECT_STATE` |

直连后端自己实现了登录、同步、AES-256-CBC + HMAC 的加解密、条目与 Send 的编码，只用 Node 自带的 `crypto`，没有额外依赖。已用 `bw` 对 1017 条真实数据逐条比对解密结果，并双向验证过写入互通（直连创建的条目 `bw` 能读，反之亦然）。

### 生成直连状态文件

```bash
# 方式一：已有解锁的 bw 数据目录时，一次性提取（之后可以卸载 bw）
node src/cli.js direct-init
# 方式二：不装 bw，交互输入服务器、邮箱、主密码、API 密钥
node src/cli.js direct-login
```

两种方式都会写出权限 600 的 `~/.config/vaultwarden-mcp/direct-state.json`，并立即解密全部条目做自检。访问令牌缓存在 `direct-state.json.token`，避免触发服务端登录限流（默认约每分钟 10 次）。

### 取值时的同步

- 直连模式下每次请求都是实时的，别处改动立即可见。
- `bw` 模式下 `get_secret`、`use_secret` 在读取前强制 `bw sync`（可用 `VW_SYNC_BEFORE_SECRET=false` 关闭）。

## 工作方式

- `bw` 后端通过本机 `bw`（Bitwarden CLI）访问 Vaultwarden，不直接碰数据库；主密码不进环境变量，用 `bw unlock --raw` 生成的会话文件（权限 600）解锁。
- 写入数据经 stdin 传给 `bw`，不出现在命令行参数里。
- 审计日志只记条目 ID、动作和字段名，不记值。
- 审批跟随策略文件：未配置时默认每次人工审批（MCP elicitation），没有审批通道时一律拒绝；在策略里把 `approval` 设为 `never` 即可免审批，删除条目、删除文件夹、删除 Send、查看历史密码同样如此。

## 工具清单（21 个）

| 类别 | 工具 | 说明 |
|---|---|---|
| 查询 | `vault_status` | 锁定状态 |
| | `list_item_metadata` | 条目 ID、名称、类型 |
| | `search_items` | 按文本、文件夹、类型、回收站搜索，不含密码 |
| | `get_item` | 条目详情；密码、TOTP、卡号、CVV、私钥、隐藏字段只显示是否已设置 |
| | `list_folders`、`sync_vault` | 文件夹列表、同步 |
| 取值 | `get_secret` | 读取单个字段，需在策略里放行并审批 |
| | `use_secret` | 服务端代发 HTTPS 请求，AI 看不到密钥 |
| | `get_password_history` | 默认只返回日期；`reveal=true` 返回旧密码，必须审批 |
| 条目写入 | `create_item` | 类型：登录、安全笔记、银行卡、身份、SSH 密钥；支持自定义字段、收藏、服务端生成密码、本机生成 SSH 密钥 |
| | `edit_item` | 修改字段；`fields` 新增或覆盖自定义字段，`removeFields` 删除，`renameFields` 改名 |
| | `delete_item`、`restore_item` | 软删除（进回收站）、恢复 |
| 文件夹 | `create_folder`、`rename_folder`、`delete_folder` | |
| SSH | `ssh_add_key` | 私钥从保险库直接送入本机 ssh-agent（60 秒到 24 小时），不落盘、不返回 |
| | `ssh_list_loaded` | agent 中已载入密钥的指纹 |
| Send | `send_create`、`send_list`、`send_delete` | 文本 Send，可设过期天数、访问次数、密码 |

## 策略文件

由环境变量 `VW_POLICY` 指定，缺失或没有对应规则即拒绝。示例：

```json
{
  "approval": { "get_secret": "always", "use_secret": "always" },
  "write": {
    "create":  { "approval": "always" },
    "edit":    { "items": "*", "approval": "always" },
    "delete":  { "items": "*" },
    "restore": { "items": "*", "approval": "always" },
    "folder":  { "approval": "always" },
    "send":    { "approval": "always" },
    "ssh":     { "approval": "always" }
  }
}
```

- `edit`、`delete`、`restore` 的 `items` 可写条目 ID 数组，或 `"*"` 表示全部。
- `approval` 取 `always` 或 `never`，未配置时按 `always` 处理；删除类操作也遵循这一规则（提交 `7214bf3` 起不再强制审批）。
- 读取明文仍沿用上游规则，见 `get_secret` 的 `items` 白名单。

## Codex 配置

直连模式的配置（推荐）：

```toml
[mcp_servers.vaultwarden.env]
VW_BACKEND = "direct"
VW_DIRECT_STATE = "/Users/你/.config/vaultwarden-mcp/direct-state.json"
VW_POLICY = "/Users/你/.config/vaultwarden-mcp/policy.json"
```

`bw` 模式的配置：

```toml
[mcp_servers.vaultwarden]
command = "node"
args = ["/Users/kenneth/Codex/Codes/github/kenneth-bro/vaultwarden-mcp/src/cli.js", "serve"]

[mcp_servers.vaultwarden.env]
BW_CLI_PATH = "/opt/homebrew/bin/bw"
BITWARDENCLI_APPDATA_DIR = "~/.config/vaultwarden-mcp/ai"
VW_SESSION_FILE = "~/.config/vaultwarden-mcp/ai-session"
VW_POLICY = "~/.config/vaultwarden-mcp/policy.json"
VW_AUDIT_LOG = "~/.config/vaultwarden-mcp/audit.log"
VW_STATE_DIR = "~/.config/vaultwarden-mcp/state"
```

实际配置里路径要写绝对路径。

## 登录与会话

```bash
export BITWARDENCLI_APPDATA_DIR=~/.config/vaultwarden-mcp/ai
bw config server https://你的域名
bw login --apikey
bw unlock --raw > ~/.config/vaultwarden-mcp/ai-session && chmod 600 ~/.config/vaultwarden-mcp/ai-session
```

MCP 专用数据目录不要在日常 `bw` 命令里使用，否则 `bw lock`、重新 `unlock` 会让会话文件失效。

## 已知限制

- 不支持附件、组织与集合、永久删除；Send 只支持文本。
- 自定义字段不支持调整顺序和关联字段。
- 直连模式只支持 EncString 类型 2（AES-256-CBC + HMAC），未支持组织与集合；服务端 KDF 为 Argon2id 时也已支持，但没有实测。
- 状态文件含用户密钥，等同于一把长期有效的解锁钥匙，务必保持 600 权限、不要同步到云盘。
- 不支持带口令的 SSH 私钥；不能从 ssh-agent 单独移除密钥，只能等过期。
- `ssh_add_key` 需要 MCP 进程能拿到 `SSH_AUTH_SOCK`。
- 审批依赖客户端支持 MCP elicitation。

## 测试

```bash
npm test
npx eslint .
```
