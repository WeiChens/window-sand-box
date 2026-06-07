# wsbx — Windows 沙盒终端执行工具

为 AI 提供安全的 Windows 命令行执行环境。使用 Windows **受限令牌**隔离文件系统权限。

## 安装

```bash
git clone <repo>
cd window-sand-box
cargo build --release
# 将 target\release\wsbx.exe 添加到 PATH
```

## 快速入门

```bash
# 直接执行命令（.wsbx\ 目录和配置自动创建，ACL 在首次写入时自动配置）
wsbx exec cmd /c "dir /b"
```

> 首次在可写模式下执行命令时，会自动弹出 UAC 提权对话框配置 ACL，点击「是」即可。

---

## 命令参考

### `wsbx clean`

清理 `wsbx exec` 自动添加到当前目录的所有 ACL 条目。

```bash
# 自动提权（弹出 UAC 对话框）
wsbx clean
```

> **注意**：需要管理员权限，未授权时会自动提权。

### `wsbx exec`

在沙盒中执行命令。

```bash
wsbx exec [选项] <命令...>
```

#### 选项

| 选项 | 说明 |
|------|------|
| `--cwd <目录>` | 工作目录（默认：当前目录） |
| `--readonly` | 只读模式——进程完全没有文件写入权限 |
| `--timeout <秒>` | 超时时间，超时自动终止 |
| `--whitelist <路径>` | 额外的可写入路径（可多次使用，如 `--whitelist D:\data --whitelist E:\cache`） |
| `--no-desktop` | 禁用桌面隔离（默认启用，沙盒进程在私有桌面中运行，防止 GUI 级别攻击） |

#### 使用规则

**外部命令（.exe）**——直接执行：

```bash
wsbx exec git status
wsbx exec node --version
wsbx exec python -c "print('hello')"
```

**CMD 内部命令**——需要加 `cmd /c`：

```bash
wsbx exec cmd /c dir /b
wsbx exec cmd /c "mkdir test && copy file1.txt file2.txt"
wsbx exec cmd /c "echo hello > output.txt && type output.txt"
```

> `mkdir`、`dir`、`del`、`copy`、`ren`、`type`、`echo` 等是 cmd.exe 的内置命令，不是独立 exe，必须通过 `cmd /c` 执行。

**使用 `&&`、`|` 等操作符**——必须用引号包裹传给 CMD：

```bash
# ✅ 正确：&& 传到沙盒内部 CMD
wsbx exec cmd /c "cd .. && dir /b"

# ❌ 错误：&& 被外层 shell 吃掉
wsbx exec cmd /c cd .. && dir /b
```

#### 示例

```bash
# 列出文件（只读模式，最安全）
wsbx exec --readonly cmd /c dir /b

# 在工作目录内创建文件并验证
wsbx exec cmd /c "echo hello > test.txt && type test.txt && del test.txt"

# 运行 git 命令
wsbx exec --cwd C:\projects\my-app git status

# 带超时（10 秒后自动终止）
wsbx exec --timeout 10 python long_running_script.py

# 指定工作目录
wsbx exec --cwd C:\projects\test cmd /c "mkdir build && cd build && cmake .."

# 额外允许写入 D:\output 目录（可多次使用）
wsbx exec --whitelist D:\output cmd /c "copy result.txt D:\output\"

# 禁用桌面隔离（在某些自动化环境中需要）
wsbx exec --no-desktop cmd /c dir /b
```

---

## 配置详解

### 字段说明

| 字段 | 默认值 | 说明 |
|------|--------|------|
| `blacklist` | 系统关键路径 | AI 完全不能访问这些路径（读写均拒绝） |
| `whitelist` | 空 | AI 可以读写删除这些路径（不受工作目录限制） |
| `sensitive_patterns` | `.git`、`.env`、`.ssh` 等 | 工作目录内也拒绝写入的敏感子路径 |

### 示例配置

```json
{
  "blacklist": [
    "C:\\Windows\\System32\\config",
    "C:\\Users\\wei\\.ssh"
  ],
  "whitelist": [
    "D:\\shared_data",
    "\\\\server\\share"
  ],
  "sensitive_patterns": [
    ".git",
    ".env",
    ".ssh",
    ".gnupg",
    "node_modules",
    ".aws",
    ".azure",
    ".kube",
    ".config",
    ".docker"
  ]
}
```

---

## 安全机制

### 三层防御

```
┌─────────────────────────────────────────────┐
│ 第一层：受限令牌（进程身份限制）                │
│                                             │
│  CreateRestrictedToken 创建的子进程：          │
│  ├─ DISABLE_MAX_PRIVILEGE → 禁用所有特权      │
│  ├─ LUA_TOKEN → 模拟标准用户，无法提权         │
│  └─ WRITE_RESTRICTED → 限制写入权限           │
└─────────────────────────────────────────────┘
                     ↓
┌─────────────────────────────────────────────┐
│ 第二层：Capability SID（会话级别隔离）          │
│                                             │
│  每个工作目录有一个唯一随机 SID。               │
│  只有包含此 SID 的令牌才能写入该目录。           │
│  不同工作目录的 SID 不同，互不干扰。             │
└─────────────────────────────────────────────┘
                     ↓
┌─────────────────────────────────────────────┐
│ 第三层：ACL 权限（文件系统控制）                │
│                                             │
│  Allow ACE → 工作目录可读写                    │
│  Deny Write ACE → 敏感目录（.git 等）不可写    │
└─────────────────────────────────────────────┘
```

### 权限模型

| 位置 | 只读模式 | 可写模式 |
|------|----------|----------|
| 工作目录 | 可读 | ✅ 可读写删除 |
| 工作目录内 .git/.env 等 | 可读 | ✅ 可读，不可写 |
| 白名单路径 | 可读 | ✅ 可读写删除 |
| C:\Windows 等系统路径 | ✅ 可读 | ✅ 可读，不可写 |
| 黑名单路径 | ❌ 不可访问 | ❌ 不可访问 |

---

## 常见问题

### Q: `CreateProcessAsUserW failed: 2`

```bash
wsbx exec mkdir hello
# Error: CreateProcessAsUserW failed: 2
```

**原因**：`mkdir` 是 cmd.exe 内部命令，不是独立 exe。

**解决**：加 `cmd /c`：

```bash
wsbx exec cmd /c mkdir hello
```

### Q: 为什么命令外的 `&&` 不按预期工作？

```bash
wsbx exec cmd /c rmdir ..\hello && dir /b
# rmdir 失败但 dir 仍然运行了
```

**原因**：`&&` 被**你当前的 CMD/PowerShell** 解析了，根本没有传到沙盒内部。`dir /b` 是**在你的终端**执行的，不在沙盒内。

**解决**：用引号包裹：

```bash
wsbx exec cmd /c "rmdir ..\hello && dir /b"
```

### Q: 中文输出乱码（`��Ŀ¼`）

**原因**：cmd.exe 输出 GBK 编码，终端使用 UTF-8。

**状态**：✅ 已自动修复。输出会自动从 GBK 转为 UTF-8。

### Q: 提示需要管理员权限

设置 ACL 需要管理员权限。首次在可写模式下执行命令时，会自动弹出 **UAC 提权对话框**：

- 点击「是」即可自动以管理员身份完成 ACL 设置
- 如果 UAC 提权失败，可手动在管理员终端中运行 `wsbx clean` 清理后，重新尝试

### Q: 如何让沙盒进程也能写入工作目录以外的路径？

用 `--whitelist` 选项：

```bash
wsbx exec --whitelist D:\shared cmd /c "copy report.md D:\shared\"
```

可以多次使用：

```bash
wsbx exec --whitelist D:\data --whitelist E:\cache cmd /c "echo ok"
```

> **注意**：白名单路径不会写进全局配置，仅本次运行生效。

### Q: `--no-desktop` 是做什么的？

默认情况下，沙盒进程在**私有 Windows 桌面**中运行，与你的正常桌面隔离。这可以防止：
- 沙盒进程弹出窗口干扰你的操作
- 窗口消息注入攻击
- 剪贴板投毒

如果沙盒进程需要与你的桌面交互（如打开 GUI 窗口），可以禁用：

```bash
wsbx exec --no-desktop my_gui_app.exe
```

### Q: 包含特殊字符（引号、反斜杠）的命令参数怎么传？

wsbx 遵循 Windows 标准 `CommandLineToArgvW` 转义规则，能正确处理各种边界情况：

```bash
# 带空格的路径——自动加引号
wsbx exec cmd /c "type \"C:\Program Files\test.txt\""

# 带引号的参数——自动转义
wsbx exec python -c "print('hello \"world\"')"
```

### Q: 沙盒执行完后，ACL 还在吗？

Capability SID 对应的 Allow ACE 会**永久保留**在目录的 ACL 中。但因为 SID 是随机字符串，没有真实的 Windows 用户或组对应它，**普通进程无法利用**。只有下次 `wsbx exec` 创建的受限令牌才会包含这个 SID。

如需清理，可用 `wsbx clean` 自动移除所有添加的 ACE 条目。

---

## 文件说明

```
.wsbx/                          ← %USERPROFILE%\.wsbx\（全局统一）
├── config.json                 全局配置（黑白名单）
└── cap_sid.json                Capability SID 持久化存储
```

> 旧版 `_wsbx_admin_setup.bat` 已废弃，新版使用自动 UAC 提权，无需手动批处理文件。

---

## 与 codex-windows-sandbox 的对比

| 特性 | codex-windows-sandbox | wsbx |
|------|----------------------|------|
| 用户账户 | 创建专用 Windows 用户 | 当前用户 + 受限令牌 |
| 网络隔离 | WFP 内核级过滤 | （未实现） |
| 设置方式 | 独立 elevated 进程 | 内联提权 |
| 工作目录 | 多个 writable root | 一个会话一个工作目录 |
| 黑白名单 | PermissionProfile | JSON 配置文件 |
| 复杂度 | 67 个文件 | ~12 个文件 |
| 需要管理员 | 是（创建用户、WFP） | 仅 ACL 设置时需要 |
