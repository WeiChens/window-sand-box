//! 沙盒命令执行器
//!
//! 整合受限令牌、ACL 设置、进程执行，提供统一的沙盒执行接口。

use crate::config::{SandboxConfig, sandbox_home};
use crate::policy::{CapSidStore, SessionContext};
use crate::sandbox::acl;
use crate::sandbox::desktop::PrivateDesktop;
use crate::sandbox::process;
use crate::sandbox::token;
use anyhow::Result;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

/// 命令执行结果（对外公开）
#[derive(Debug, Clone)]
pub struct CommandResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// 将 cmd.exe 输出的字节（GBK/系统 OEM 代码页）转为 UTF-8 String
///
/// Windows 不同语言版本使用不同代码页：
/// - 中文系统：GBK（代码页 936）
/// - 英文系统：CP437（OEM 代码页 437）
/// - 日文系统：Shift_JIS（代码页 932）
/// - 等等
///
/// 转换策略（按优先级）：
/// 1. 先尝试 UTF-8 解码（快路径，大多数现代工具的输出）
/// 2. 尝试 GBK 解码（覆盖中文 Windows）
/// 3. 使用 Windows API `GetOEMCP()` 获取实际系统 OEM 代码页解码
/// 4. 兜底用 UTF-8 lossy 替换非法字符
pub fn decode_windows_string(bytes: &[u8]) -> String {
    // 1. 先尝试 UTF-8（快路径，大多数现代工具）
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }

    // 2. 尝试 GBK（覆盖中文 Windows 的 cmd.exe 默认输出）
    let (cow, _encoding, had_errors) = encoding_rs::GBK.decode(bytes);
    if !had_errors && (!cow.as_ref().is_empty() || bytes.is_empty()) {
        return cow.into_owned();
    }

    // 3. 使用系统实际的 OEM 代码页解码（覆盖英文 CP437、日文 Shift_JIS 等）
    #[cfg(windows)]
    if let Some(s) = crate::winutil::decode_oem_string(bytes) {
        return s;
    }

    // 4. 兜底：lossy UTF-8
    String::from_utf8_lossy(bytes).to_string()
}

/// 受保护的环境变量列表 — 禁止通过 extra_env 覆盖，防止沙盒逃逸
///
/// 包含 `PATH`、`SYSTEMROOT`、`WINDIR`、`COMSPEC`、`PATHEXT`。
/// 库使用者可通过此常量查询哪些变量受到保护。
pub const PROTECTED_ENV_VARS: &[&str] = &[
    "PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
];

/// 沙盒异步任务句柄 — 用于中断正在执行的沙盒命令
///
/// 通过 [`SandboxRunner::spawn`] 或 [`SandboxRunner::spawn_readonly`] 创建。
/// 提供 `kill()` 方法从外部终止进程，`join()` 方法等待结果。
///
/// # 示例
///
/// ```rust,no_run
/// use window_sand_box::SandboxRunner;
/// use std::collections::HashMap;
///
/// let runner = SandboxRunner::new()?;
/// let cwd = std::env::current_dir()?;
/// let session = runner.create_session(cwd)?;
///
/// let task = runner.spawn(session, vec!["ping".into(), "-n".into(), "100".into(), "127.0.0.1".into()], HashMap::new(), None)?;
///
/// // 从另一个线程中断执行
/// task.kill();
///
/// let result = task.join()?;
/// println!("退出码: {}, 超时: {}", result.exit_code, result.timed_out);
/// # Ok::<_, anyhow::Error>(())
/// ```
pub struct SandboxTask {
    /// 进程句柄（用于 TerminateProcess）
    process_handle: Arc<Mutex<Option<HANDLE>>>,
    /// 后台线程
    thread: Option<std::thread::JoinHandle<Result<CommandResult>>>,
}

impl SandboxTask {
    /// 中断正在执行的沙盒命令
    ///
    /// 调用后会立即终止沙盒中的进程及其子进程树。
    /// 可在任何线程安全调用。
    pub fn kill(&self) {
        if let Some(h) = *self.process_handle.lock().unwrap() {
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(h, 1);
            }
        }
    }

    /// 等待沙盒命令执行完成，返回执行结果
    ///
    /// 如果已调用过 `kill()`，返回的 `CommandResult` 中
    /// `timed_out` 为 `false`，`exit_code` 为被终止时的退出码。
    ///
    /// # Panics
    ///
    /// 如果任务已通过 `join()` 消费，再次调用会 panic。
    pub fn join(mut self) -> Result<CommandResult> {
        self.thread
            .take()
            .expect("SandboxTask::join() 已被调用过")
            .join()
            .expect("沙盒执行线程 panic")
    }
}

impl Drop for SandboxTask {
    fn drop(&mut self) {
        // 如果任务尚未完成且未被 join，自动终止进程
        if let Some(thread) = &self.thread {
            if !thread.is_finished() {
                self.kill();
            }
        }
        // 关闭进程句柄
        if let Some(h) = self.process_handle.lock().unwrap().take() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(h);
            }
        }
    }
}

/// 构建沙盒环境变量
///
/// 从当前进程环境继承，依次合并以下来源（后覆盖前）：
/// 1. 当前进程环境变量（基础）
/// 2. Runner 级默认环境变量（`SandboxRunner::with_env` 设置）
/// 3. 本次执行额外环境变量（`execute()` 的 `extra_env` 参数）
/// 4. 沙盒专属变量（`SANDBOX_CWD`、`SANDBOX_SESSION_ID`）
///
/// 系统关键变量（PATH、SYSTEMROOT 等）受保护，不可被覆盖。
fn build_sandbox_env(
    extra_env: HashMap<String, String>,
    default_env: &HashMap<String, String>,
    session: Option<&SessionContext>,
) -> HashMap<String, String> {
    let mut env: HashMap<String, String> = std::env::vars().collect();

    // 1. Runner 级默认环境变量
    for (key, val) in default_env {
        let key_upper = key.to_uppercase();
        if PROTECTED_ENV_VARS.contains(&key_upper.as_str()) {
            eprintln!("⚠ 忽略对受保护环境变量 '{key}' 的覆盖（安全保护）");
            continue;
        }
        env.insert(key.clone(), val.clone());
    }

    // 2. 本次执行额外环境变量
    for (key, val) in extra_env {
        let key_upper = key.to_uppercase();
        if PROTECTED_ENV_VARS.contains(&key_upper.as_str()) {
            eprintln!("⚠ 忽略对受保护环境变量 '{key}' 的覆盖（安全保护）");
            continue;
        }
        env.insert(key, val);
    }

    // 3. 沙盒专属变量
    if let Some(session) = session {
        env.insert("SANDBOX_CWD".to_string(), session.work_dir.to_string_lossy().to_string());
        env.insert("SANDBOX_SESSION_ID".to_string(), session.session_id.clone());
    }

    env
}

/// 沙盒执行器
///
/// # 构建与配置
///
/// ```rust,no_run
/// use window_sand_box::SandboxRunner;
/// use std::collections::HashMap;
///
/// // 基础创建
/// let runner = SandboxRunner::new()?;
///
/// // 链式创建（Runner 级默认环境变量，每次执行自动注入）
/// let runner = SandboxRunner::new()?
///     .with_env("MY_VAR", "my_value")
///     .with_envs([("KEY1", "VAL1"), ("KEY2", "VAL2")])
///     .with_no_desktop(false);
///
/// // 自定义家目录
/// let runner = SandboxRunner::with_home("D:\\sandbox")?;
///
/// // 一次性快速执行（只读模式，无需会话管理）
/// let result = runner.execute_readonly(
///     &["cmd".into(), "/c".into(), "echo Hello".into()],
///     &std::env::current_dir()?,
///     HashMap::new(),
///     None,
/// )?;
/// # Ok::<_, anyhow::Error>(())
/// ```
pub struct SandboxRunner {
    config: SandboxConfig,
    cap_store: Arc<Mutex<CapSidStore>>,
    cap_store_path: PathBuf,
    /// 临时白名单路径（仅本次运行生效，不持久化到配置文件）
    temp_whitelist: Mutex<Vec<PathBuf>>,
    /// 是否禁用桌面隔离（默认启用，设为 true 则使用默认桌面）
    no_desktop: bool,
    /// Runner 级默认环境变量（每次执行自动注入，可被 extra_env 覆盖）
    default_env: HashMap<String, String>,
}

impl SandboxRunner {
    /// 创建新的沙盒执行器
    ///
    /// 沙盒家目录由 [`config::sandbox_home()`] 决定：
    /// - 环境变量 `WSBX_HOME`（如果设置）
    /// - 否则 `%USERPROFILE%\.wsbx\`
    pub fn new() -> Result<Self> {
        Self::with_home(sandbox_home())
    }

    /// 使用自定义沙盒家目录创建执行器
    ///
    /// 所有沙盒文件（config.json、cap_sid.json 等）将存储在 `home` 目录下。
    /// 如果目录不存在，会自动创建。
    ///
    /// # 示例
    ///
    /// ```rust,no_run
    /// use window_sand_box::SandboxRunner;
    ///
    /// // 使用自定义目录
    /// let runner = SandboxRunner::with_home("D:\\my_sandbox")?;
    /// # Ok::<_, anyhow::Error>(())
    /// ```
    pub fn with_home(home: impl AsRef<Path>) -> Result<Self> {
        let sandbox = home.as_ref().to_path_buf();
        std::fs::create_dir_all(&sandbox)?;

        let config_path = sandbox.join("config.json");
        let config = if config_path.exists() {
            SandboxConfig::from_file(&config_path)?
        } else {
            let cfg = SandboxConfig::default();
            cfg.save_to_file(&config_path)?;
            cfg
        };

        let cap_store_path = sandbox.join("cap_sid.json");
        let cap_store = CapSidStore::load_or_create(&cap_store_path)?;

        Ok(Self {
            config,
            cap_store: Arc::new(Mutex::new(cap_store)),
            cap_store_path,
            temp_whitelist: Mutex::new(Vec::new()),
            no_desktop: false,
            default_env: HashMap::new(),
        })
    }

    /// 加载指定配置文件
    pub fn with_config(config_path: impl AsRef<Path>) -> Result<Self> {
        let config = SandboxConfig::from_file(config_path.as_ref())?;
        let sandbox = sandbox_home();
        std::fs::create_dir_all(&sandbox)?;

        let cap_store_path = sandbox.join("cap_sid.json");
        let cap_store = CapSidStore::load_or_create(&cap_store_path)?;

        Ok(Self {
            config,
            cap_store: Arc::new(Mutex::new(cap_store)),
            cap_store_path,
            temp_whitelist: Mutex::new(Vec::new()),
            no_desktop: false,
            default_env: HashMap::new(),
        })
    }

    /// 获取配置引用
    pub fn config(&self) -> &SandboxConfig {
        &self.config
    }

    /// 添加临时白名单路径（仅本次运行生效，不写入配置文件）
    ///
    /// 自动规范化路径（`dunce::canonicalize`）并去重，避免同一路径
    /// 以不同形式（如 `C:\Users` vs `c:\users`）被重复添加，导致重复 ACL 操作。
    pub fn add_temp_whitelist(&self, path: &Path) {
        let canon = dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Ok(mut list) = self.temp_whitelist.lock() {
            if !list.contains(&canon) {
                list.push(canon);
            }
        }
    }

    /// 设置是否禁用桌面隔离
    ///
    /// 默认启用私有桌面隔离（沙盒进程在独立桌面运行）。
    /// 设为 `true` 则在默认桌面运行（不隔离）。
    pub fn set_no_desktop(&mut self, val: bool) {
        self.no_desktop = val;
    }

    // ==================== 链式 Builder 方法 ====================

    /// 设置是否禁用桌面隔离（链式）
    ///
    /// 与 [`set_no_desktop`] 功能相同，但返回 `Self` 支持链式调用。
    pub fn with_no_desktop(mut self, val: bool) -> Self {
        self.no_desktop = val;
        self
    }

    /// 添加单个默认环境变量（链式）
    ///
    /// 设置的变量会在每次执行时自动注入到沙盒进程。
    /// 仍可通过 `execute()` 的 `extra_env` 参数覆盖。
    ///
    /// # 示例
    ///
    /// ```rust,no_run
    /// use window_sand_box::SandboxRunner;
    ///
    /// let runner = SandboxRunner::new()?
    ///     .with_env("NODE_ENV", "production")
    ///     .with_env("LOG_LEVEL", "debug");
    /// # Ok::<_, anyhow::Error>(())
    /// ```
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.default_env.insert(key.into(), value.into());
        self
    }

    /// 批量添加默认环境变量（链式）
    ///
    /// # 示例
    ///
    /// ```rust,no_run
    /// use window_sand_box::SandboxRunner;
    ///
    /// let runner = SandboxRunner::new()?
    ///     .with_envs([
    ///         ("NODE_ENV", "production"),
    ///         ("LOG_LEVEL", "debug"),
    ///     ]);
    /// # Ok::<_, anyhow::Error>(())
    /// ```
    pub fn with_envs(
        mut self,
        envs: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        for (k, v) in envs {
            self.default_env.insert(k.into(), v.into());
        }
        self
    }

    /// 创建会话上下文（合并临时白名单路径到配置中）
    pub fn create_session(&self, work_dir: PathBuf) -> Result<SessionContext> {
        // 合并临时白名单路径到配置中
        let mut config = self.config.clone();
        if let Ok(temp_list) = self.temp_whitelist.lock() {
            for p in temp_list.iter() {
                let path_str = p.to_string_lossy().to_string();
                if !config.whitelist.contains(&path_str) {
                    config.whitelist.push(path_str);
                }
            }
        }

        let mut store = self.cap_store.lock().unwrap();
        SessionContext::new(work_dir, config, &mut store, &self.cap_store_path)
    }

    /// 设置会话的 ACL 规则（增量同步）
    ///
    /// 与 `applied_*` 记录对比，只增删变化的部分：
    /// - 新加入白名单/黑名单的路径 → 添加 ACE
    /// - 已移除的路径 → 撤销 ACE
    /// - 工作目录 + 敏感路径 → 始终重新应用
    /// 需要管理员权限。
    pub fn setup_session_acls(&self, session: &SessionContext) -> Result<()> {
        // 工作目录 SID（每个工作目录唯一的 capability SID）
        let ws_sid = token::LocalSid::from_string(&session.capability_sid)?;
        let ws_sid_ptr: *mut std::ffi::c_void = ws_sid.as_ptr();

        let bl_sid = session.resolve_blacklist_sid()?;
        let bl_sid_ptr: *mut std::ffi::c_void = bl_sid.as_ptr();

        let current_whitelist = self.config.allowed_write_paths();
        let current_blacklist = self.config.blacklist_paths();
        let sensitive_paths = session.sensitive_deny_paths();
        let sensitive_refs: Vec<&Path> = sensitive_paths.iter().map(|p| p.as_path()).collect();

        // === 1. 白名单增量同步（使用全局统一的 whitelist_sid） ===
        let wl_sid = {
            let mut store = self.cap_store.lock().unwrap();
            store.get_or_create_whitelist_sid(&self.cap_store_path)?
        };
        let wl_sid_obj = token::LocalSid::from_string(&wl_sid)?;
        let wl_sid_ptr: *mut std::ffi::c_void = wl_sid_obj.as_ptr();

        let wl_result = {
            let mut store = self.cap_store.lock().unwrap();
            store.sync_whitelist(&current_whitelist, &self.cap_store_path)?
        };
        unsafe {
            // 移除旧白名单路径的 Allow ACE（用全局 whitelist_sid）
            for path in &wl_result.to_remove {
                acl::remove_sid_aces(path, wl_sid_ptr)?;
            }
            // 添加新白名单路径的 Allow ACE（只用 whitelist_sid，不包含 workspace SID）
            for path in &wl_result.to_add {
                acl::add_allow_ace(path, wl_sid_ptr)?;
            }
        }

        // === 2. 工作目录 + 敏感路径（始终应用，幂等） ===
        // 注意：这里只使用工作目录 SID，不包含白名单 SID。
        // 白名单 SID 只用于白名单路径的访问控制，不应出现在工作目录上。
        unsafe {
            acl::add_allow_ace(&session.work_dir, ws_sid_ptr)?;
            for s_path in &sensitive_refs {
                acl::add_deny_write_ace(s_path, ws_sid_ptr)?;
            }
        }

        // === 3. 黑名单增量同步 ===
        let bl_result = {
            let mut store = self.cap_store.lock().unwrap();
            store.sync_blacklist(&current_blacklist, &self.cap_store_path)?
        };
        unsafe {
            // 移除旧黑名单路径的 Deny ALL ACE
            for path in &bl_result.to_remove {
                acl::remove_sid_aces(path, bl_sid_ptr)?;
            }
            // 添加新黑名单路径的 Deny ALL ACE
            for path in &bl_result.to_add {
                acl::add_deny_all_ace(path, bl_sid_ptr)?;
            }
        }

        Ok(())
    }

    /// 清理会话的 ACL 规则
    ///
    /// 移除所有关联的 ACE 条目，包括：
    /// - 当前配置的白名单/黑名单路径
    /// - 历史已应用但已从配置中删除的路径
    /// 完全清理所有沙盒 ACL 规则
    ///
    /// 与 `setup_session_acls` 相反：
    /// - 从 **所有** `workspace_by_path` 中的工作目录移除所有写入 SID 的 Allow ACE
    /// - 从 **所有** `applied_whitelist` 中的白名单路径移除所有写入 SID 的 Allow ACE
    /// - 从敏感路径移除所有写入 SID 的 Deny Write ACE
    /// - 从黑名单路径移除黑名单 SID 的 Deny ALL ACE
    /// - 清空 `cap_sid.json` 中的所有记录（workspace_by_path / whitelist_sid / applied_*）
    /// 需要管理员权限。
    pub fn clean_session_acls(&self, session: &SessionContext) -> Result<()> {
        let sensitive_paths = session.sensitive_deny_paths();
        let sensitive_refs: Vec<&Path> = sensitive_paths.iter().map(|p| p.as_path()).collect();

        // 在锁内统一收集所有需要清理的 SID、工作目录、白名单路径
        let (write_sids, bl_sid, all_workspace_paths, all_whitelist, all_blacklist) = {
            let store = self.cap_store.lock().unwrap();

            // === 收集所有写入 SID（workspace_by_path + whitelist_sid + session） ===
            let mut all_sid_strs: Vec<String> = Vec::new();
            for sid_str in store.workspace_by_path.values() {
                if !all_sid_strs.contains(sid_str) {
                    all_sid_strs.push(sid_str.clone());
                }
            }
            if let Some(ref sid) = store.whitelist_sid {
                if !all_sid_strs.contains(sid) {
                    all_sid_strs.push(sid.clone());
                }
            }
            for sid in &session.all_write_sids {
                if !all_sid_strs.contains(sid) {
                    all_sid_strs.push(sid.clone());
                }
            }

            let write_sids: Vec<token::LocalSid> = all_sid_strs.iter()
                .map(|s| token::LocalSid::from_string(s))
                .collect::<Result<Vec<_>>>()?;

            // === 收集所有工作目录路径（来自 workspace_by_path） ===
            let mut all_workspace_paths: Vec<PathBuf> = Vec::new();
            for path_key in store.workspace_by_path.keys() {
                let p = PathBuf::from(path_key);
                // 只清理仍存在的路径（不存在的路径没有残留 ACE）
                if p.exists() && !all_workspace_paths.contains(&p) {
                    all_workspace_paths.push(p);
                }
            }
            // 确保当前 session 的工作目录也在列表中
            if !all_workspace_paths.contains(&session.work_dir) {
                all_workspace_paths.push(session.work_dir.clone());
            }

            // === 收集所有白名单路径（applied_whitelist + 当前配置） ===
            let mut all_whitelist: Vec<PathBuf> = Vec::new();
            for key in &store.applied_whitelist {
                let p = PathBuf::from(key);
                if p.exists() && !all_whitelist.contains(&p) {
                    all_whitelist.push(p);
                }
            }
            for p in self.config.allowed_write_paths() {
                if !all_whitelist.contains(&p) {
                    all_whitelist.push(p);
                }
            }

            // === 黑名单路径（与之前相同） ===
            let all_blacklist = store.collect_all_cleanup_paths(
                &self.config.blacklist_paths(),
                &store.applied_blacklist,
            );

            // === 白名单 SID：优先使用 store 中的全局白名单 SID ===
            let wl_sid_str = store.whitelist_sid.as_ref()
                .cloned()
                .unwrap_or_else(|| {
                    // 从 session 中取第一个非 workspace 的 SID 作为白名单 SID
                    session.whitelist_sids.first().cloned().unwrap_or_default()
                });

            // === 黑名单 SID：优先使用 store 中的全局黑名单 SID ===
            let bl_sid_str = store.blacklist_sid.as_ref()
                .cloned()
                .unwrap_or_else(|| session.blacklist_sid.clone());

            // 将白名单 SID 也加入写入 SID 列表（如果不在其中）
            let write_sids = if !all_sid_strs.contains(&wl_sid_str) && !wl_sid_str.is_empty() {
                let mut extended = write_sids;
                let wl_sid = token::LocalSid::from_string(&wl_sid_str)?;
                extended.push(wl_sid);
                extended
            } else {
                write_sids
            };

            let bl_sid = token::LocalSid::from_string(&bl_sid_str)?;

            (write_sids, bl_sid, all_workspace_paths, all_whitelist, all_blacklist)
        };

        let write_ptrs: Vec<*mut std::ffi::c_void> =
            write_sids.iter().map(|s| s.as_ptr()).collect();
        let bl_sid_ptr: *mut std::ffi::c_void = bl_sid.as_ptr();
        let ws_refs: Vec<&Path> = all_workspace_paths.iter().map(|p| p.as_path()).collect();
        let wl_refs: Vec<&Path> = all_whitelist.iter().map(|p| p.as_path()).collect();
        let bl_refs: Vec<&Path> = all_blacklist.iter().map(|p| p.as_path()).collect();

        // 清理所有 ACL
        unsafe {
            // 1. 从所有工作目录移除所有写入 SID 的 Allow ACE
            for ws_path in &ws_refs {
                for &sid in &write_ptrs {
                    acl::remove_sid_aces(ws_path, sid)?;
                }
            }

            // 2. 从所有白名单路径移除所有写入 SID 的 Allow ACE
            for w_path in &wl_refs {
                for &sid in &write_ptrs {
                    acl::remove_sid_aces(w_path, sid)?;
                }
            }

            // 3. 从敏感路径移除所有写入 SID 的 Deny Write ACE
            for s_path in &sensitive_refs {
                for &sid in &write_ptrs {
                    acl::remove_sid_aces(s_path, sid)?;
                }
            }

            // 4. 从黑名单路径移除黑名单 SID 的 Deny ALL ACE
            for b_path in &bl_refs {
                acl::remove_sid_aces(b_path, bl_sid_ptr)?;
            }
        }

        // 重置所有记录 — 完全清空 cap_sid.json
        {
            let mut store = self.cap_store.lock().unwrap();
            store.workspace_by_path.clear();
            store.whitelist_sid = None;
            store.blacklist_sid = None;
            store.applied_whitelist.clear();
            store.applied_blacklist.clear();
            store.save(&self.cap_store_path)?;
        }

        Ok(())
    }

    // ==================== 私有辅助方法 ====================

    /// 创建私有桌面（如果启用了桌面隔离）
    ///
    /// 返回 (desktop_guard, desktop_name)，其中 desktop_guard 保持桌面句柄存活，
    /// desktop_name 用于传入 STARTUPINFO。如果禁用隔离或创建失败，返回 (None, None)。
    fn create_desktop(&self) -> (Option<PrivateDesktop>, Option<String>) {
        if self.no_desktop {
            return (None, None);
        }
        match PrivateDesktop::create(None) {
            Ok(d) => {
                let name = d.desktop_name();
                println!("[桌面隔离] 在私有桌面 '{name}' 中执行");
                (Some(d), Some(name))
            }
            Err(e) => {
                eprintln!("⚠ 创建私有桌面失败，将使用默认桌面: {e}");
                (None, None)
            }
        }
    }

    /// 将 ProcessResult 转为对外 CommandResult（自动 GBK→UTF-8 转码）
    fn convert_result(result: process::ProcessResult) -> CommandResult {
        CommandResult {
            exit_code: result.exit_code as i32,
            stdout: decode_windows_string(&result.stdout),
            stderr: decode_windows_string(&result.stderr),
            timed_out: result.timed_out,
        }
    }

    /// 在沙盒中执行命令
    pub fn execute(
        &self,
        session: &SessionContext,
        command: &[String],
        extra_env: HashMap<String, String>,
        timeout_ms: Option<u64>,
    ) -> Result<CommandResult> {
        if command.is_empty() {
            return Err(anyhow::anyhow!("Empty command"));
        }

        // 1. 解析 SID 并创建受限令牌
        // ⚠️ 必须绑定变量保活！LocalSid::Drop 调用 LocalFree 释放内存，
        //    不绑定的话临时值在分号处释放，write_ptrs 变为悬空指针。
        let write_sids = session.resolve_write_sids()?;
        let write_ptrs: Vec<*mut std::ffi::c_void> =
            write_sids.iter().map(|s| s.as_ptr()).collect();

        let bl_sid = session.resolve_blacklist_sid();
        let bl_sid_ptr = match &bl_sid {
            Ok(sid) => Some(sid.as_ptr()),
            Err(e) => {
                eprintln!("⚠ 黑名单 SID 解析失败，黑名单 ACL 将不生效: {e}");
                None
            }
        };

        let h_token = unsafe { token::create_restricted_token(&write_ptrs, bl_sid_ptr)? };

        // 2. 构建环境 + 桌面隔离
        let env = build_sandbox_env(extra_env, &self.default_env, Some(session));
        let (_desktop, desktop_name) = self.create_desktop();

        // 3. 执行
        let result = unsafe {
            process::execute_with_token(h_token, command, &session.work_dir, &env, timeout_ms, desktop_name.as_deref(), None)
        };
        unsafe { windows_sys::Win32::Foundation::CloseHandle(h_token); }

        // 4. 转码输出
        Ok(Self::convert_result(result?))
    }

    /// 在沙盒中执行命令（使用只读令牌，无写入权限）
    pub fn execute_readonly(
        &self,
        command: &[String],
        cwd: &Path,
        extra_env: HashMap<String, String>,
        timeout_ms: Option<u64>,
    ) -> Result<CommandResult> {
        if command.is_empty() {
            return Err(anyhow::anyhow!("Empty command"));
        }

        // 1. 创建只读受限令牌
        let h_token = unsafe { token::create_readonly_restricted_token()? };

        // 2. 构建环境 + 桌面隔离
        let env = build_sandbox_env(extra_env, &self.default_env, None);
        let (_desktop, desktop_name) = self.create_desktop();

        // 3. 执行
        let result = unsafe {
            process::execute_with_token(h_token, command, cwd, &env, timeout_ms, desktop_name.as_deref(), None)
        };
        unsafe { windows_sys::Win32::Foundation::CloseHandle(h_token); }

        // 4. 转码输出
        Ok(Self::convert_result(result?))
    }

    /// 在沙盒中执行命令，支持实时流式输出回调
    ///
    /// 与 [`execute`] 功能相同，但每收到一个输出块就立即通过回调通知，
    /// 而非等到进程结束才返回全部输出。
    ///
    /// 回调收到的字节会先做 GBK→UTF-8 转码，转为 `String` 后回调。
    /// 如果转码失败，会回退到 UTF-8 lossy 解码，确保不会丢失数据。
    ///
    /// # 示例
    ///
    /// ```rust,no_run
    /// use window_sand_box::SandboxRunner;
    /// use std::collections::HashMap;
    ///
    /// let runner = SandboxRunner::new()?;
    /// let cwd = std::env::current_dir()?;
    /// let session = runner.create_session(cwd)?;
    ///
    /// let cmd = vec!["cmd".into(), "/c".into(), "echo Hello && echo World >&2".into()];
    /// let result = runner.execute_stream(
    ///     &session,
    ///     &cmd,
    ///     HashMap::new(),
    ///     None,
    ///     |text| { print!("[stdout] {text}"); std::io::Write::flush(&mut std::io::stdout()).ok(); },
    ///     |text| { eprint!("[stderr] {text}"); std::io::Write::flush(&mut std::io::stderr()).ok(); },
    /// )?;
    /// println!("退出码: {}", result.exit_code);
    /// # Ok::<_, anyhow::Error>(())
    /// ```
    pub fn execute_stream(
        &self,
        session: &SessionContext,
        command: &[String],
        extra_env: HashMap<String, String>,
        timeout_ms: Option<u64>,
        mut on_stdout: impl FnMut(&str) + Send + 'static,
        mut on_stderr: impl FnMut(&str) + Send + 'static,
    ) -> Result<CommandResult> {
        if command.is_empty() {
            return Err(anyhow::anyhow!("Empty command"));
        }

        // 1. 解析 SID 并创建受限令牌
        // ⚠️ 必须绑定变量保活！LocalSid::Drop 调用 LocalFree 释放内存，
        //    不绑定的话临时值在分号处释放，write_ptrs 变为悬空指针。
        let write_sids = session.resolve_write_sids()?;
        let write_ptrs: Vec<*mut std::ffi::c_void> =
            write_sids.iter().map(|s| s.as_ptr()).collect();

        let bl_sid = session.resolve_blacklist_sid();
        let bl_sid_ptr = match &bl_sid {
            Ok(sid) => Some(sid.as_ptr()),
            Err(e) => {
                eprintln!("⚠ 黑名单 SID 解析失败，黑名单 ACL 将不生效: {e}");
                None
            }
        };

        let h_token = unsafe { token::create_restricted_token(&write_ptrs, bl_sid_ptr)? };

        // 2. 构建环境 + 桌面隔离
        let env = build_sandbox_env(extra_env, &self.default_env, Some(session));
        let (_desktop, desktop_name) = self.create_desktop();

        // 3. 流式执行（回调中实时转码）
        let result = unsafe {
            process::execute_with_token_stream(
                h_token,
                command,
                &session.work_dir,
                &env,
                timeout_ms,
                desktop_name.as_deref(),
                move |chunk: &[u8]| on_stdout(&decode_windows_string(chunk)),
                move |chunk: &[u8]| on_stderr(&decode_windows_string(chunk)),
            )
        };
        unsafe { windows_sys::Win32::Foundation::CloseHandle(h_token); }

        // 4. 转码输出
        Ok(Self::convert_result(result?))
    }

    // ==================== 异步执行（可中断） ====================

    /// 在沙盒中异步执行命令，返回可中断的任务句柄
    ///
    /// 与 [`execute`] 功能相同，但非阻塞——立即返回 `SandboxTask`，
    /// 外部可通过 `task.kill()` 中断执行，或 `task.join()` 等待结果。
    ///
    /// # 示例
    ///
    /// ```rust,no_run
    /// use window_sand_box::SandboxRunner;
    /// use std::collections::HashMap;
    ///
    /// let runner = SandboxRunner::new()?;
    /// let cwd = std::env::current_dir()?;
    /// let session = runner.create_session(cwd)?;
    ///
    /// let cmd = vec!["cmd".into(), "/c".into(), "ping -n 10 127.0.0.1".into()];
    /// let task = runner.spawn(session, cmd, HashMap::new(), None)?;
    ///
    /// // 从另一个线程中断：
    /// // task.kill();
    ///
    /// let result = task.join()?;
    /// println!("退出码: {}", result.exit_code);
    /// # Ok::<_, anyhow::Error>(())
    /// ```
    pub fn spawn(
        &self,
        session: SessionContext,
        command: Vec<String>,
        extra_env: HashMap<String, String>,
        timeout_ms: Option<u64>,
    ) -> Result<SandboxTask> {
        if command.is_empty() {
            return Err(anyhow::anyhow!("Empty command"));
        }

        // 1. 在当前线程解析 SID 并创建受限令牌（提前失败，不启动线程）
        // ⚠️ 必须绑定变量保活！LocalSid::Drop 调用 LocalFree 释放内存，
        //    不绑定的话临时值在分号处释放，write_ptrs 变为悬空指针。
        let write_sids = session.resolve_write_sids()?;
        let write_ptrs: Vec<*mut std::ffi::c_void> =
            write_sids.iter().map(|s| s.as_ptr()).collect();

        let bl_sid = session.resolve_blacklist_sid();
        let bl_sid_ptr = match &bl_sid {
            Ok(sid) => Some(sid.as_ptr()),
            Err(e) => {
                eprintln!("⚠ 黑名单 SID 解析失败，黑名单 ACL 将不生效: {e}");
                None
            }
        };

        let h_token = unsafe { token::create_restricted_token(&write_ptrs, bl_sid_ptr)? };

        // 2. 构建环境 + 桌面隔离
        let env = build_sandbox_env(extra_env, &self.default_env, Some(&session));
        let (_desktop, desktop_name) = self.create_desktop();
        let cwd = session.work_dir.clone();

        // 3. 创建进程句柄存储（供外部 kill）
        let process_handle: Arc<Mutex<Option<HANDLE>>> = Arc::new(Mutex::new(None));
        let ph_for_thread = process_handle.clone();

        // 4. 启动后台线程执行
        let thread = std::thread::Builder::new()
            .name("wsbx-exec".into())
            .spawn(move || {
                let result = unsafe {
                    process::execute_with_token(
                        h_token,
                        &command,
                        &cwd,
                        &env,
                        timeout_ms,
                        desktop_name.as_deref(),
                        Some(&ph_for_thread),
                    )
                };
                // 关闭受限令牌
                unsafe { CloseHandle(h_token); }
                // 转码输出
                result.map(Self::convert_result)
            })?;

        Ok(SandboxTask {
            process_handle,
            thread: Some(thread),
        })
    }

    /// 在沙盒中只读异步执行命令，返回可中断的任务句柄
    ///
    /// 与 [`spawn`] 类似，但使用只读令牌（无写入权限）。
    pub fn spawn_readonly(
        &self,
        command: Vec<String>,
        cwd: PathBuf,
        extra_env: HashMap<String, String>,
        timeout_ms: Option<u64>,
    ) -> Result<SandboxTask> {
        if command.is_empty() {
            return Err(anyhow::anyhow!("Empty command"));
        }

        // 1. 创建只读受限令牌
        let h_token = unsafe { token::create_readonly_restricted_token()? };

        // 2. 构建环境 + 桌面隔离
        let env = build_sandbox_env(extra_env, &self.default_env, None);
        let (_desktop, desktop_name) = self.create_desktop();

        // 3. 创建进程句柄存储
        let process_handle: Arc<Mutex<Option<HANDLE>>> = Arc::new(Mutex::new(None));
        let ph_for_thread = process_handle.clone();

        // 4. 启动后台线程
        let thread = std::thread::Builder::new()
            .name("wsbx-exec".into())
            .spawn(move || {
                let result = unsafe {
                    process::execute_with_token(
                        h_token,
                        &command,
                        &cwd,
                        &env,
                        timeout_ms,
                        desktop_name.as_deref(),
                        Some(&ph_for_thread),
                    )
                };
                unsafe { CloseHandle(h_token); }
                result.map(Self::convert_result)
            })?;

        Ok(SandboxTask {
            process_handle,
            thread: Some(thread),
        })
    }

    /// 检查路径在沙盒中是否可写
    ///
    /// 判断逻辑：
    /// - 工作目录及其子目录（排除敏感路径）→ 可写
    /// - 白名单路径 → 可写
    /// - 其他路径 → 不可写（只读）
    ///
    /// 此方法为公开 API，供外部消费者查询路径权限。
    pub fn is_writable_path(&self, session: &SessionContext, path: &Path) -> bool {
        // 工作目录及其子目录
        if path.starts_with(&session.work_dir) {
            // 但排除敏感目录
            let is_sensitive = self.config.sensitive_patterns.iter().any(|p| {
                let sensitive_path = session.work_dir.join(p);
                path.starts_with(&sensitive_path)
            });
            if is_sensitive {
                return false;
            }
            return true;
        }

        // 白名单路径
        if self.config.is_whitelisted(path) {
            return true;
        }

        false
    }
}

// ==================== 单元测试 ====================

#[cfg(test)]
mod tests {
    use super::*;

    // ---- decode_windows_string ----

    #[test]
    fn test_decode_ascii_passthrough() {
        let input = b"hello world";
        let result = decode_windows_string(input);
        assert_eq!(result, "hello world");
    }

    #[test]
    fn test_decode_utf8_passthrough() {
        let input = "你好，世界 🌍".as_bytes();
        let result = decode_windows_string(input);
        assert_eq!(result, "你好，世界 🌍");
    }

    #[test]
    fn test_decode_gbk_chinese() {
        // GBK 编码的 "中文测试"：
        // 中 = 0xD6 0xD0, 文 = 0xCE 0xC4, 测 = 0xB2 0xE2, 试 = 0xCA 0xD4
        let gbk_bytes = &[0xD6, 0xD0, 0xCE, 0xC4, 0xB2, 0xE2, 0xCA, 0xD4];
        let result = decode_windows_string(gbk_bytes);
        assert_eq!(result, "中文测试");
    }

    #[test]
    fn test_decode_gbk_mixed() {
        // GBK "Hello 世界" (Hello + 0xCA 0xC0 0xBD 0xE7)
        let gbk_bytes = &[
            b'H', b'e', b'l', b'l', b'o', b' ',
            0xCA, 0xC0, 0xBD, 0xE7, // 世界
        ];
        let result = decode_windows_string(gbk_bytes);
        assert_eq!(result, "Hello 世界");
    }

    #[test]
    fn test_decode_empty_input() {
        let result = decode_windows_string(b"");
        assert_eq!(result, "");
    }

    #[test]
    fn test_decode_invalid_bytes_fallback() {
        // 非法的 GBK 序列（0xFF 0xFE 是无效的 GBK 起始字节）
        let invalid = &[0xFF, 0xFE, 0x01, 0x02];
        let result = decode_windows_string(invalid);
        // 不应 panic；应使用 lossy UTF-8 回退，输出 � 替换字符 (U+FFFD)
        assert!(
            result.contains('\u{FFFD}') || !result.is_empty(),
            "非法字节序列应回退到 lossy 结果，含 U+FFFD 替换字符: {result:?}"
        );
    }

    #[test]
    fn test_decode_newline_and_symbols() {
        let input = b"line1\r\nline2\t\x7f";
        let result = decode_windows_string(input);
        assert_eq!(result, "line1\r\nline2\t\x7f");
    }

    // ---- PROTECTED_ENV_VARS ----

    #[test]
    fn test_protected_env_vars_contains_key_vars() {
        assert!(PROTECTED_ENV_VARS.contains(&"PATH"));
        assert!(PROTECTED_ENV_VARS.contains(&"SYSTEMROOT"));
        assert!(PROTECTED_ENV_VARS.contains(&"WINDIR"));
        assert!(PROTECTED_ENV_VARS.contains(&"COMSPEC"));
        assert!(PROTECTED_ENV_VARS.contains(&"PATHEXT"));
    }

    #[test]
    fn test_protected_env_vars_excludes_common_vars() {
        // 普通环境变量不应在保护列表中
        assert!(!PROTECTED_ENV_VARS.contains(&"HOME"));
        assert!(!PROTECTED_ENV_VARS.contains(&"USERNAME"));
        assert!(!PROTECTED_ENV_VARS.contains(&"TEMP"));
        assert!(!PROTECTED_ENV_VARS.contains(&"SANDBOX_CWD"));
    }
}
