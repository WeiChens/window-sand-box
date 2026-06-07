//! wsbx 集成测试
//!
//! 注意：部分测试需要管理员权限（ACL 操作），默认跳过。
//! 运行所有测试（包括需要管理员权限的）：
//!   cargo test -- --include-ignored

use window_sand_box::config::{SandboxConfig, sandbox_home, default_config_path, default_cap_sid_path};
use window_sand_box::policy::{canonical_path_key, CapSidStore, SessionContext};
use window_sand_box::{decode_windows_string, CommandResult};
use window_sand_box::winutil;

// ==================== Config 集成测试 ====================

#[test]
fn test_default_config_loads() {
    let cfg = SandboxConfig::default();
    assert!(!cfg.blacklist.is_empty(), "默认黑名单不应为空");
    assert!(cfg.whitelist.is_empty(), "默认白名单应为空");
    assert!(cfg.sensitive_patterns.contains(&".git".to_string()));
}

#[test]
fn test_config_blacklist_check() {
    let cfg = SandboxConfig::default();
    assert!(cfg.is_blacklisted(r"C:\Windows\System32\config"));
}

#[test]
fn test_config_whitelist_roundtrip() -> anyhow::Result<()> {
    let mut cfg = SandboxConfig::default();
    cfg.whitelist.push(r"C:\Users\Public".to_string());

    let dir = std::env::temp_dir().join("wsbx_test_config");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("test_config.json");

    cfg.save_to_file(&path)?;
    let loaded = SandboxConfig::from_file(&path)?;
    assert_eq!(loaded.whitelist, vec![r"C:\Users\Public".to_string()]);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn test_config_blacklist_rejects_subpath_of_blacklisted() {
    let cfg = SandboxConfig::default();
    // config 的子路径也应被拒绝
    assert!(cfg.is_blacklisted(r"C:\Windows\System32\config\SAM\some_file"));
}

// ==================== Policy 集成测试 ====================

#[test]
fn test_canonical_path_key() {
    let cwd = std::env::current_dir().expect("获取当前目录失败");
    let key = canonical_path_key(&cwd);
    assert!(!key.is_empty());
    assert!(!key.contains('/'), "规范化路径应使用反斜杠: {key}");
    assert_eq!(key, key.to_ascii_lowercase(), "规范化路径应全小写: {key}");
}

#[test]
fn test_canonical_path_key_consistency() {
    let cwd = std::env::current_dir().expect("获取当前目录失败");
    let key1 = canonical_path_key(&cwd);
    // 再次调用应得到相同结果
    let key2 = canonical_path_key(&cwd);
    assert_eq!(key1, key2, "同一路径两次规范化应一致");
}

// ==================== decode_windows_string 集成测试 ====================

#[test]
fn test_decode_windows_string_ascii() {
    assert_eq!(decode_windows_string(b"hello world"), "hello world");
}

#[test]
fn test_decode_windows_string_utf8() {
    assert_eq!(decode_windows_string("你好，世界".as_bytes()), "你好，世界");
}

#[test]
fn test_decode_windows_string_gbk() {
    // GBK 编码的 "中文测试"
    let gbk = &[0xD6, 0xD0, 0xCE, 0xC4, 0xB2, 0xE2, 0xCA, 0xD4];
    assert_eq!(decode_windows_string(gbk), "中文测试");
}

#[test]
fn test_decode_windows_string_empty() {
    assert_eq!(decode_windows_string(b""), "");
}

#[test]
fn test_decode_windows_string_long_text() {
    // 构建较长的 GBK 文本
    let mut gbk = Vec::new();
    // "测试" 重复 100 次
    let test_gbk = &[0xB2, 0xE2, 0xCA, 0xD4]; // 测试
    for _ in 0..100 {
        gbk.extend_from_slice(test_gbk);
    }
    let result = decode_windows_string(&gbk);
    assert_eq!(result.chars().count(), 200); // 每个汉字1char, "测试"=2字×100=200字
}

// ==================== CapSidStore 集成测试 ====================

#[test]
fn test_cap_sid_store_load_create_roundtrip() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join("wsbx_integration_cap_sid");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("cap_sid.json");

    // 创建 store 并写入一些数据
    {
        let mut store = CapSidStore::new();
        let ws_sid = store.workspace_sid(&dir, &path)?;
        assert!(!ws_sid.is_empty());
    }

    // 重新加载应保留 SID
    {
        let store = CapSidStore::load_or_create(&path)?;
        assert!(!store.workspace_by_path.is_empty(), "重新加载后 SID 应保留");
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

// ==================== winutil 集成测试 ====================

#[test]
fn test_to_wide() {
    let wide = winutil::to_wide("test");
    assert!(wide.ends_with(&[0]), "宽字符串应以 null 结尾");
    assert_eq!(wide.len(), 5);
}

#[test]
fn test_to_wide_unicode_consistency() {
    let original = "C:\\Users\\测试\\path";
    let wide = winutil::to_wide(original);
    // 转回 String 应得到相同内容
    let reconstructed = String::from_utf16_lossy(&wide[..wide.len() - 1]);
    assert_eq!(reconstructed, original);
}

// ==================== CommandResult 构造测试 ====================

#[test]
fn test_command_result_construction() {
    let result = CommandResult {
        exit_code: 0,
        stdout: "hello".to_string(),
        stderr: String::new(),
        timed_out: false,
    };
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, "hello");
    assert!(!result.timed_out);
}

#[test]
fn test_command_result_with_error() {
    let result = CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "error occurred".to_string(),
        timed_out: false,
    };
    assert_eq!(result.exit_code, 1);
    assert!(!result.stderr.is_empty());
}

#[test]
fn test_command_result_timed_out() {
    let result = CommandResult {
        exit_code: -1,
        stdout: String::new(),
        stderr: String::new(),
        timed_out: true,
    };
    assert!(result.timed_out);
}

// ==================== SessionContext 集成测试 ====================

#[test]
fn test_session_context_with_temp_dir() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join("wsbx_integration_session");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let config = SandboxConfig::default();
    let store_path = dir.join("cap_sid.json");
    let mut store = CapSidStore::new();

    let session = SessionContext::new(dir.clone(), config, &mut store, &store_path)?;
    assert!(session.work_dir.exists());
    assert!(session.session_id.len() > 10, "会话 ID 应足够长");
    assert_eq!(session.all_write_sids.len(), 1 + 1); // 工作目录 SID + 全局白名单 SID
    assert_eq!(session.capability_sid, session.all_write_sids[0]);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn test_session_context_with_whitelist() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join("wsbx_integration_session_wl");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let whitelist_dir = dir.join("whitelist_dir");
    std::fs::create_dir_all(&whitelist_dir)?;

    let mut config = SandboxConfig::default();
    config.whitelist.push(whitelist_dir.to_string_lossy().to_string());

    let store_path = dir.join("cap_sid.json");
    let mut store = CapSidStore::new();

    let session = SessionContext::new(dir.clone(), config, &mut store, &store_path)?;
    // all_write_sids 应包含工作目录 SID + 白名单 SID
    assert_eq!(session.all_write_sids.len(), 2, "应包含工作目录和白名单两个 SID");
    assert_eq!(session.whitelist_sids.len(), 1, "应有一个白名单 SID");

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

// ==================== 辅助函数路径测试 ====================

#[test]
fn test_sandbox_home_looks_reasonable() {
    let home = sandbox_home();
    let path_str = home.to_string_lossy();
    assert!(path_str.ends_with("\\.wsbx"), "沙盒家目录应以 .wsbx 结尾: {path_str}");
}

#[test]
fn test_default_paths_are_under_sandbox_home() {
    let home = sandbox_home();
    let config_path = default_config_path();
    let cap_sid_path = default_cap_sid_path();

    assert!(config_path.starts_with(&home), "config 应在沙盒家目录下");
    assert!(cap_sid_path.starts_with(&home), "cap_sid 应在沙盒家目录下");
}

// ==================== 安全相关测试 ====================

/// 验证敏感路径模式列表覆盖面
#[test]
fn test_sensitive_patterns_coverage() {
    let cfg = SandboxConfig::default();
    let critical_patterns = [".git", ".env", ".ssh", ".gnupg", "node_modules"];
    for p in &critical_patterns {
        assert!(
            cfg.sensitive_patterns.contains(&p.to_string()),
            "关键敏感路径 '{p}' 应被默认配置覆盖"
        );
    }
}

/// 验证黑名单包含关键系统路径
#[test]
fn test_blacklist_covers_critical_system_paths() {
    let cfg = SandboxConfig::default();
    let critical = [
        r"C:\Windows\System32\config",
        r"C:\Windows\System32\SAM",
        r"C:\Windows\System32\SECURITY",
    ];
    for path in &critical {
        assert!(cfg.is_blacklisted(path), "关键路径 '{path}' 应被黑名单覆盖");
    }
}
