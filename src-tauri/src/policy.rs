//! 极简来源判定。
//!
//! 这里是演示版：只看协议 + 主机 + 精确/子域匹配。
//! 完整版（含 userinfo 钓鱼、同形字、非默认端口、IDN）见仓库 core/origin.rs，可直接替换本文件。

/// 外部站点入口。换成任意可达的 https 站点时，记得同步下面的 `ALLOWED_HOSTS`。
const REMOTE_ENTRY: &str = "https://example.com/";

const ALLOWED_HOSTS: &[&str] = &["example.com"];

pub const UI: &str = "ui";
pub const REMOTE: &str = "remote";

pub fn remote_entry() -> &'static str {
    REMOTE_ENTRY
}

/// 导航守卫：只放行 https 且主机在允许表内的地址。
pub fn allow_navigation(raw: &str) -> bool {
    match https_host(raw) {
        Some(host) => ALLOWED_HOSTS
            .iter()
            .any(|allowed| host == *allowed || host.ends_with(&format!(".{allowed}"))),
        None => false,
    }
}

/// 从 https 地址里取规范化主机名。失败返回 None（调用方一律当拒绝处理）。
fn https_host(raw: &str) -> Option<String> {
    let (scheme, rest) = raw.split_once("://")?;
    if scheme != "https" {
        return None;
    }
    let authority = rest
        .split(|c: char| c == '/' || c == '?' || c == '#')
        .next()?;
    // 带 @ 即 userinfo（https://trusted@evil 这类钓鱼），整体拒绝。
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((head, _port)) => head,
        None => authority,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// 命令级鉴权：由 webview 自己的 label 与当前地址决定，**不接受前端自报身份**。
pub fn authorize(label: &str, current_url: &str) -> Result<(), String> {
    match label {
        UI => {
            // UI 层只该停在内部协议上，跑偏了说明被导航到了外部站点。
            if current_url.starts_with("tauri://")
                || current_url.starts_with("http://tauri.localhost")
            {
                Ok(())
            } else {
                Err("ui 层当前地址异常".to_owned())
            }
        }
        REMOTE => {
            // 演示重点：远程页面即使停在允许表内的合法地址，也不给这条命令。
            // 安全代码里"来源合法"不等于"有权调用"，两者必须分开判断。
            // 拒绝要留痕：真实的越权尝试必须能在日志里追溯到 label + 地址。
            let reason = if https_host(current_url).is_some() {
                "远程页面无权调用该命令"
            } else {
                "远程页面来源不可信"
            };
            log::warn!("拒绝 IPC: label={label} url={current_url} 原因={reason}");
            Err(reason.to_owned())
        }
        other => Err(format!("未知 webview: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_https_on_allowlisted_host() {
        assert!(allow_navigation("https://example.com/path"));
        assert!(allow_navigation("https://sub.example.com/"));
    }

    #[test]
    fn rejects_http_and_lookalike_hosts() {
        assert!(!allow_navigation("http://example.com/"));
        assert!(!allow_navigation("https://example.com.evil.com/"));
        assert!(!allow_navigation("https://evil.com/"));
    }

    #[test]
    fn rejects_userinfo_trap() {
        assert!(!allow_navigation("https://example.com@evil.com/"));
    }

    #[test]
    fn ui_layer_is_allowed_only_on_internal_scheme() {
        assert!(authorize(UI, "tauri://localhost/index.html").is_ok());
        assert!(authorize(UI, "https://example.com/").is_err());
    }

    #[test]
    fn remote_layer_is_always_denied_for_this_command() {
        assert!(authorize(REMOTE, "https://example.com/").is_err());
    }

    #[test]
    fn unknown_label_is_denied() {
        assert!(authorize("overlay", "tauri://localhost/x").is_err());
    }
}