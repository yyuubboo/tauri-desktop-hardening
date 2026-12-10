//! 演示用命令。注意两点：
//! 1. 命令参数里没有 `label`，身份只能从 `Webview` 自身取——给了前端就等于给了伪造入口。
//! 2. `secure_ping` 与 `public_ping` 的差别，就是"要不要鉴权"的差别。

use crate::policy;

/// 需要鉴权。拿不到真实来源就拒绝，而不是"猜一个默认值放行"。
#[tauri::command]
pub fn secure_ping(webview: tauri::Webview) -> Result<String, String> {
    let label = webview.label().to_owned();
    let current = webview
        .url()
        .map(|url| url.to_string())
        .unwrap_or_default();

    policy::authorize(&label, &current)?;
    log::info!("secure_ping 通过: label={label} url={current}");
    Ok(format!("{label} 已通过鉴权"))
}

/// 对照组：不鉴权。用来证明"同一套 IPC，开放面不同，结果就不同"。
/// 这里仍然读一次 `Webview`，只为了把来源打进日志——不参与任何判断。
#[tauri::command]
pub fn public_ping(webview: tauri::Webview) -> String {
    let label = webview.label();
    let url = webview
        .url()
        .map(|url| url.to_string())
        .unwrap_or_default();
    log::info!("public_ping 被调用: label={label} url={url}");
    "pong".to_owned()
}