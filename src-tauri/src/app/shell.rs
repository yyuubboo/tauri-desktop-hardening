//! 多 WebView 布局与隔离边界。
//!
//! 一个原生窗口挂三个 WebView，按信任级别分层：
//! - `ui`      本地打包页面，可信，负责界面
//! - `remote`  外部站点，不可信，只做展示
//! - `overlay` 本地透明遮罩，置顶，负责开屏与警告
//!
//! 它们之间没有 `window.parent`：每个 WebView 是独立的渲染实例，不是 iframe。
//! 但三者共享同一个进程和同一套 IPC 后端，所以真正的隔离点在"哪条命令对哪个 label 开放"。

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::{
    webview::PageLoadEvent,
    window::Window,
    App, LogicalPosition, LogicalSize, WebviewBuilder, WebviewUrl, WindowBuilder, WindowEvent,
};

use crate::policy;

pub const UI: &str = "ui";
pub const REMOTE: &str = "remote";
pub const OVERLAY: &str = "overlay";
pub const SHELL: &str = "shell";

/// 远程页面加载完成后注入的探针，用来现场演示"被拒绝"。
/// 路径相对本文件：src-tauri/src/app/shell.rs → ../../scripts/remote-probe.js
const REMOTE_PROBE: &str = include_str!("../../scripts/remote-probe.js");

/// 布局矩形，用比例而非像素，窗口缩放时不必重算常量。
#[derive(Debug, Clone, Copy)]
struct Rect {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

fn layout_for(label: &str, size: LogicalSize<f64>) -> Rect {
    match label {
        REMOTE => Rect {
            x: size.width * 0.51,
            y: size.height * 0.46,
            width: size.width * 0.48,
            height: size.height * 0.48,
        },
        _ => Rect {
            x: 0.0,
            y: 0.0,
            width: size.width,
            height: size.height,
        },
    }
}

/// 重入保护。
/// `set_size` 会再次触发窗口 `Resized`，没有闸门就会无限递归——表现是拖窗口时 CPU 打满。
static LAYOUT_BUSY: AtomicBool = AtomicBool::new(false);

/// 按当前窗口尺寸重排全部子 WebView。
pub fn apply_layout(window: &Window) -> tauri::Result<()> {
    if LAYOUT_BUSY.swap(true, Ordering::AcqRel) {
        return Ok(());
    }

    let result: tauri::Result<()> = (|| {
        // 物理像素必须换算成逻辑像素，否则 150% 缩放下子视图会超出窗口边界被裁掉。
        let size: LogicalSize<f64> =
            LogicalSize::from_physical(window.inner_size()?, window.scale_factor()?);
        for webview in window.webviews() {
            let rect = layout_for(webview.label(), size);
            webview.set_position(LogicalPosition::new(rect.x, rect.y))?;
            webview.set_size(LogicalSize::new(rect.width, rect.height))?;
        }
        Ok(())
    })();

    LAYOUT_BUSY.store(false, Ordering::Release);
    result
}

pub fn init(app: &mut App) -> Result<(), Box<dyn std::error::Error>> {
    let window = WindowBuilder::new(app, SHELL)
        .title("Tauri Hardening Demo")
        .inner_size(1280.0, 820.0)
        .min_inner_size(960.0, 600.0)
        .resizable(true)
        // 先隐藏：三个 WebView 依次创建，边建边显会闪。
        .visible(false)
        .build()?;

    let size: LogicalSize<f64> =
        LogicalSize::from_physical(window.inner_size()?, window.scale_factor()?);

    // ---- 第 1 层：本地 UI，最先添加 => 位于最底层 ----
    let ui = WebviewBuilder::new(UI, WebviewUrl::App("index.html".into()))
        .background_color((255, 255, 255, 255).into());
    window.add_child(ui, LogicalPosition::new(0.0, 0.0), size)?;

    // ---- 第 2 层：远程不可信页面 ----
    let remote = WebviewBuilder::new(REMOTE, WebviewUrl::External(policy::remote_entry().parse()?))
        .background_color((242, 244, 247, 255).into())
        // 导航守卫：返回 false 直接取消这次导航，页面停在原处。
        // 比"先跳过去再纠正"好——不会向目标站点泄露一次真实访问。
        .on_navigation(|url| policy::allow_navigation(url.as_str()))
        // 页面每次加载完成注入一次探针。用 eval 而不是 initialization_script，
        // 因为 eval 走宿主执行通道，不受目标站点 CSP 限制。
        .on_page_load(|webview, payload| {
            log::info!("远程页面加载: {:?} {}", payload.event(), payload.url());
            if payload.event() == PageLoadEvent::Finished {
                if let Err(error) = webview.eval(REMOTE_PROBE) {
                    log::warn!("远程探针注入失败: {error}");
                }
            }
        });
    window.add_child(
        remote,
        LogicalPosition::new(size.width * 0.51, size.height * 0.46),
        LogicalSize::new(size.width * 0.48, size.height * 0.48),
    )?;

    // ---- 第 3 层：本地透明遮罩，最后添加 => 位于最顶层 ----
    let overlay = WebviewBuilder::new(OVERLAY, WebviewUrl::App("overlay.html".into()))
        .background_color((0, 0, 0, 0).into());
    window.add_child(overlay, LogicalPosition::new(0.0, 0.0), size)?;

    // 子 WebView 不会跟随窗口自动缩放，必须自己接 Resized。
    let resize_window = window.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::Resized(_) = event {
            if let Err(error) = apply_layout(&resize_window) {
                log::error!("重排子视图失败: {error}");
            }
        }
    });

    apply_layout(&window)?;
    window.show()?;
    log::info!("窗口与三个 WebView 创建完成");
    Ok(())
}