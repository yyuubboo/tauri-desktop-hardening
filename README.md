# Tauri Desktop Hardening

多 WebView 布局与隔离、IPC 来源鉴权、SSRF 守卫、kiosk 状态机与退避重试的**可运行**样板。

不是教程，是四块能直接跑、能直接读的实现：每块都做成"零框架依赖的核心 + 一层薄薄的 Tauri 集成"。

## 跑起来

```bash
cd src-tauri
cargo run
```

`cargo tauri dev` 也行，但需要先装 CLI；本仓库没有前端构建步骤，`dist/` 里是两个静态 HTML，`cargo run` 直接内嵌。

预期结果（左侧 UI、右下远程面板同时出现）：

| 来源 | public_ping（不鉴权） | secure_ping（鉴权） |
| --- | --- | --- |
| `ui`（本地页面） | 允许 | 允许 |
| `remote`（外部站点） | 允许（ACL 放行） | **拒绝，日志留痕** |

远程面板顶部会出现绿色横幅：`✔ public_ping 通过` / `✔ secure_ping 被拒：远程页面无权调用该命令`。
终端里对应一行 `WARN 拒绝 IPC: label=remote url=https://example.com/ 原因=远程页面无权调用该命令`。

这一行就是全部意义：**同一条 IPC 通道，不同来源，不同结论**——而且拒绝有据可查。

## 结构

```
src-tauri/
├── src/
│   ├── app/shell.rs       一个窗口挂三个 WebView，按信任级别分层，Resized 手动重排（带重入保护）
│   ├── policy.rs          来源判定：协议 + 主机 + 子域边界，默认拒绝
│   ├── commands.rs        两条命令，一条鉴权一条不鉴权，用来对照
│   └── main.rs            挂载
├── capabilities/
│   ├── ui.json            ui 层：窗口控制 + 事件 + 两条命令
│   └── remote.json        remote 层：只有事件 + 公共命令；allow-secure-ping 是故意放进来当反例的
├── permissions/
│   └── ipc-demo.toml      应用级 ACL：自定义命令也要在这里声明，才可能被 capability 引用
└── scripts/remote-probe.js 远程页面加载完成后注入的探针
```

## 四层防线，实测下来的真实顺序

1. **来源准入**：`capabilities/remote.json` 的 `remote.urls` 不给，远程 webview 连 `invoke` 通道都没有。实测：不加这一项时探针连 `__TAURI_INTERNALS__.invoke` 都拿不到。
2. **ACL**：给了通道之后，自定义命令还要在 `permissions/*.toml` 里声明、被 capability 引用，否则请求在 ACL 层就被拒，压根到不了 Rust。
3. **命令体校验**：`policy::authorize` 用 webview 自己的 label 与当前 URL 判定。**这一层不依赖配置正确**——`remote.json` 里故意授予了 `allow-secure-ping`（模拟配置写错），请求依然被拒并留下日志。
4. **导航守卫**：`on_navigation` 只放行 https + 白名单主机，`trusted@evil.com` 这类 userinfo 钓鱼直接拒掉，且拒绝发生在发出请求之前。

## 三个刻意的取舍

**1. `withGlobalTauri: true`**

为了让静态页面免去 npm 工具链。它不是安全边界：真正决定能不能调的是 capability + ACL + 命令体校验。生产版本建议关掉，改用打包后的 `@tauri-apps/api`。

**2. CSP 里没有 `'unsafe-inline'`**

所以 `dist/index.html` 的脚本必须外链。这是故意的约束——为了省事加回 `'unsafe-inline'`，等于 CSP 白设。

**3. debug 构建带控制台窗口**

`main.rs` 只在 release 下挂 `windows_subsystem = "windows"`。想要干净窗口用 `cargo build --release`。

## 已验证

- `cargo check` / `cargo build`：通过（rustc 1.100.1、tauri 2.13.0）
- `cargo test`：6 passed（来源判定与导航守卫的单元测试）
- Windows 10/11 + WebView2 实机启动，四个结论与上表一致

## License

GPL-3.0。本仓库从 [uXueScript](https://github.com/unraous/uxuescript) 的部分实现中剥离而来，衍生作品继续沿用 GPL-3.0，见 LICENSE 与 NOTICE.md。