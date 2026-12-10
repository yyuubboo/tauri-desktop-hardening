# Tauri Desktop Hardening

[![CI](https://github.com/yyuubboo/tauri-desktop-hardening/actions/workflows/ci.yml/badge.svg)](https://github.com/yyuubboo/tauri-desktop-hardening/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.77%2B-orange.svg)](https://www.rust-lang.org)
[![Tauri](https://img.shields.io/badge/tauri-2.x-24c8db.svg)](https://tauri.app)

桌面端把安全做对，比把它做出来难得多。浏览器有同源策略兜底，桌面壳没有：一个窗口里同时跑着本地页面和外部站点，一个 `invoke` 背后是完整的文件系统与网络权限。这套代码解决的就是这条边界上的四个问题。

全部可运行、可测试：47 条单元测试，`clippy -D warnings` 与 `rustfmt --check` 全绿，Windows 实机验证过。

```bash
cd src-tauri
cargo run          # 不需要 npm，没有任何前端构建步骤
```

预期看到：左侧两行绿色 `允许`，右下角红色横幅 `✘ secure_ping 被拒`，终端一行 `WARN 拒绝 IPC: label=remote ...`。

---

## 一、多 WebView 物理隔离

**问题**：一个原生窗口里既要显示自己的界面，又要嵌入不可信的外部页面。用 iframe 是第一个念头，也是最坏的选择。

**做法**：同一个原生窗口挂三个独立 WebView，按信任级别分层叠放：

```
┌─ Window "shell" ─────────────────────────┐
│  ┌─ ui ──────────────┐                   │  本地页面，可信
│  │  (tauri://)       │                   │  全窗口铺底，z 轴最底
│  │         ┌─ remote ─────────────┐      │  外部站点，不可信
│  │         │ (https://...)        │      │  独立渲染实例
│  │         │                      │      │
│  └─────────└──────────────────────┘      │
│  ┌─ overlay ─────────────────────────┐   │  本地透明遮罩，置顶
│  └───────────────────────────────────┘   │
└──────────────────────────────────────────┘
```

顺序即层级：`add_child` 的调用顺序决定 z 轴，先加的铺底，后加的压顶。`overlay` 最后创建所以永远在最上面，透明背景 + `pointer-events: none`，用来做开屏与警告覆层。

子 WebView **不会**跟随父窗口缩放，`Resized` 必须自己接，按 `scale_factor` 把物理像素换算成逻辑像素再重排——150% 缩放下直接套物理像素，子视图会超出窗口被裁掉。重排本身会再次触发 `Resized`，所以有一个 `AtomicBool` 闸门挡重入，否则拖动窗口边缘时 CPU 直接打满。

## 二、IPC 三层鉴权

**问题**：Tauri 的命令注册是全局的。`invoke_handler` 一旦挂上，所有 WebView 都在同一个命令表前面。远程页面被 XSS 或供应链投毒之后，第一件事就是扫 `window.__TAURI_INTERNALS__.invoke` 找能用的命令。

**做法**：三道闸，按顺序生效，任何一道拦下都到不了下一道。

```
远程页面 invoke
      │
      ├─① 来源准入   capability 里的 remote.urls 没列这个域？
      │             → 连 __TAURI_INTERNALS__ 都拿不到，请求没有出口
      │
      ├─② ACL        命令没在 permissions/*.toml 声明、没被 capability 引用？
      │             → 在 IPC 层就被拒，压根不进 Rust
      │
      └─③ 命令体校验  取 Webview 自己的 label + 当前 URL 判定
                    → 这一层不依赖配置正确
```

第①层是实测出来的：不给 `remote.urls` 时，注入的探针连入口都没有——引擎级默认拒绝，比任何代码校验都硬。

第③层的关键设计是**身份不从参数取**：

```rust
#[tauri::command]
pub fn secure_ping(webview: tauri::Webview) -> Result<String, String> {
    let label = webview.label();                  // 来自宿主，不是前端
    policy::authorize(label, &webview.url()?)     // 前端伪造不了
}
```

`capabilities/remote.json` 里**故意**授予了 `allow-secure-ping`，模拟运维把 ACL 配错。请求依然被拒，并在日志里留下 `label + url + 原因`。这就是纵深防御的意思：不假设前一层的配置是对的。

## 三、Kiosk 状态机防死锁

**问题**：强制前台模式（考试、演示、专注）有三个来源会同时想进入：UI 按钮、正在跑的流程、策略下发。任何一个退出都不该拔掉别人的坑；而持有期间一旦出事（焦点被抢、用户迷路、会话卡死），不能靠"再点一次"来恢复。

**做法**：状态机只输出决策，副作用交给调用方。

```rust
pub enum Transition {
    Entered { generation: u64 },
    AlreadyActive,                   // 第二个来源加入，不重启会话
    Denied(Deny),                    // 冷却期内拒绝
    StillHeld { remaining: usize },  // 还有别人持有，不能恢复窗口
    Left { generation: u64 },
    WarnFocus { strikes_left: u32 }, // 记一次违规
    StrikeForgiven,                  // 宽限期内回来，撤销
    Tripped { generation: u64 },     // 熔断：强制退出 + 冷却
    TimedOut { generation: u64 },    // 会话超时
}
```

三条独立的安全线：

- **熔断**：时间窗内丢焦到阈值就自己退出。一个"拒绝退出"的全屏窗口会被安全软件判成恶意行为。
- **超时**：进入时给最长存活时间，定时器 `tick`，到点自退。没有这条，第一天挂机会变成第二天上班时还卡着。
- **逃生**：`force_release` 无条件放行，不记违规、不进冷却。安全机制必须有个"人永远能出去"的出口。

`generation` 是防竞态的核心：每次进入/退出/熔断都自增，调用方拿着旧 generation 的异步回调（"3 秒后恢复窗口"）回来时比对一下就知道属于上一轮，直接丢弃。没有它，快速进出会让旧的 restore 覆盖新状态——这类功能最常见的 bug。

## 四、零信任网络请求

**问题**：桌面应用常按用户提供的地址去请求（订阅链接、图片 URL、导入配置）。如果这个地址由外部内容决定，攻击者就能让它指向内网：`127.0.0.1:8080/admin`、`169.254.169.254/latest/meta-data/`（云元数据里的临时凭证）、`10.0.0.5:6379`。

**做法**：判断必须落在 IP 上，而且要落在建立连接之前。

```
URL ──①结构校验──▶ https + 无 userinfo + 端口显式
     │
     ├─②解析校验──▶ 任一结果非公网 → 整体拒绝
     │              （IPv4 映射、NAT64 内嵌的 v4 也要还原后再判）
     │
     └─③连接钉死──▶ 用校验过的 IP 列表连接，不交给客户端二次解析
                    （否则 DNS 重绑定在校验之后生效）

重定向 ──▶ 每一跳重走 ①②，拒绝 https→http 降级，最多 5 跳
```

两个容易忽略的细节：

- **userinfo 钓鱼**：`https://www.example.com@evil.com/` 浏览器连的是 `evil.com`，人眼只读前半段。字符串白名单校验必挂，所以结构层直接拒 `@`。
- **IPv4 映射地址**：`::ffff:127.0.0.1` 只按 v6 规则判会当成公网，必须 `to_ipv4_mapped()` 还原后再分类。NAT64 的 `64:ff9b::/96` 同理。

## 五、重试底座

**问题**：服务端扛不住通常不是请求总量大，而是失败之后短时间内成倍涌回来的请求。一次超时触发一次重试，重试再超时又触发两次——两秒内一个客户端的流量能放大几十倍。若成千上万个客户端同时重试且曲线对齐，服务端恢复的瞬间会形成惊群，被再次打挂。

**做法**：指数退避 + 抖动 + 令牌桶预算。

| 机制 | 作用 |
| --- | --- |
| 指数退避 `base·2^(n-1)`，硬上限 | 给服务端恢复时间，总等待有界 |
| Full / Decorrelated 抖动 | 让不同客户端的重试点**去同步** |
| 令牌桶 | 桶空了就放弃，宁可一个请求失败，也不在集体故障时加码 |
| `RetryAfter` 优先 | 服务端说等 3 秒就等 3 秒，别自作聪明 |

延迟计算不读系统时钟、随机数由种子驱动、睡眠走 `Sleeper` 抽象——整套退避逻辑在单测里跑得飞快且完全可复现。退避算法一旦不可测，就没人敢改它。

---

## 结构

```
src-tauri/
├── src/
│   ├── core/            与框架无关，纯决策，cargo test 直接跑
│   │   ├── kiosk.rs     引用计数 + 焦点熔断 + 会话超时 + 逃生（14 tests）
│   │   ├── net.rs       SSRF 守卫：IP 分类 / 解析校验 / 重定向 / 限长（15 tests）
│   │   └── retry.rs     指数退避 + 抖动 + 预算（12 tests）
│   ├── app/shell.rs     一个窗口挂三个 WebView，重入保护 + DPI 换算
│   ├── policy.rs        来源判定：协议 + 主机 + 子域边界，默认拒绝（6 tests）
│   ├── commands.rs      鉴权 / 不鉴权对照
│   └── main.rs          挂载
├── capabilities/        ui 与 remote 的能力白名单
├── permissions/         应用级 ACL：自定义命令也要在这里声明
└── scripts/             远程页面探针
```

`core/` 不依赖 tauri，这是刻意的：换成 egui、裸用 wry、甚至服务端复用，都不需要改这几块。

## Design Decisions

**为什么不用 iframe，用独立 WebView**

iframe 与父页面共享同一个渲染进程、同一个 JS 堆、同一个事件循环。安全上它只给你"同源策略"，而桌面壳要的是"进程与权限的边界"：跨域 iframe 拿不到 `window.top`，但它仍能通过 `postMessage` 打父页面、能在父页面被 XSS 时一起沦陷，还会被父页面放宽的 CSP 继承。独立 WebView 是另一个渲染实例，没有 `window.parent`，共享的只有 Rust 后端——而这一层恰好是我们能精确控制的地方。更现实的一点：iframe 里嵌一个 `X-Frame-Options: DENY` 的站点会直接白屏，WebView 不会。

**为什么放弃拦截 Alt+F4**

第一版真的拦了。问题不在技术，在信号：一个 Alt+F4 关不掉的后台程序，加上全局快捷键、常驻托盘、阻止进程退出——这四条组合在杀软和反作弊眼里，与恶意软件的行为特征完全重合。拦截一个"用户明确表达的退出意图"，换来的安全感远小于它带来的封号与误杀风险。最终顺序是：Alt+F4 放行，托盘菜单放行，`Ctrl+Shift+Q` 作为最快的显式逃生口。**能被用户关掉，是这个程序还属于用户的证明。**

**为什么状态机只输出决策，不做副作用**

因为 `set_fullscreen` 会失败：窗口被系统拿走、显示器热插拔、WebView 崩了。如果状态机和副作用写在一起，"想进入"和"真的进入了"就成了同一个事实，失败会悄悄把状态改坏。拆开之后，状态机是纯函数、可单测；调用方拿到 `Transition` 再决定怎么执行、失败了怎么回滚。这也让同一套逻辑能跑在测试里，不必真的拉起一个全屏窗口。

**为什么默认拒绝（fail-closed）**

`authorize` 的每个分支都以"拒绝"为默认：未知 label 拒绝、解析失败拒绝、没匹配上任何规则拒绝。这类代码的 bug 通常来自"漏了一个分支"，而漏掉的分支在 fail-open 下就是敞开的门。代价是误伤——新增 WebView 忘了配权限会立刻白屏；但这个错误在开发阶段就能被发现，fail-open 的洞要到出事才知道。

**为什么校验 DNS 解析结果，而不只校验域名**

域名只是字符串，真正决定连到哪的是解析结果。攻击者可以控制一个解析到 `127.0.0.1` 的域名，也可以在首次解析后立刻改记录（DNS 重绑定）。只校验域名的白名单会全部放行。所以白名单管"允许访问谁"，IP 分类管"允许连到哪"，两者都要有。

**为什么重试要带抖动和预算**

不带抖动的指数退避只解决"单个客户端别太急"，解决不了"一万个客户端同时急"。抖动负责去同步，预算负责在集体故障时封顶。三者齐了才完整：退避保护服务端的恢复窗口，抖动避免惊群，预算防止重试本身变成 DDoS。

## 已验证

| 项目 | 结果 |
| --- | --- |
| `cargo test` | 47 passed, 0 failed |
| `cargo clippy --all-targets -- -D warnings` | clean |
| `cargo fmt --all -- --check` | clean |
| Windows 11 + WebView2 实机启动 | 通过，remote 的 `secure_ping` 被拒并留痕 |
| rustc / tauri | 1.100.1 / 2.13.0 |

## License

GPL-3.0。本仓库从 [uXueScript](https://github.com/unraous/uxuescript) 的部分工程实现中剥离而来，衍生作品沿用 GPL-3.0，详见 [LICENSE](LICENSE) 与 [NOTICE.md](NOTICE.md)。