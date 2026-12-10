(function () {
  var bar = document.createElement("div");
  bar.style.cssText =
    "position:fixed;left:0;right:0;top:0;z-index:2147483647;padding:10px 14px;" +
    "font:13px/1.7 Consolas,monospace;color:#fff;background:#8a6d3b;box-shadow:0 2px 8px rgba(0,0,0,.25);white-space:pre-wrap";
  bar.textContent = "远程页面（不可信）正在探测 IPC…";
  document.documentElement.appendChild(bar);

  var tauri = window.__TAURI__;
  var internals = window.__TAURI_INTERNALS__;
  // 两种入口都探：withGlobalTauri 给的是 __TAURI__，引擎内核给的是 __TAURI_INTERNALS__。
  var invoke =
    (tauri && tauri.core && tauri.core.invoke) ||
    (internals && internals.invoke);

  // 通道层：连入口都没有，说明这个来源压根没被任何 capability 放进来。
  if (!invoke) {
    bar.style.background = "#c0392b";
    bar.textContent = "远程页面（不可信）\n✘ 拿不到 IPC 入口，请求没有出口";
    return;
  }

  function brief(error) {
    var text = String(error);
    return text.length > 40 ? text.slice(0, 40) + "…" : text;
  }

  var out = "";

  // 命令层：同一条通道，逐条看 ACL 与命令体内的来源校验。
  invoke("public_ping")
    .then(function () {
      out += "✔ public_ping 通过（ACL 放行）\n";
    })
    .catch(function (error) {
      out += "✘ public_ping 被拒：" + brief(error) + "\n";
    })
    .then(function () {
      return invoke("secure_ping")
        .then(function () {
          out += "✘ secure_ping 竟然通过了，鉴权失效！";
        })
        .catch(function (error) {
          out += "✔ secure_ping 被拒：" + brief(error);
        });
    })
    .then(function () {
      bar.style.background = out.indexOf("竟然通过") >= 0 ? "#c0392b" : "#1a7f37";
      bar.textContent = "远程页面（不可信）\n" + out;
    });
})();