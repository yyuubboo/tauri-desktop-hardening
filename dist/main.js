const invoke = window.__TAURI__.core.invoke;

async function report(label, command) {
  const li = document.createElement("li");
  try {
    const value = await invoke(command);
    li.textContent = `${label} → 允许（${value}）`;
    li.style.color = "#1a7f37";
    li.style.borderColor = "#b7e1c1";
  } catch (error) {
    li.textContent = `${label} → 拒绝（${error}）`;
    li.style.color = "#c0392b";
    li.style.borderColor = "#f0b7b7";
  }
  document.getElementById("list").append(li);
}

report("UI 调 secure_ping", "secure_ping");
report("UI 调 public_ping", "public_ping");