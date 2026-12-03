"use strict";

document.querySelector("[data-launch-native]")?.click();

function prepareReceipt(panel) {
  if (!panel) return;
  const address = panel.querySelector("[data-api-path]");
  if (address) address.textContent = new URL(address.textContent, location.origin).href;
  panel.querySelector("[data-download-connection]")?.addEventListener("click", () => {
    const [cid, skey] = [...panel.querySelectorAll("dd:not(.copy-action)")].map(node => node.textContent);
    const info = {...JSON.parse(panel.dataset.connection), api_url:address.textContent, cid, skey};
    const url = URL.createObjectURL(new Blob([JSON.stringify(info, null, 2) + "\n"], {type:"text/plain;charset=utf-8"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = "keyvault-" + cid.slice(-8) + ".txt";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  panel.addEventListener("click", async event => {
    const button = event.target.closest("[data-copy-previous], [data-copy-url]");
    if (!button) return;
    const source = button.hasAttribute("data-copy-url") ? address : button.closest("dd").previousElementSibling;
    const status = panel.querySelector("[data-copy-status]");
    try {
      await navigator.clipboard.writeText(source.textContent);
      status.textContent = button.textContent + " 완료";
    } catch { status.textContent = "값을 선택해서 복사하세요."; }
  });
  const clear = () => { panel.replaceChildren(); delete panel.dataset.connection; };
  window.addEventListener("pagehide", clear, {once:true});
  setTimeout(clear, 300000);
}
prepareReceipt(document.querySelector("[data-once]"));

function requirePassword(label) {
  label.hidden = false;
  label.querySelector("input").disabled = false;
}
document.querySelectorAll("[data-fresh-for]").forEach(label => {
  if (label.hidden) setTimeout(() => requirePassword(label), Number(label.dataset.freshFor) * 1000);
});

const registration = document.querySelector("[data-register]");
if (registration) {
  const toggle = registration.elements.use_deployment;
  if (toggle) {
    const fields = registration.querySelector("[data-deploy-fields]");
    function syncDeployment() {
      fields.disabled = fields.hidden = !toggle.checked;
      for (const input of fields.querySelectorAll("input:not([name=host_key_sha256])")) input.required = toggle.checked;
    }
    toggle.addEventListener("change", syncDeployment);
    syncDeployment();
  }
  const confirmation = document.querySelector("[data-confirm-save]");
  const protocol = registration.elements.protocol;
  if (protocol) {
    const ports = new Map([...protocol.list.options].map(option => [option.value, option.dataset.port]));
    const port = registration.elements.port;
    let lastDefault = ports.get(protocol.value.toUpperCase());
    protocol.addEventListener("change", () => {
      const next = ports.get(protocol.value.trim().toUpperCase());
      if (next && (!port.value || port.value === lastDefault)) port.value = next;
      lastDefault = next;
    });
  }
  if (confirmation) {
    confirmation.querySelector("[data-cancel]").addEventListener("click", () => confirmation.close("cancel"));
    confirmation.addEventListener("close", () => {
      if (confirmation.returnValue === "confirm") registration.requestSubmit();
      confirmation.querySelector("input").value = "";
    });
  }
  registration.addEventListener("submit", async event => {
    event.preventDefault();
    const submit = registration.querySelector("button[type=submit], button.primary");
    if (submit.disabled) return;
    submit.disabled = true;
    const errorBox = registration.querySelector("[role=alert]");
    errorBox.hidden = true;
    try {
      const body = new FormData(registration);
      const password = confirmation?.querySelector("input").value;
      if (password) body.set("auth_password", password);
      const response = await fetch(registration.action, {
        method:"POST", body, cache:"no-store",
        headers:{"X-CSRF-Token":registration.elements.csrf.value}
      });
      if (!response.ok) {
        const json = response.headers.get("Content-Type")?.includes("application/json");
        const message = json ? (await response.json()).error : "입력값이나 파일 크기를 확인하세요.";
        if (confirmation && (response.status === 428 || (password && response.status === 403))) {
          const alert = confirmation.querySelector("[role=alert]");
          alert.hidden = response.status === 428;
          alert.textContent = alert.hidden ? "" : message;
          confirmation.returnValue = "";
          confirmation.showModal();
          confirmation.querySelector("input").focus();
          return;
        }
        if (response.status === 428) requirePassword(registration.querySelector("[data-fresh-for]"));
        errorBox.textContent = message;
        errorBox.hidden = false;
        errorBox.focus();
        return;
      }
      if (registration.elements.revision && response.redirected) {
        location.assign(response.url);
        return;
      }
      const result = new DOMParser().parseFromString(await response.text(), "text/html");
      const main = result.querySelector("main");
      if (!main?.querySelector("[data-once], [data-saved]")) throw new Error();
      registration.reset();
      document.querySelector("main").replaceWith(main);
      document.title = result.title;
      prepareReceipt(main.querySelector("[data-once]"));
      main.querySelectorAll("[data-fresh-for][hidden]").forEach(label =>
        setTimeout(() => requirePassword(label), Number(label.dataset.freshFor) * 1000));
      const title = main.querySelector("h1");
      title.tabIndex = -1;
      title.focus();
      window.scrollTo(0, 0);
    } catch {
      errorBox.textContent = "저장 결과를 확인할 수 없습니다. 보관함에서 항목을 확인하세요.";
      errorBox.hidden = false;
      errorBox.focus();
    } finally { submit.disabled = false; }
  });
}

const search = document.querySelector("#search");
if (search) {
  const rows = [...document.querySelectorAll(".item")];
  search.addEventListener("input", () => {
    const term = search.value.trim().toLocaleLowerCase();
    rows.forEach(row => { row.hidden = ![row.dataset.name, row.dataset.kind, row.dataset.filter].join(" ").toLocaleLowerCase().includes(term); });
    document.querySelector("#no-results").hidden = !term || rows.some(row => !row.hidden);
  });
}

const dialog = document.querySelector("#detail");
if (dialog) {
  const form = document.querySelector("#reauth");
  const fields = document.querySelector("#fields");
  const revealed = document.querySelector("#revealed");
  const errorBox = document.querySelector("#view-error");
  const copy = document.querySelector("#copy");
  const fileForm = document.querySelector("#download");
  const manageFile = document.querySelector("#manage-file");
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  let selection = "";
  let generation = 0;
  let timer;
  let secret = "";

  function clear() {
    ++generation;
    clearTimeout(timer);
    secret = "";
    form.reset();
    fields.replaceChildren();
    revealed.hidden = form.hidden = errorBox.hidden = fileForm.hidden = true;
    manageFile.hidden = true;
    manageFile.removeAttribute("href");
    copy.textContent = "비밀값 복사";
  }
  function showError(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
  }
  async function post(url, body) {
    return fetch(url, {method:"POST", body, headers:{"X-CSRF-Token":csrf}, cache:"no-store"});
  }
  async function reveal() {
    const current = generation;
    const started = performance.now();
    try {
      const response = await post("/items/" + encodeURIComponent(selection) + "/reveal");
      const data = await response.json();
      if (current !== generation || !dialog.open) return;
      if (response.status === 428) {
        form.hidden = false;
        form.elements.password.focus();
        return;
      }
      if (!response.ok) { showError(data.error || "다시 로그인하세요."); return; }
      const remaining = data.seconds * 1000 - (performance.now() - started);
      if (remaining <= 0) { clear(); form.hidden = false; return; }
      form.hidden = true;
      errorBox.hidden = true;
      fields.replaceChildren();
      const labels = {address:"주소", port:"포트", protocol:"프로토콜", account:"계정", secret:"비밀값", filename:"첨부 파일", notes:"메모", extra:"추가 필드"};
      for (const [key, label] of Object.entries(labels)) {
        if (!data.fields[key]) continue;
        const dt = document.createElement("dt"), dd = document.createElement("dd");
        dt.textContent = label;
        dd.textContent = key === "extra" ? JSON.stringify(data.fields[key], null, 2) : data.fields[key];
        fields.append(dt, dd);
      }
      secret = data.fields.secret || "";
      copy.hidden = !secret;
      fileForm.hidden = !data.fields.filename;
      fileForm.action = "/items/" + encodeURIComponent(selection) + "/file";
      const serverRow = document.getElementById("item-" + selection);
      if (serverRow?.hasAttribute("data-server-item")) {
        manageFile.href = "/items/" + encodeURIComponent(selection) + "/edit#server-key";
        manageFile.hidden = false;
      }
      revealed.hidden = false;
      timer = setTimeout(() => { clear(); form.hidden = false; }, remaining);
    } catch { if (current === generation) showError("연결을 확인하고 다시 시도하세요."); }
  }
  document.querySelectorAll("[data-open]").forEach(button => button.addEventListener("click", () => {
    clear();
    selection = button.dataset.open;
    document.querySelector("#detail-title").textContent = button.closest(".item").dataset.name;
    dialog.showModal();
    reveal();
  }));
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const current = generation;
    const body = new FormData(form);
    form.reset();
    try {
      const response = await post("/unlock", body);
      if (current !== generation) return;
      if (response.ok) await reveal();
      else showError((await response.json()).error || "인증에 실패했습니다.");
    } catch { if (current === generation) showError("서버에 연결할 수 없습니다."); }
  });
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(secret); copy.textContent = "복사 완료"; }
    catch { showError("클립보드 사용이 제한되었습니다. 원문을 선택해 복사하세요."); }
  });
  dialog.querySelector(".close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", clear);
  function dismiss() { clear(); if (dialog.open) dialog.close(); }
  window.addEventListener("pagehide", dismiss);
  document.addEventListener("visibilitychange", () => { if (document.hidden) dismiss(); });
  window.addEventListener("storage", event => { if (event.key === "kv-logout") { dismiss(); location.reload(); } });
  document.querySelector('form[action="/logout"]')?.addEventListener("submit", () => {
    dismiss();
    try { localStorage.setItem("kv-logout", String(Date.now())); } catch {}
  });
}
