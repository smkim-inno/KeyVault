"use strict";

const oneTimeValues = document.querySelector("[data-once]");
if (oneTimeValues) {
  window.addEventListener("pagehide", () => oneTimeValues.replaceChildren());
  setTimeout(() => oneTimeValues.replaceChildren(), 300000);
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
      const labels = {address:"주소", account:"계정", secret:"비밀값", notes:"메모", filename:"파일", extra:"추가 필드"};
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
