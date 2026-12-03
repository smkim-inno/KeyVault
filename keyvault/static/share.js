"use strict";

{
  const bar = document.querySelector("[data-share-bar]");
  const dialog = document.querySelector("#share-dialog");
  const form = dialog.querySelector("form");
  const submit = form.querySelector("[type=submit]");
  const error = form.querySelector("[data-share-error]");
  const password = form.querySelector("[data-share-password]");
  const opener = bar.querySelector("[data-open-share]");
  const selectVisible = bar.querySelector("[data-pick-visible]");
  const boxes = [...document.querySelectorAll("[data-pick-item]")];
  const visible = () => boxes.filter(box => !box.closest(".item").hidden);
  const selected = () => boxes.filter(box => box.checked);
  let sending = false;

  function refresh() {
    const shown = visible();
    const checked = shown.filter(box => box.checked).length;
    const total = selected().length;
    selectVisible.disabled = !shown.length;
    selectVisible.checked = shown.length > 0 && checked === shown.length;
    selectVisible.indeterminate = checked > 0 && checked < shown.length;
    bar.querySelector("[data-picked-count]").textContent = total + "개 선택";
    opener.disabled = !total;
  }
  function configureRecipient() {
    const hint = form.querySelector("[data-share-hint]");
    hint.textContent = form.elements.recipient.value
      ? "수신 서비스가 자기 키로 선택 항목을 최대 24시간 조회할 수 있습니다."
      : "TXT에 항목 이름과 API 조회 주소를 담습니다.";
    password.hidden = true;
    form.elements.auth_password.value = "";
    form.elements.auth_password.disabled = true;
    error.hidden = true;
  }
  boxes.forEach(box => {
    box.hidden = false;
    box.addEventListener("change", refresh);
  });
  selectVisible.addEventListener("change", () => {
    for (const box of visible()) box.checked = selectVisible.checked;
    refresh();
  });
  document.querySelector("#search").addEventListener("input", refresh);
  form.elements.recipient.addEventListener("change", configureRecipient);
  opener.addEventListener("click", () => {
    const list = form.querySelector(".share-selection");
    list.replaceChildren(...selected().map(box => {
      const line = document.createElement("li");
      line.textContent = box.closest(".item").dataset.name;
      return line;
    }));
    configureRecipient();
    dialog.showModal();
  });
  dialog.querySelector("[data-close-share]").addEventListener("click", () => {
    if (!sending) dialog.close();
  });
  dialog.addEventListener("cancel", event => { if (sending) event.preventDefault(); });
  dialog.addEventListener("close", () => { form.elements.auth_password.value = ""; });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (sending || !selected().length) return;
    sending = submit.disabled = true;
    error.hidden = true;
    try {
      const body = new URLSearchParams(new FormData(form));
      selected().forEach(box => body.append("item", box.value));
      const response = await fetch(form.action, {
        method:"POST", body, cache:"no-store", headers:{"X-CSRF-Token":form.elements.csrf.value}
      });
      if (!response.ok) {
        if (response.status === 428) {
          password.hidden = false;
          form.elements.auth_password.disabled = false;
          form.elements.auth_password.focus();
        }
        const message = await response.json();
        throw new Error(message.error || "공유 설정을 확인하세요.");
      }
      if (!response.headers.get("Content-Disposition")?.includes("attachment")) throw new Error("다시 로그인하세요.");
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = "keyvault-items.txt";
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      form.elements.operation.value = crypto.randomUUID().replaceAll("-", "");
      for (const box of boxes) box.checked = false;
      form.elements.recipient.value = "";
      refresh();
      dialog.close();
      bar.querySelector("[data-picked-count]").textContent = "TXT 다운로드 완료";
    } catch (failure) {
      error.textContent = failure.message || "TXT 다운로드를 다시 시도하세요.";
      error.hidden = false;
    } finally {
      sending = submit.disabled = false;
    }
  });
  bar.hidden = false;
  refresh();
}
