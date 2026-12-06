(() => {
  "use strict";

  // Sync Bootstrap 5.3 color theme with OS preference.
  const mql = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)");
  function applyTheme(dark) {
    document.documentElement.setAttribute("data-bs-theme", dark ? "dark" : "light");
  }
  if (mql) {
    applyTheme(mql.matches);
    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", (ev) => applyTheme(ev.matches));
    }
  }

  // Generic EventSource live fragment updater (re-synced across HTMX swaps).
  const activeSources = new Map();
  function closeStream(targetSel, desired) {
    const entry = activeSources.get(targetSel);
    if (!entry) return;
    entry.es.close();
    activeSources.delete(targetSel);
    if (entry.statusEl && entry.statusEl.textContent !== "finished") {
      let stillUsed = false;
      if (desired) {
        for (const d of desired.values()) {
          if (d.statusSel && document.querySelector(d.statusSel) === entry.statusEl) {
            stillUsed = true;
            break;
          }
        }
      }
      if (!stillUsed) {
        entry.statusEl.textContent = "paused";
        entry.statusEl.classList.remove("text-bg-success", "text-bg-danger");
        entry.statusEl.classList.add("text-bg-secondary");
      }
    }
  }

  function syncSSE() {
    if (typeof EventSource === "undefined") return;
    const desired = new Map();
    document.querySelectorAll("[data-sse-url]").forEach((host) => {
      const url = host.getAttribute("data-sse-url");
      const targetSel = host.getAttribute("data-sse-target");
      const statusSel = host.getAttribute("data-sse-status");
      if (!url || !targetSel) return;
      if (!document.querySelector(targetSel)) return;
      desired.set(targetSel, { url, targetSel, statusSel });
    });

    for (const [targetSel, entry] of Array.from(activeSources.entries())) {
      const want = desired.get(targetSel);
      if (!want || want.url !== entry.url || !document.querySelector(targetSel)) {
        closeStream(targetSel, desired);
      }
    }

    for (const [targetSel, want] of desired.entries()) {
      if (activeSources.has(targetSel)) continue;
      const target = document.querySelector(targetSel);
      if (!target) continue;
      const statusEl = want.statusSel ? document.querySelector(want.statusSel) : null;
      if (statusEl) {
        statusEl.textContent = "connecting\u2026";
        statusEl.classList.remove("text-bg-success", "text-bg-danger");
        statusEl.classList.add("text-bg-secondary");
      }

      let lastHTML = target.innerHTML;
      const es = new EventSource(want.url);
      const entry = { es, url: want.url, statusEl, checkingAuth: false };
      activeSources.set(targetSel, entry);

      es.onmessage = (ev) => {
        if (statusEl) {
          statusEl.textContent = "live";
          statusEl.classList.remove("text-bg-secondary", "text-bg-danger");
          statusEl.classList.add("text-bg-success");
        }
        let html;
        try {
          html = JSON.parse(ev.data);
        } catch {
          return;
        }
        if (typeof html !== "string" || html === lastHTML) return;
        const liveTarget = document.querySelector(targetSel);
        if (!liveTarget) return;
        lastHTML = html;
        if (html === liveTarget.innerHTML) return;

        let focusKey = null;
        const active = document.activeElement;
        if (active && liveTarget.contains(active)) {
          focusKey = active.getAttribute("data-focus-key");
        }

        liveTarget.innerHTML = html;
        lastHTML = html;
        if (window.htmx) {
          window.htmx.process(liveTarget);
        }
        if (focusKey) {
          const restored = liveTarget.querySelector(
            '[data-focus-key="' + CSS.escape(focusKey) + '"]'
          );
          if (restored && typeof restored.focus === "function") {
            restored.focus({ preventScroll: true });
          }
        }
      };

      es.onerror = () => {
        if (statusEl) {
          statusEl.textContent = "disconnected, retrying\u2026";
          statusEl.classList.remove("text-bg-secondary", "text-bg-success");
          statusEl.classList.add("text-bg-danger");
        }
        if (!entry.checkingAuth && typeof fetch === "function") {
          entry.checkingAuth = true;
          fetch(want.url, { method: "HEAD", credentials: "same-origin", redirect: "manual" })
            .then((res) => {
              if (res.status === 401 || res.type === "opaqueredirect") {
                es.close();
                activeSources.delete(targetSel);
                if (statusEl) {
                  statusEl.textContent = "session expired";
                  statusEl.classList.remove("text-bg-success");
                  statusEl.classList.add("text-bg-danger");
                }
                window.location.reload();
              }
            })
            .catch(() => {})
            .finally(() => {
              entry.checkingAuth = false;
            });
        }
      };

      es.addEventListener("done", () => {
        es.close();
        activeSources.delete(targetSel);
        if (statusEl) {
          statusEl.textContent = "finished";
          statusEl.classList.remove("text-bg-success", "text-bg-danger");
          statusEl.classList.add("text-bg-secondary");
        }
      });
    }
  }

  window.addEventListener("pagehide", () => {
    for (const entry of activeSources.values()) {
      entry.es.close();
    }
    activeSources.clear();
  });

  // Allow HTMX to swap server-rendered HTML error alerts (4xx/5xx text/html)
  // and navigate cleanly when session auth responds with 401 + HX-Redirect.
  document.addEventListener("htmx:beforeSwap", (evt) => {
    const xhr = evt.detail && evt.detail.xhr;
    if (!xhr) return;
    if (xhr.status === 401) {
      const redir = xhr.getResponseHeader("HX-Redirect");
      if (redir) {
        evt.detail.shouldSwap = false;
        window.location.assign(redir);
        return;
      }
    }
    if (xhr.status < 400) return;
    const ct = (xhr.getResponseHeader("Content-Type") || "").toLowerCase();
    if (ct.startsWith("text/html")) {
      evt.detail.shouldSwap = true;
      evt.detail.isError = false;
    }
  });

  document.addEventListener("htmx:responseError", (evt) => {
    const xhr = evt.detail && evt.detail.xhr;
    if (xhr && xhr.status === 401) {
      const redir = xhr.getResponseHeader("HX-Redirect");
      if (redir) {
        window.location.assign(redir);
      }
    }
  });

  // Accessible Show/Hide password toggle buttons.
  document.addEventListener("click", (event) => {
    const btn = event.target.closest("button[data-toggle-password]");
    if (!btn) return;
    const targetId = btn.getAttribute("data-toggle-password");
    const input = targetId ? document.getElementById(targetId) : null;
    if (!input) return;
    const reveal = input.type === "password";
    input.type = reveal ? "text" : "password";
    btn.setAttribute("aria-pressed", reveal ? "true" : "false");
    btn.textContent = reveal ? "Hide" : "Show";
    btn.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
  });

  // Toggle Frontend ID disabled state when minting a wildcard (*) token.
  function syncWildcardInput() {
    const cb = document.getElementById("frontend-wildcard");
    const idInput = document.getElementById("frontend-id");
    if (!cb || !idInput) return;
    idInput.disabled = cb.checked;
  }
  document.addEventListener("change", (event) => {
    if (event.target && event.target.id === "frontend-wildcard") {
      syncWildcardInput();
    }
  });
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", syncWildcardInput);
  } else {
    syncWildcardInput();
  }

  // Copy code/command button (Invoker Commands with fallback for browsers lacking CommandEvent).
  const copyTimers = new WeakMap();
  const lastCopyByStatus = new WeakMap();

  function reportCopy(button, ok) {
    const statusEl =
      (button.parentElement && button.parentElement.querySelector('[data-copy-feedback], [role="status"]')) ||
      document.getElementById("copy-status");
    clearTimeout(copyTimers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    button.setAttribute(ok ? "data-copied" : "data-failed", "true");

    if (statusEl) {
      let message = ok ? "Copied!" : "Copy failed";
      if (message === lastCopyByStatus.get(statusEl)) {
        message += "\u00A0";
      }
      lastCopyByStatus.set(statusEl, message);
      statusEl.classList.toggle("text-success", ok);
      statusEl.classList.toggle("text-danger", !ok);
      statusEl.textContent = "";
      requestAnimationFrame(() => {
        statusEl.textContent = message;
      });
    }

    copyTimers.set(
      button,
      setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        if (statusEl) {
          statusEl.textContent = "";
        }
      }, 2000)
    );
  }

  function legacyCopy(text) {
    const field = Object.assign(document.createElement("textarea"), {
      value: text,
    });
    field.setAttribute("readonly", "");
    field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
    document.body.append(field);
    field.select();
    try {
      return document.execCommand("copy");
    } catch {
      return false;
    } finally {
      field.remove();
    }
  }

  async function copyTarget(button, target) {
    if (!target) return;
    const text = target.textContent || "";
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        reportCopy(button, true);
        return;
      }
    } catch {
      // Fall through to legacyCopy for non-secure debug HTTP origins.
    }
    reportCopy(button, legacyCopy(text));
  }

  document.addEventListener(
    "command",
    (event) => {
      if (event.command === "--copy") {
        copyTarget(event.source, event.target);
      }
    },
    true
  );

  if (!("CommandEvent" in window)) {
    document.addEventListener("click", (event) => {
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const targetId = button.getAttribute("commandfor");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) copyTarget(button, target);
    });
  }

  // Wrap lines toggle for XML code view.
  document.addEventListener("click", (event) => {
    const btn = event.target.closest("[data-toggle-wrap]");
    if (!btn) return;
    const sel = btn.getAttribute("data-toggle-wrap");
    const pre = sel ? document.querySelector(sel) : null;
    if (!pre) return;
    const wrapped = pre.classList.toggle("wrap");
    btn.classList.toggle("active", wrapped);
    btn.setAttribute("aria-pressed", wrapped ? "true" : "false");
  });

  // Highlight active selected test row in task test summary table.
  document.addEventListener("click", (event) => {
    const row = event.target.closest("[data-test-row]");
    if (!row || !row.parentElement) return;
    for (const sibling of row.parentElement.querySelectorAll("[data-test-row]")) {
      sibling.classList.remove("table-active");
    }
    row.classList.add("table-active");
  });

  // Client-side filter for invoker environment variable tables.
  document.addEventListener("input", (event) => {
    const input = event.target.closest("[data-env-filter]");
    if (!input) return;
    const sel = input.getAttribute("data-env-filter");
    const table = sel ? document.querySelector(sel) : null;
    if (!table) return;
    const needle = input.value.trim().toLowerCase();
    const rows = table.querySelectorAll("tbody tr");
    let visible = 0;
    for (const row of rows) {
      const match = needle === "" || (row.textContent || "").toLowerCase().includes(needle);
      row.hidden = !match;
      if (match) visible++;
    }
    const host = input.closest("details, section") || document;
    const countEl = host.querySelector("[data-env-count]");
    if (countEl) {
      countEl.textContent = `${visible} / ${rows.length}`;
    }
  });

  document.addEventListener("htmx:afterSwap", syncSSE);

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", syncSSE);
  } else {
    syncSSE();
  }
})();
