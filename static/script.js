/* ==========================================================================
   Blissful Abodes Hotel Booking System — Shared Frontend Utilities
   ========================================================================== */

window.Blissful = (function () {
  const CURRENCY = document.documentElement.dataset.currency || "₹";

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatMoney(val) {
    const num = Number(val || 0);
    return CURRENCY + num.toLocaleString("en-IN", { minimumFractionDigits: 0, maximumFractionDigits: 2 });
  }

  function formatDateTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleString("en-IN", {
        day: "2-digit",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return iso;
    }
  }

  function statusLabel(status) {
    return String(status || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function statusBadge(status) {
    const st = String(status || "unknown").toLowerCase();
    return `<span class="status-badge status-${escapeHtml(st)}">${escapeHtml(statusLabel(st))}</span>`;
  }

  function toast(message, type = "info", duration = 4500) {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.innerHTML = `
      <div>${escapeHtml(message)}</div>
      <button type="button" aria-label="Dismiss" style="background:none;border:none;color:rgba(255,255,255,0.7);cursor:pointer;font-size:1rem;padding:0;">×</button>
    `;
    el.querySelector("button").addEventListener("click", () => el.remove());
    container.appendChild(el);
    setTimeout(() => {
      if (el.parentNode) el.remove();
    }, duration);
  }

  async function api(url, options = {}) {
    const opts = {
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    };
    if (opts.body && typeof opts.body !== "string") {
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, opts);
    let data = {};
    const contentType = res.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      data = await res.json();
    } else {
      data = { message: await res.text() };
    }
    if (!res.ok) {
      const err = new Error(data.error || data.message || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.add("open");
  }

  function closeModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.remove("open");
  }

  function setupGlobals() {
    // Sticky navbar subtle elevation
    const nav = document.querySelector(".navbar");
    if (nav) {
      const onScroll = () => nav.classList.toggle("scrolled", window.scrollY > 12);
      window.addEventListener("scroll", onScroll, { passive: true });
      onScroll();
    }

    // Mobile nav toggle
    const toggle = document.getElementById("mobile-nav-toggle");
    const links = document.getElementById("primary-nav-links");
    if (toggle && links) {
      toggle.addEventListener("click", () => links.classList.toggle("open"));
    }

    // Close modals when clicking backdrop or [data-close-modal]
    document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
      backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) backdrop.classList.remove("open");
      });
    });
    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-close-modal");
        if (target) closeModal(target);
        else btn.closest(".modal-backdrop")?.classList.remove("open");
      });
    });

    // Escape closes open modal
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        document.querySelectorAll(".modal-backdrop.open").forEach((m) => m.classList.remove("open"));
      }
    });
  }

  document.addEventListener("DOMContentLoaded", setupGlobals);

  return {
    escapeHtml,
    formatMoney,
    formatDateTime,
    statusLabel,
    statusBadge,
    toast,
    api,
    openModal,
    closeModal,
    CURRENCY,
  };
})();
