/*
  Shared frontend utilities for all E-Health pages.

  Why this file exists:
  - Avoid duplicating fetch, alert, loading-state, and session helpers.
  - Keep page scripts focused on page-specific business flow.
*/

(function () {
  "use strict";

  /**
   * Parse a fetch Response safely.
   * If payload is non-JSON, return fallback object with raw text.
   */
  async function parseJsonSafe(response) {
    const text = await response.text();
    try {
      return JSON.parse(text);
    } catch (_err) {
      return { raw: text };
    }
  }

  /**
   * Generic API caller with optional bearer token.
   */
  async function apiRequest(path, { method = "GET", body = null, token = null } = {}) {
    const headers = { "Content-Type": "application/json" };
    if (token) headers.Authorization = `Bearer ${token}`;

    const response = await fetch(path, {
      method,
      headers,
      body: body ? JSON.stringify(body) : null,
    });

    const payload = await parseJsonSafe(response);
    if (!response.ok) {
      const errorMessage = payload.detail || payload.error || payload.raw || `HTTP ${response.status}`;
      throw new Error(errorMessage);
    }
    return payload;
  }

  /**
   * Show styled alert banners using semantic classes.
   */
  function showAlert(element, message, kind = "error") {
    if (!element) return;
    element.classList.remove("hidden", "alert-error", "alert-success", "alert-info");

    if (kind === "success") {
      element.classList.add("alert-success");
    } else if (kind === "info") {
      element.classList.add("alert-info");
    } else {
      element.classList.add("alert-error");
    }

    element.textContent = message;
  }

  /**
   * Hide alert element.
   */
  function hideAlert(element) {
    if (!element) return;
    element.classList.add("hidden");
    element.textContent = "";
  }

  /**
   * Toggle loading state of a button during async actions.
   */
  function setButtonLoading(button, loading) {
    if (!button) return;
    if (loading) {
      if (!button.dataset.originalLabel) {
        button.dataset.originalLabel = button.textContent;
      }
      button.textContent = button.dataset.loadingLabel || "Processing...";
      button.disabled = true;
    } else {
      if (button.dataset.originalLabel) {
        button.textContent = button.dataset.originalLabel;
      }
      button.disabled = false;
    }
  }

  /**
   * Escape HTML for safe rendering in generated tables/cards.
   */
  function escapeHtml(raw) {
    return String(raw)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#039;");
  }

  /**
   * Parse comma-separated numeric series (e.g., BP values).
   */
  function parseNumericSeries(input) {
    return String(input || "")
      .split(",")
      .map((x) => x.trim())
      .filter((x) => x.length > 0)
      .map((x) => Number(x))
      .filter((x) => !Number.isNaN(x));
  }

  /** Session storage helpers */
  function setSessionItem(key, value) {
    sessionStorage.setItem(key, value);
  }

  function getSessionItem(key) {
    return sessionStorage.getItem(key);
  }

  function clearAuthSession() {
    sessionStorage.removeItem("temp_token");
    sessionStorage.removeItem("access_token");
    sessionStorage.removeItem("role");
    sessionStorage.removeItem("username");
  }

  // Expose helpers globally for page-level scripts.
  window.EH = {
    apiRequest,
    showAlert,
    hideAlert,
    setButtonLoading,
    escapeHtml,
    parseNumericSeries,
    setSessionItem,
    getSessionItem,
    clearAuthSession,
  };
})();
