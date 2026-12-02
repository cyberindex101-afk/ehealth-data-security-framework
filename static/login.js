/*
  Login page controller.

  Responsibilities:
  - Submit username/password to /api/auth/login.
  - Store temp_token in sessionStorage.
  - Redirect to /verify-otp without exposing token in UI.
*/

(function () {
  "use strict";

  const form = document.getElementById("loginForm");
  const alertBox = document.getElementById("loginAlert");
  const loginBtn = document.getElementById("loginBtn");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    EH.hideAlert(alertBox);

    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;

    if (!username || !password) {
      EH.showAlert(alertBox, "Username and password are required.", "error");
      return;
    }

    try {
      EH.setButtonLoading(loginBtn, true);

      const result = await EH.apiRequest("/api/auth/login", {
        method: "POST",
        body: { username, password },
      });

      // Save only what is needed for OTP stage.
      EH.setSessionItem("temp_token", result.temp_token);

      // Redirect to OTP step immediately; never display token.
      window.location.href = "/verify-otp";
    } catch (error) {
      EH.showAlert(alertBox, error.message || "Login failed.", "error");
    } finally {
      EH.setButtonLoading(loginBtn, false);
    }
  });
})();
