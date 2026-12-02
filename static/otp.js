/*
  OTP verification page controller.

  Responsibilities:
  - Ensure temp_token exists in sessionStorage.
  - Submit OTP code to /api/auth/verify-otp.
  - Store access token + profile hints.
  - Redirect to /dashboard on success.
*/

(function () {
  "use strict";

  const form = document.getElementById("otpForm");
  const alertBox = document.getElementById("otpAlert");
  const otpBtn = document.getElementById("otpBtn");
  const otpInput = document.getElementById("otpCode");

  const tempToken = EH.getSessionItem("temp_token");
  if (!tempToken) {
    window.location.href = "/login";
  }

  // Keep OTP field numeric-only UX.
  otpInput.addEventListener("input", () => {
    otpInput.value = otpInput.value.replace(/\D+/g, "").slice(0, 6);
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    EH.hideAlert(alertBox);

    const otpCode = otpInput.value.trim();
    if (!/^\d{6}$/.test(otpCode)) {
      EH.showAlert(alertBox, "Enter a valid 6-digit OTP code.", "error");
      return;
    }

    try {
      EH.setButtonLoading(otpBtn, true);

      const result = await EH.apiRequest("/api/auth/verify-otp", {
        method: "POST",
        body: {
          temp_token: tempToken,
          otp_code: otpCode,
        },
      });

      EH.setSessionItem("access_token", result.access_token);
      EH.setSessionItem("role", result.role || "");
      EH.setSessionItem("username", result.username || "");
      sessionStorage.removeItem("temp_token");

      window.location.href = "/dashboard";
    } catch (error) {
      EH.showAlert(alertBox, error.message || "OTP verification failed.", "error");
    } finally {
      EH.setButtonLoading(otpBtn, false);
    }
  });
})();
