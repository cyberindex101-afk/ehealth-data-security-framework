/*
  Registration page controller.

  Responsibilities:
  - Validate registration form inputs.
  - Submit to /api/auth/register.
  - Render QR code setup from provisioning URI.
  - Never show raw JSON dumps.
*/

(function () {
  "use strict";

  const form = document.getElementById("registerForm");
  const alertBox = document.getElementById("registerAlert");
  const registerBtn = document.getElementById("registerBtn");

  const mfaPanel = document.getElementById("mfaSetupPanel");
  const qrCodeBox = document.getElementById("qrCodeBox");
  const manualKeyInput = document.getElementById("manualKey");
  const copyKeyBtn = document.getElementById("copyKeyBtn");
  const goLoginBtn = document.getElementById("goLoginBtn");

  function validateForm() {
    const fullName = document.getElementById("fullName").value.trim();
    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;
    const confirmPassword = document.getElementById("confirmPassword").value;

    if (!fullName || !username || !password || !confirmPassword) {
      throw new Error("All fields are required.");
    }
    if (password.length < 8) {
      throw new Error("Password must be at least 8 characters.");
    }
    if (password !== confirmPassword) {
      throw new Error("Password and confirm password do not match.");
    }
  }

  function renderQrSetup(provisioningUri, otpSecret) {
    // Reset QR container in case of multiple attempts.
    qrCodeBox.innerHTML = "";

    // Create QR code from provisioning URI so Google Authenticator can scan directly.
    // eslint-disable-next-line no-undef
    new QRCode(qrCodeBox, {
      text: provisioningUri,
      width: 200,
      height: 200,
      colorDark: "#1a73e8",
      colorLight: "#ffffff",
      correctLevel: QRCode.CorrectLevel.M,
    });

    manualKeyInput.value = otpSecret || "";
    mfaPanel.classList.remove("hidden");
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    EH.hideAlert(alertBox);

    try {
      validateForm();

      const payload = {
        full_name: document.getElementById("fullName").value.trim(),
        username: document.getElementById("username").value.trim(),
        role: document.getElementById("role").value,
        password: document.getElementById("password").value,
      };

      EH.setButtonLoading(registerBtn, true);
      const result = await EH.apiRequest("/api/auth/register", { method: "POST", body: payload });

      // Show success and authenticator setup instructions.
      EH.showAlert(alertBox, "Registration successful. Complete authenticator setup below.", "success");
      renderQrSetup(result.otp_provisioning_uri, result.otp_secret);
    } catch (error) {
      EH.showAlert(alertBox, error.message || "Registration failed.", "error");
    } finally {
      EH.setButtonLoading(registerBtn, false);
    }
  });

  copyKeyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(manualKeyInput.value || "");
      EH.showAlert(alertBox, "Manual entry key copied.", "info");
    } catch (_err) {
      EH.showAlert(alertBox, "Could not copy key. Please copy manually.", "error");
    }
  });

  goLoginBtn.addEventListener("click", () => {
    window.location.href = "/login";
  });
})();
