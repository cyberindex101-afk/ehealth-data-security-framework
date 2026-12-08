/*
  Dashboard page controller (RBAC / Option A).

  HOW ROLE-BASED RENDERING WORKS HERE:
  1) We require a valid access_token (else redirect to /login).
  2) We fetch the current user's role from /api/auth/me.
  3) applyRoleVisibility() walks every <section data-roles="..."> and REMOVES from the DOM any
     section whose data-roles list does NOT include the current role. So a patient's DOM has no
     EHR/vitals forms at all — not merely hidden, but absent.
  4) We only wire up event handlers for sections that still exist (guarded by null checks),
     then load the data each surviving section needs.

  IMPORTANT: this is the UX layer only. Real enforcement is the backend require_roles guards —
  even if someone un-hid a section, the API would still reject the call with 403.
*/

(function () {
  "use strict";

  // ---- 0. Auth guard -------------------------------------------------------
  const token = EH.getSessionItem("access_token");
  if (!token) {
    window.location.href = "/login";
    return;
  }

  // ---- Element references (some may be removed later depending on role) -----
  const welcomeText = document.getElementById("welcomeText");
  const roleBadge = document.getElementById("roleBadge");
  const globalAlert = document.getElementById("globalAlert");
  const summaryCards = document.getElementById("summaryCards");

  function authRequest(path, options = {}) {
    return EH.apiRequest(path, { ...options, token });
  }

  // =========================================================================
  // ROLE VISIBILITY: remove sections not permitted for the current role.
  // =========================================================================
  function applyRoleVisibility(role) {
    const sections = document.querySelectorAll("[data-roles]");
    sections.forEach((section) => {
      const allowed = (section.getAttribute("data-roles") || "")
        .split(",")
        .map((r) => r.trim())
        .filter(Boolean);
      // If the current role is NOT in the allow-list, delete the whole section from the DOM.
      if (!allowed.includes(role)) {
        section.remove();
      }
    });
  }

  // =========================================================================
  // Renderers (all output is styled HTML — never raw JSON dumped to the user).
  // =========================================================================
  function renderSummary(summary) {
    if (!summaryCards) return;
    summaryCards.innerHTML = "";
    Object.entries(summary || {}).forEach(([key, value]) => {
      const item = document.createElement("div");
      item.className = "summary-item";
      // Humanize snake_case keys for display.
      const label = key.replace(/_/g, " ");
      item.innerHTML = `
        <span class="summary-key">${EH.escapeHtml(label)}</span>
        <span class="summary-value">${EH.escapeHtml(value ?? "-")}</span>
      `;
      summaryCards.appendChild(item);
    });
  }

  // Render the patient's own identity card (patient_id + MRN + name).
  function renderMyProfile(wrap, profile) {
    if (!wrap) return;
    const items = [
      ["Patient ID", profile?.patient_id ?? "-"],
      ["Medical Record Number", profile?.medical_record_number ?? "-"],
      ["Full Name", profile?.full_name ?? "-"],
    ];
    wrap.innerHTML = items
      .map(
        ([k, v]) => `
        <div class="summary-item">
          <span class="summary-key">${EH.escapeHtml(k)}</span>
          <span class="summary-value">${EH.escapeHtml(v)}</span>
        </div>`
      )
      .join("");
  }

  function renderPatientsTable(wrap, rows) {
    if (!wrap) return;
    if (!Array.isArray(rows) || rows.length === 0) {
      wrap.innerHTML = "<p class='muted'>No patient records visible for your role.</p>";
      return;
    }
    // Patient ID, MRN and Name are shown FIRST and prominently: the clinician needs the ID for the
    // EHR/vitals forms, and the MRN/Name to confirm they picked the right person.
    const header = `
      <tr><th>Patient ID</th><th>MRN</th><th>Name</th><th>DOB</th><th>Sex</th><th>Doctor ID</th><th>Nurse ID</th></tr>
    `;
    const body = rows
      .map((p) => `
        <tr>
          <td><strong>${EH.escapeHtml(p.id)}</strong></td>
          <td>${EH.escapeHtml(p.mrn)}</td>
          <td>${EH.escapeHtml(p.full_name || "-")}</td>
          <td>${EH.escapeHtml(p.date_of_birth || "-")}</td>
          <td>${EH.escapeHtml(p.sex || "-")}</td>
          <td>${EH.escapeHtml(p.assigned_doctor_id ?? "-")}</td>
          <td>${EH.escapeHtml(p.assigned_nurse_id ?? "-")}</td>
        </tr>
      `)
      .join("");
    wrap.innerHTML = `<table class="data-table"><thead>${header}</thead><tbody>${body}</tbody></table>`;
  }

  function renderEhrTable(wrap, rows) {
    if (!wrap) return;
    if (!Array.isArray(rows) || rows.length === 0) {
      wrap.innerHTML = "<p class='muted'>No EHR records found.</p>";
      return;
    }
    const header = `
      <tr><th>ID</th><th>Diagnosis</th><th>Treatment Plan</th><th>Notes</th><th>Created</th></tr>
    `;
    const body = rows
      .map((r) => `
        <tr>
          <td>${EH.escapeHtml(r.id)}</td>
          <td>${EH.escapeHtml(r.diagnosis || "-")}</td>
          <td>${EH.escapeHtml(r.treatment_plan || "-")}</td>
          <td>${EH.escapeHtml(r.notes || "-")}</td>
          <td>${EH.escapeHtml(r.created_at || "-")}</td>
        </tr>
      `)
      .join("");
    wrap.innerHTML = `<table class="data-table"><thead>${header}</thead><tbody>${body}</tbody></table>`;
  }

  function renderUsersTable(wrap, rows) {
    if (!wrap) return;
    if (!Array.isArray(rows) || rows.length === 0) {
      wrap.innerHTML = "<p class='muted'>No users found.</p>";
      return;
    }
    const header = `
      <tr><th>ID</th><th>Username</th><th>Full Name</th><th>Role</th><th>Active</th></tr>
    `;
    const body = rows
      .map((u) => `
        <tr>
          <td>${EH.escapeHtml(u.id)}</td>
          <td>${EH.escapeHtml(u.username)}</td>
          <td>${EH.escapeHtml(u.full_name || "-")}</td>
          <td>${EH.escapeHtml(u.role)}</td>
          <td>${u.is_active ? "Yes" : "No"}</td>
        </tr>
      `)
      .join("");
    wrap.innerHTML = `<table class="data-table"><thead>${header}</thead><tbody>${body}</tbody></table>`;
  }

  function renderAuditTable(wrap, rows) {
    if (!wrap) return;
    if (!Array.isArray(rows) || rows.length === 0) {
      wrap.innerHTML = "<p class='muted'>No audit logs available.</p>";
      return;
    }
    const header = `
      <tr><th>Time</th><th>User</th><th>Action</th><th>Resource</th><th>Details</th></tr>
    `;
    const body = rows
      .slice(0, 100)
      .map((r) => `
        <tr>
          <td>${EH.escapeHtml(r.timestamp || "-")}</td>
          <td>${EH.escapeHtml(r.username || "-")}</td>
          <td>${EH.escapeHtml(r.action || "-")}</td>
          <td>${EH.escapeHtml(r.resource_type || "-")}</td>
          <td>${EH.escapeHtml(r.details || "-")}</td>
        </tr>
      `)
      .join("");
    wrap.innerHTML = `<table class="data-table"><thead>${header}</thead><tbody>${body}</tbody></table>`;
  }

  // Shared helper to extract mean systolic + hypertension status from a decrypted result.
  function summarizeVital(decrypted) {
    const hyper = decrypted?.hypertension_assessment || {};
    const mean = Number(decrypted?.mean_systolic ?? hyper?.mean_systolic ?? NaN);
    const threshold = Number(hyper?.systolic_threshold ?? 140);
    const high = Number.isFinite(mean) ? mean > threshold : Boolean(hyper?.is_hypertensive);
    return { mean, high };
  }

  // Clinician analytics panel shown right after an upload.
  function renderVitalsAnalytics(panel, result) {
    if (!panel) return;
    const decrypted = result?.decrypted_result || {};
    const { mean, high } = summarizeVital(decrypted);
    const statusClass = high ? "kpi-danger" : "kpi-ok";
    const statusText = high ? "HIGH" : "NORMAL";

    const topComponents = Array.isArray(decrypted?.fourier_top_components)
      ? decrypted.fourier_top_components.slice(0, 5)
      : [];
    const componentRows = topComponents.length
      ? `<ul>${topComponents
          .map((c) => `<li>k=${EH.escapeHtml(c.k)} | magnitude=${EH.escapeHtml(Number(c.magnitude).toFixed(4))}</li>`)
          .join("")}</ul>`
      : "<p class='muted'>No Fourier components returned.</p>";

    panel.classList.remove("hidden");
    panel.innerHTML = `
      <h3>Analytics Result</h3>
      <div class="kpi-grid">
        <div class="kpi-card">
          <span class="kpi-label">Mean Systolic</span>
          <span class="kpi-value">${Number.isFinite(mean) ? mean.toFixed(2) : "N/A"}</span>
        </div>
        <div class="kpi-card ${statusClass}">
          <span class="kpi-label">Hypertension Status</span>
          <span class="kpi-value">${statusText}</span>
        </div>
      </div>
      <div class="subtle-panel">
        <strong>Top Fourier Components</strong>
        ${componentRows}
      </div>
    `;
  }

  // Patient-facing "My Vitals Results": latest reading summary + history KPIs.
  function renderMyVitals(wrap, rows) {
    if (!wrap) return;
    if (!Array.isArray(rows) || rows.length === 0) {
      wrap.innerHTML = "<p class='muted'>No vitals results are available for you yet.</p>";
      return;
    }
    // rows are newest-first; the first row is the latest analytics snapshot.
    const latest = rows[0];
    const { mean, high } = summarizeVital(latest?.decrypted_result || {});
    const statusClass = high ? "kpi-danger" : "kpi-ok";
    const statusText = high ? "HIGH" : "NORMAL";

    wrap.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card">
          <span class="kpi-label">Latest Mean Systolic</span>
          <span class="kpi-value">${Number.isFinite(mean) ? mean.toFixed(2) : "N/A"}</span>
        </div>
        <div class="kpi-card ${statusClass}">
          <span class="kpi-label">Hypertension Status</span>
          <span class="kpi-value">${statusText}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Total Readings</span>
          <span class="kpi-value">${EH.escapeHtml(rows.length)}</span>
        </div>
      </div>
      <p class="muted">These analytics were computed while your data remained encrypted (homomorphic processing).</p>
    `;
  }

  // =========================================================================
  // Event wiring — guarded so we only bind handlers for sections that exist.
  // =========================================================================
  // =========================================================================
  // CLAIM UX (doctor/nurse) — shared by the Create-EHR and Vitals-upload forms.
  // -------------------------------------------------------------------------
  // When a clinical SAVE fails with a 403 "not assigned" error, we must NOT dump the raw error.
  // Instead we ask the backend who the patient is assigned to and render a friendly panel:
  //   - If the slot is free or already mine  -> offer a "Claim / Assign to me" button that claims
  //     the patient and then AUTO-RE-SUBMITS the original form so the save completes.
  //   - If assigned to someone else          -> explain it and tell them to ask an admin (no button).
  // `alertBox`   : where to render the panel (an .alert element).
  // `patientId`  : the patient the clinician tried to act on.
  // `resubmit`   : a callback that re-runs the original save (called after a successful claim).
  // =========================================================================
  async function offerClaim(alertBox, patientId, resubmit) {
    let status;
    try {
      status = await authRequest(`/api/patients/${patientId}/assignment-status`);
    } catch (e) {
      // If we cannot even read the status, fall back to a plain styled message.
      EH.showAlert(alertBox, "You are not assigned to this patient, and the assignment status could not be loaded.", "error");
      return;
    }

    // Build the panel as styled HTML (never raw JSON).
    alertBox.classList.remove("hidden");
    alertBox.className = "alert alert-error";

    if (status.claimable_by_me) {
      // Free slot or already mine -> show the claim button.
      const who = status.assigned_doctor_name || status.assigned_nurse_name;
      alertBox.innerHTML = `
        <p>This patient is not assigned to any doctor yet${who ? `, or already assigned to '${EH.escapeHtml(who)}'` : ""}.
        If you would like to work on this patient:</p>
        <button type="button" class="btn btn-primary" id="claimNowBtn">Claim / Assign to me</button>
      `;
      const claimBtn = document.getElementById("claimNowBtn");
      claimBtn.addEventListener("click", async () => {
        try {
          EH.setButtonLoading(claimBtn, true);
          // Claim the patient into my slot.
          await authRequest(`/api/patients/${patientId}/claim`, { method: "POST" });
          EH.showAlert(alertBox, "Patient claimed — saving your entry...", "success");
          // AUTO-RESUBMIT: re-run the original save so the clinician does not retype anything.
          await resubmit();
        } catch (e2) {
          EH.showAlert(alertBox, e2.message || "Could not claim this patient.", "error");
        } finally {
          EH.setButtonLoading(claimBtn, false);
        }
      });
    } else {
      // Assigned to a different clinician -> no claim button; admin must reassign.
      const who = status.assigned_doctor_name || status.assigned_nurse_name || "another clinician";
      alertBox.innerHTML = `
        <p>This patient is already assigned to Dr. ${EH.escapeHtml(who)}.
        If you would like to work on this patient, ask an admin to reassign.</p>
      `;
    }
  }

  // Small helper: decide whether an error is the "not assigned" 403 that should trigger claim UX.
  function isNotAssignedError(error) {
    return error && typeof error.message === "string" && /not assigned/i.test(error.message);
  }

  function wireCommon() {
    const logoutBtn = document.getElementById("logoutBtn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", () => {
        EH.clearAuthSession();
        window.location.href = "/login";
      });
    }
  }

  // Patient self-identity: load /api/patients/me/profile into the "My Medical Record" card.
  function wireMyProfileSection() {
    const wrap = document.getElementById("myProfileWrap");
    if (!wrap) return;
    authRequest("/api/patients/me/profile")
      .then((profile) => renderMyProfile(wrap, profile))
      .catch((error) => {
        // A patient with no linked record yet gets a friendly message, not a raw error.
        wrap.innerHTML = `<p class='muted'>${EH.escapeHtml(error.message || "Profile unavailable.")}</p>`;
      });
  }

  // Doctor/nurse/admin: create a patient. MRN is auto-generated; success shows id + MRN + name.
  function wireCreatePatientSection() {
    const form = document.getElementById("createPatientForm");
    const alertBox = document.getElementById("createPatientAlert");
    const btn = document.getElementById("createPatientBtn");
    if (!form) return;

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      EH.hideAlert(alertBox);

      const full_name = document.getElementById("newPatientName").value.trim();
      const date_of_birth = document.getElementById("newPatientDob").value.trim();
      const sex = document.getElementById("newPatientSex").value.trim();
      const linkedRaw = document.getElementById("newPatientLinkedUserId").value.trim();

      if (!full_name) {
        EH.showAlert(alertBox, "Full name is required.", "error");
        return;
      }

      // Build the request body. We intentionally DO NOT send medical_record_number so the server
      // auto-generates it. Optional fields are only included when provided.
      const body = { full_name };
      if (date_of_birth) body.date_of_birth = date_of_birth;
      if (sex) body.sex = sex;
      if (linkedRaw) body.linked_user_id = Number(linkedRaw);

      try {
        EH.setButtonLoading(btn, true);
        const result = await authRequest("/api/patients/", { method: "POST", body });
        // Show the generated identity clearly so the clinician can use the Patient ID below.
        EH.showAlert(
          alertBox,
          `Patient created. Patient ID: ${result.patient_id} | MRN: ${result.medical_record_number} | Name: ${result.full_name || full_name}`,
          "success"
        );
        form.reset();
        // Refresh the patients list if it is present so the new row appears immediately.
        const refreshBtn = document.getElementById("refreshPatientsBtn");
        if (refreshBtn) refreshBtn.click();
      } catch (error) {
        EH.showAlert(alertBox, error.message || "Could not create patient.", "error");
      } finally {
        EH.setButtonLoading(btn, false);
      }
    });
  }

  // Doctor/nurse: resolve an MRN to a patient_id (identity only).
  function wireLookupSection() {
    const form = document.getElementById("lookupForm");
    const resultWrap = document.getElementById("lookupResult");
    const btn = document.getElementById("lookupBtn");
    if (!form) return;

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      resultWrap.innerHTML = "";
      const mrn = document.getElementById("lookupMrn").value.trim();
      if (!mrn) {
        EH.showAlert(globalAlert, "Enter an MRN to search.", "error");
        return;
      }
      try {
        EH.setButtonLoading(btn, true);
        // encodeURIComponent keeps the MRN safe inside the query string.
        const found = await authRequest(`/api/patients/lookup?mrn=${encodeURIComponent(mrn)}`);
        resultWrap.innerHTML = `
          <div class="subtle-panel">
            <strong>Patient found.</strong>
            <p>Patient ID: <strong>${EH.escapeHtml(found.patient_id)}</strong></p>
            <p>MRN: ${EH.escapeHtml(found.medical_record_number)}</p>
            <p>Name: ${EH.escapeHtml(found.full_name || "-")}</p>
            <p class="muted">Use this Patient ID in the EHR and Vitals forms below.</p>
          </div>`;
      } catch (error) {
        // 404 and any other error are shown as styled text, never raw JSON.
        resultWrap.innerHTML = `<p class='muted'>${EH.escapeHtml(error.message || "No patient found.")}</p>`;
      } finally {
        EH.setButtonLoading(btn, false);
      }
    });
  }

  function wirePatientsSection() {
    const patientsTableWrap = document.getElementById("patientsTableWrap");
    const refreshBtn = document.getElementById("refreshPatientsBtn");
    if (!patientsTableWrap || !refreshBtn) return;

    async function refreshPatients() {
      const rows = await authRequest("/api/patients/");
      renderPatientsTable(patientsTableWrap, rows);
    }
    refreshBtn.addEventListener("click", async () => {
      try {
        await refreshPatients();
        EH.showAlert(globalAlert, "Patients refreshed.", "info");
      } catch (error) {
        EH.showAlert(globalAlert, error.message || "Could not refresh patients.", "error");
      }
    });
    // Initial load.
    refreshPatients().catch((error) => {
      EH.showAlert(globalAlert, error.message || "Could not load patients.", "error");
    });
  }

  function wireCreateEhrSection() {
    const ehrForm = document.getElementById("ehrForm");
    const ehrAlert = document.getElementById("ehrAlert");
    const ehrSubmitBtn = document.getElementById("ehrSubmitBtn");
    if (!ehrForm) return;

    ehrForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      EH.hideAlert(ehrAlert);
      const patientId = Number(document.getElementById("ehrPatientId").value);
      const diagnosis = document.getElementById("ehrDiagnosis").value.trim();
      const treatment_plan = document.getElementById("ehrPlan").value.trim();
      const notes = document.getElementById("ehrNotes").value.trim();

      if (!patientId || !diagnosis || !treatment_plan || !notes) {
        EH.showAlert(ehrAlert, "All EHR fields are required.", "error");
        return;
      }
      // The actual save, wrapped so we can RE-RUN it after a successful claim (auto-resubmit).
      async function doSave() {
        await authRequest("/api/patients/ehr", {
          method: "POST",
          body: { patient_id: patientId, diagnosis, treatment_plan, notes },
        });
        EH.showAlert(ehrAlert, "EHR record saved successfully.", "success");
        ehrForm.reset();
      }

      try {
        EH.setButtonLoading(ehrSubmitBtn, true);
        await doSave();
      } catch (error) {
        // If the save failed because the doctor is not assigned, show the claim panel instead of
        // the raw error; a successful claim will auto-resubmit via doSave.
        if (isNotAssignedError(error)) {
          await offerClaim(ehrAlert, patientId, doSave);
        } else {
          EH.showAlert(ehrAlert, error.message || "Failed to save EHR.", "error");
        }
      } finally {
        EH.setButtonLoading(ehrSubmitBtn, false);
      }
    });
  }

  function wireVitalsUploadSection() {
    const vitalsForm = document.getElementById("vitalsForm");
    const vitalsSubmitBtn = document.getElementById("vitalsSubmitBtn");
    const vitalsAnalyticsPanel = document.getElementById("vitalsAnalyticsPanel");
    if (!vitalsForm) return;

    vitalsForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      EH.hideAlert(globalAlert);
      const patientId = Number(document.getElementById("vitalPatientId").value);
      const systolicSeries = EH.parseNumericSeries(document.getElementById("systolicSeries").value);
      const diastolicSeries = EH.parseNumericSeries(document.getElementById("diastolicSeries").value);

      if (!patientId) {
        EH.showAlert(globalAlert, "Provide a valid patient ID for vitals analysis.", "error");
        return;
      }
      if (systolicSeries.length === 0) {
        EH.showAlert(globalAlert, "Provide at least one systolic value.", "error");
        return;
      }
      // Wrap the upload so it can be re-run after a successful claim (auto-resubmit).
      async function doUpload() {
        const result = await authRequest("/api/vitals/upload", {
          method: "POST",
          body: { patient_id: patientId, systolic_series: systolicSeries, diastolic_series: diastolicSeries },
        });
        renderVitalsAnalytics(vitalsAnalyticsPanel, result);
        EH.showAlert(globalAlert, "Vitals analytics completed successfully.", "success");
      }

      try {
        EH.setButtonLoading(vitalsSubmitBtn, true);
        await doUpload();
      } catch (error) {
        // 403 "not assigned" -> claim panel (with auto-resubmit) instead of raw error.
        if (isNotAssignedError(error)) {
          await offerClaim(globalAlert, patientId, doUpload);
        } else {
          EH.showAlert(globalAlert, error.message || "Vitals analytics failed.", "error");
        }
      } finally {
        EH.setButtonLoading(vitalsSubmitBtn, false);
      }
    });
  }

  function wireViewEhrSection() {
    const form = document.getElementById("viewEhrForm");
    const wrap = document.getElementById("viewEhrWrap");
    const btn = document.getElementById("viewEhrBtn");
    if (!form) return;

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const patientId = Number(document.getElementById("viewEhrPatientId").value);
      if (!patientId) {
        EH.showAlert(globalAlert, "Provide a valid patient ID.", "error");
        return;
      }
      try {
        EH.setButtonLoading(btn, true);
        const rows = await authRequest(`/api/patients/${patientId}/ehr`);
        renderEhrTable(wrap, rows);
      } catch (error) {
        wrap.innerHTML = "";
        EH.showAlert(globalAlert, error.message || "Could not load EHR records.", "error");
      } finally {
        EH.setButtonLoading(btn, false);
      }
    });
  }

  function wireViewVitalsSection() {
    const form = document.getElementById("viewVitalsForm");
    const wrap = document.getElementById("viewVitalsWrap");
    const btn = document.getElementById("viewVitalsBtn");
    if (!form) return;

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const patientId = Number(document.getElementById("viewVitalsPatientId").value);
      if (!patientId) {
        EH.showAlert(globalAlert, "Provide a valid patient ID.", "error");
        return;
      }
      try {
        EH.setButtonLoading(btn, true);
        const rows = await authRequest(`/api/vitals/patient/${patientId}`);
        // Reuse the EHR-style table shape for a compact vitals history.
        if (!Array.isArray(rows) || rows.length === 0) {
          wrap.innerHTML = "<p class='muted'>No vitals found for this patient.</p>";
        } else {
          const header = `<tr><th>ID</th><th>Scheme</th><th>Noise</th><th>Bootstrapped</th><th>Created</th></tr>`;
          const body = rows
            .map((r) => `
              <tr>
                <td>${EH.escapeHtml(r.id)}</td>
                <td>${EH.escapeHtml(r.he_scheme || "-")}</td>
                <td>${EH.escapeHtml(Number(r.noise_score ?? 0).toFixed(3))}</td>
                <td>${r.bootstrapped ? "Yes" : "No"}</td>
                <td>${EH.escapeHtml(r.created_at || "-")}</td>
              </tr>
            `)
            .join("");
          wrap.innerHTML = `<table class="data-table"><thead>${header}</thead><tbody>${body}</tbody></table>`;
        }
      } catch (error) {
        wrap.innerHTML = "";
        EH.showAlert(globalAlert, error.message || "Could not load vitals.", "error");
      } finally {
        EH.setButtonLoading(btn, false);
      }
    });
  }

  function wireMyEhrSection() {
    const wrap = document.getElementById("myEhrWrap");
    const btn = document.getElementById("refreshMyEhrBtn");
    if (!wrap || !btn) return;

    async function loadMyEhr() {
      const rows = await authRequest("/api/patients/me/ehr");
      renderEhrTable(wrap, rows);
    }
    btn.addEventListener("click", async () => {
      try {
        await loadMyEhr();
        EH.showAlert(globalAlert, "Your EHR records were refreshed.", "info");
      } catch (error) {
        EH.showAlert(globalAlert, error.message || "Could not load your EHR records.", "error");
      }
    });
    loadMyEhr().catch((error) => {
      EH.showAlert(globalAlert, error.message || "Could not load your EHR records.", "error");
    });
  }

  function wireMyVitalsSection() {
    const wrap = document.getElementById("myVitalsWrap");
    const btn = document.getElementById("refreshMyVitalsBtn");
    if (!wrap || !btn) return;

    async function loadMyVitals() {
      const rows = await authRequest("/api/patients/me/vitals");
      renderMyVitals(wrap, rows);
    }
    btn.addEventListener("click", async () => {
      try {
        await loadMyVitals();
        EH.showAlert(globalAlert, "Your vitals were refreshed.", "info");
      } catch (error) {
        EH.showAlert(globalAlert, error.message || "Could not load your vitals.", "error");
      }
    });
    loadMyVitals().catch((error) => {
      EH.showAlert(globalAlert, error.message || "Could not load your vitals.", "error");
    });
  }

  // =========================================================================
  // ADMIN "Doctor Assignments" oversight section.
  // =========================================================================
  function wireAssignmentsSection() {
    const assignForm = document.getElementById("assignForm");
    const assignAlert = document.getElementById("assignAlert");
    const assignBtn = document.getElementById("assignBtn");
    const doctorSelect = document.getElementById("assignDoctorSelect");
    const unassignedWrap = document.getElementById("unassignedWrap");
    const assignmentsWrap = document.getElementById("assignmentsWrap");
    const refreshBtn = document.getElementById("refreshAssignmentsBtn");
    const detailPanel = document.getElementById("patientDetailPanel");
    if (!assignForm) return; // section not present (non-admin) -> do nothing.

    // Load /api/admin/assignments and render the dropdown + unassigned list + per-doctor tables.
    async function loadAssignments() {
      const data = await authRequest("/api/admin/assignments");

      // 1) Populate the doctor dropdown (id + name).
      doctorSelect.innerHTML = (data.doctors || [])
        .map((d) => `<option value="${EH.escapeHtml(d.doctor_id)}">${EH.escapeHtml(d.doctor_name)} (id ${EH.escapeHtml(d.doctor_id)})</option>`)
        .join("") || `<option value="">No doctors found</option>`;

      // 2) Unassigned patients table (shown prominently).
      const un = data.unassigned_patients || [];
      if (un.length === 0) {
        unassignedWrap.innerHTML = "<p class='muted'>All patients have an assigned doctor.</p>";
      } else {
        const rows = un
          .map((p) => `<tr class="clickable-row" data-pid="${EH.escapeHtml(p.patient_id)}">
            <td><strong>${EH.escapeHtml(p.patient_id)}</strong></td>
            <td>${EH.escapeHtml(p.mrn)}</td>
            <td>${EH.escapeHtml(p.full_name || "-")}</td></tr>`)
          .join("");
        unassignedWrap.innerHTML = `<table class="data-table"><thead><tr><th>Patient ID</th><th>MRN</th><th>Name</th></tr></thead><tbody>${rows}</tbody></table>`;
      }

      // 3) Per-doctor grouping: one compact table per doctor.
      const groups = (data.doctors || [])
        .map((d) => {
          const body = (d.patients || []).length
            ? d.patients
                .map((p) => `<tr class="clickable-row" data-pid="${EH.escapeHtml(p.patient_id)}">
                  <td>${EH.escapeHtml(p.patient_id)}</td>
                  <td>${EH.escapeHtml(p.mrn)}</td>
                  <td>${EH.escapeHtml(p.full_name || "-")}</td></tr>`)
                .join("")
            : `<tr><td colspan="3" class="muted">No patients assigned.</td></tr>`;
          return `<div class="subtle-panel">
            <strong>${EH.escapeHtml(d.doctor_name)} (id ${EH.escapeHtml(d.doctor_id)})</strong>
            <table class="data-table compact"><thead><tr><th>Patient ID</th><th>MRN</th><th>Name</th></tr></thead><tbody>${body}</tbody></table>
          </div>`;
        })
        .join("");
      assignmentsWrap.innerHTML = groups || "<p class='muted'>No doctors found.</p>";

      // 4) Wire every patient row so clicking opens the read-only detail panel.
      assignmentsWrap.querySelectorAll(".clickable-row").forEach((row) => {
        row.addEventListener("click", () => openPatientDetail(row.getAttribute("data-pid")));
      });
      unassignedWrap.querySelectorAll(".clickable-row").forEach((row) => {
        row.addEventListener("click", () => openPatientDetail(row.getAttribute("data-pid")));
      });
    }

    // Open the full-record detail panel for a patient (admin read-only oversight).
    async function openPatientDetail(patientId) {
      detailPanel.classList.remove("hidden");
      detailPanel.innerHTML = "<p class='muted'>Loading patient record...</p>";
      try {
        const full = await authRequest(`/api/admin/patients/${patientId}/full`);
        const id = full.identity || {};
        // Identity block.
        const identityHtml = `
          <div class="summary-grid">
            <div class="summary-item"><span class="summary-key">Patient ID</span><span class="summary-value">${EH.escapeHtml(id.patient_id)}</span></div>
            <div class="summary-item"><span class="summary-key">MRN</span><span class="summary-value">${EH.escapeHtml(id.mrn || "-")}</span></div>
            <div class="summary-item"><span class="summary-key">Name</span><span class="summary-value">${EH.escapeHtml(id.full_name || "-")}</span></div>
            <div class="summary-item"><span class="summary-key">DOB</span><span class="summary-value">${EH.escapeHtml(id.date_of_birth || "-")}</span></div>
            <div class="summary-item"><span class="summary-key">Sex</span><span class="summary-value">${EH.escapeHtml(id.sex || "-")}</span></div>
            <div class="summary-item"><span class="summary-key">Doctor</span><span class="summary-value">${EH.escapeHtml(id.assigned_doctor_name || "Unassigned")}</span></div>
            <div class="summary-item"><span class="summary-key">Nurse</span><span class="summary-value">${EH.escapeHtml(id.assigned_nurse_name || "Unassigned")}</span></div>
          </div>`;

        // EHR table.
        const ehr = full.ehr_records || [];
        const ehrHtml = ehr.length
          ? `<table class="data-table"><thead><tr><th>ID</th><th>Diagnosis</th><th>Treatment Plan</th><th>Notes</th><th>Created</th></tr></thead><tbody>${ehr
              .map((r) => `<tr><td>${EH.escapeHtml(r.id)}</td><td>${EH.escapeHtml(r.diagnosis || "-")}</td><td>${EH.escapeHtml(r.treatment_plan || "-")}</td><td>${EH.escapeHtml(r.notes || "-")}</td><td>${EH.escapeHtml(r.created_at || "-")}</td></tr>`)
              .join("")}</tbody></table>`
          : "<p class='muted'>No EHR records.</p>";

        // Vitals history table.
        const vit = full.vitals_history || [];
        const vitHtml = vit.length
          ? `<table class="data-table"><thead><tr><th>ID</th><th>Scheme</th><th>Noise</th><th>Bootstrapped</th><th>Created</th></tr></thead><tbody>${vit
              .map((r) => `<tr><td>${EH.escapeHtml(r.id)}</td><td>${EH.escapeHtml(r.he_scheme || "-")}</td><td>${EH.escapeHtml(Number(r.noise_score ?? 0).toFixed(3))}</td><td>${r.bootstrapped ? "Yes" : "No"}</td><td>${EH.escapeHtml(r.created_at || "-")}</td></tr>`)
              .join("")}</tbody></table>`
          : "<p class='muted'>No vitals history.</p>";

        detailPanel.innerHTML = `
          <div class="form-inline" style="justify-content:space-between;">
            <h3>Patient Record (read-only)</h3>
            <button type="button" class="btn btn-secondary" id="closeDetailBtn">Close</button>
          </div>
          ${identityHtml}
          <h4>EHR Records</h4>${ehrHtml}
          <h4>Vitals History</h4>${vitHtml}
        `;
        document.getElementById("closeDetailBtn").addEventListener("click", () => {
          detailPanel.classList.add("hidden");
          detailPanel.innerHTML = "";
        });
      } catch (e) {
        detailPanel.innerHTML = `<p class='muted'>${EH.escapeHtml(e.message || "Could not load patient record.")}</p>`;
      }
    }

    // Submit the general assignment (admin picks Patient ID + doctor).
    assignForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      EH.hideAlert(assignAlert);
      const patientId = Number(document.getElementById("assignPatientId").value);
      const doctorId = Number(doctorSelect.value);
      if (!patientId || !doctorId) {
        EH.showAlert(assignAlert, "Provide a valid Patient ID and choose a doctor.", "error");
        return;
      }
      try {
        EH.setButtonLoading(assignBtn, true);
        const res = await authRequest(`/api/patients/${patientId}/assign`, {
          method: "POST",
          body: { doctor_id: doctorId },
        });
        EH.showAlert(assignAlert, `Assigned patient ${res.patient_id} to Dr. ${res.assigned_doctor_name}.`, "success");
        await loadAssignments(); // refresh the roster so the change is visible.
      } catch (error) {
        EH.showAlert(assignAlert, error.message || "Could not assign patient.", "error");
      } finally {
        EH.setButtonLoading(assignBtn, false);
      }
    });

    refreshBtn.addEventListener("click", async () => {
      try {
        await loadAssignments();
        EH.showAlert(globalAlert, "Assignments refreshed.", "info");
      } catch (error) {
        EH.showAlert(globalAlert, error.message || "Could not load assignments.", "error");
      }
    });

    // Initial load.
    loadAssignments().catch((error) => {
      EH.showAlert(globalAlert, error.message || "Could not load assignments.", "error");
    });
  }

  function wireCreateStaffSection() {
    const form = document.getElementById("createStaffForm");
    const alertBox = document.getElementById("createStaffAlert");
    const btn = document.getElementById("createStaffBtn");
    const panel = document.getElementById("staffMfaPanel");
    const qrBox = document.getElementById("staffQrBox");
    const keyInput = document.getElementById("staffManualKey");
    if (!form) return;

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      EH.hideAlert(alertBox);
      panel.classList.add("hidden");

      const body = {
        full_name: document.getElementById("staffFullName").value.trim(),
        username: document.getElementById("staffUsername").value.trim(),
        role: document.getElementById("staffRole").value,
        password: document.getElementById("staffPassword").value,
      };
      if (!body.full_name || !body.username || !body.password) {
        EH.showAlert(alertBox, "All fields are required.", "error");
        return;
      }
      if (body.password.length < 12) {
        EH.showAlert(alertBox, "Password must be at least 12 characters.", "error");
        return;
      }

      try {
        EH.setButtonLoading(btn, true);
        const result = await authRequest("/api/users/", { method: "POST", body });
        EH.showAlert(alertBox, `Created ${result.role} account "${result.username}" (user ID ${result.id}).`, "success");
        qrBox.innerHTML = "";
        if (typeof QRCode !== "undefined") {
          new QRCode(qrBox, { text: result.otp_provisioning_uri, width: 180, height: 180 });
        }
        keyInput.value = result.otp_secret || "";
        panel.classList.remove("hidden");
        form.reset();
      } catch (error) {
        EH.showAlert(alertBox, error.message || "Could not create staff account.", "error");
      } finally {
        EH.setButtonLoading(btn, false);
      }
    });
  }

  function wireUsersSection() {
    const wrap = document.getElementById("usersTableWrap");
    const btn = document.getElementById("loadUsersBtn");
    if (!wrap || !btn) return;

    btn.addEventListener("click", async () => {
      try {
        const rows = await authRequest("/api/users/");
        renderUsersTable(wrap, rows);
        EH.showAlert(globalAlert, "Users loaded.", "info");
      } catch (error) {
        EH.showAlert(globalAlert, error.message || "Could not load users.", "error");
      }
    });
  }

  function wireAuditSection() {
    const wrap = document.getElementById("auditTableWrap");
    const btn = document.getElementById("loadAuditBtn");
    if (!wrap || !btn) return;

    btn.addEventListener("click", async () => {
      try {
        const logs = await authRequest("/api/audit/");
        renderAuditTable(wrap, logs);
        EH.showAlert(globalAlert, "Audit logs loaded.", "info");
      } catch (error) {
        EH.showAlert(globalAlert, error.message || "Could not load audit logs.", "error");
      }
    });
  }

  // =========================================================================
  // Bootstrap: resolve role, prune the DOM, wire surviving sections, load data.
  // =========================================================================
  async function bootstrapDashboard() {
    try {
      const me = await authRequest("/api/auth/me");
      const role = me?.role || EH.getSessionItem("role") || "unknown";
      const username = me?.username || EH.getSessionItem("username") || "User";

      welcomeText.textContent = `Welcome, ${username}`;
      roleBadge.textContent = `Role: ${role}`;

      // STEP 1: remove every section not permitted for this role.
      applyRoleVisibility(role);

      // STEP 2: load the role-scoped overview summary (own-scoped on the backend).
      const dash = await authRequest("/api/dashboard");
      renderSummary(dash.summary || {});

      // STEP 3: wire up only the sections that survived the prune.
      wireCommon();
      wireMyProfileSection();      // patient identity card
      wireCreatePatientSection();  // doctor/nurse/admin create patient (auto MRN)
      wireLookupSection();         // doctor/nurse find patient by MRN
      wirePatientsSection();
      wireCreateEhrSection();
      wireVitalsUploadSection();
      wireViewEhrSection();
      wireViewVitalsSection();
      wireMyEhrSection();
      wireMyVitalsSection();
      wireAssignmentsSection();    // admin doctor-assignment oversight
      wireCreateStaffSection();
      wireUsersSection();
      wireAuditSection();
    } catch (error) {
      EH.showAlert(globalAlert, error.message || "Session expired. Please login again.", "error");
      EH.clearAuthSession();
      setTimeout(() => {
        window.location.href = "/login";
      }, 900);
    }
  }

  bootstrapDashboard();
})();
