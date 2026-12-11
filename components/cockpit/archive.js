"use strict";

(() => {
  const element = id => document.getElementById(`archive-${id}`);
  const button = element("preview");
  const refresh = element("storage-refresh");
  const prepare = element("prepare");
  const status = element("status");
  const storageStatus = element("storage-status");
  const error = element("error");
  let reviewedPlan = null;
  let batches = [];
  let nextCursor = "";
  let archiveActive = false;
  let storagePrepared = false;
  let storageBlocked = false;
  element("install-form").hidden = true;

  function invalidate() {
    reviewedPlan = null;
    element("prepare-controls").hidden = true;
    element("confirmation").value = "";
    element("phrase").textContent = "";
  }

  function busy(value) {
    button.disabled = value || storagePrepared || storageBlocked;
    refresh.disabled = value;
    prepare.disabled = value;
    element("confirmation").disabled = value;
  }

  function hostCommand(action, payload) {
    const process = cockpit.spawn(["/usr/libexec/atls-setup", action],
      { superuser: "require", err: "message" });
    const response = new Promise((resolve, reject) => {
      process.then(resolve, (problem, stderr) => reject(new Error(stderr || problem.message)));
    }).then(data => JSON.parse(data));
    if (payload !== undefined)
      process.input(JSON.stringify(payload));
    return response;
  }

  function showStorage(result) {
    if (typeof result.ready !== "boolean" || typeof result.phase !== "string" ||
        (result.recovery_required !== undefined && typeof result.recovery_required !== "boolean") ||
        (result.step != null && typeof result.step !== "string") ||
        (result.error != null && typeof result.error !== "string") ||
        (result.ready && (result.phase !== "ready" || typeof result.service_enabled !== "boolean" ||
          result.recovery_required === true ||
          typeof result.filesystem_uuid !== "string" ||
          !Number.isSafeInteger(result.archive_budget_bytes) || result.archive_budget_bytes <= 0)) ||
        (!result.ready && result.phase === "unprepared" && result.recovery_required === true) ||
        (!result.ready && result.phase !== "unprepared" && result.recovery_required !== true))
      throw new Error("Invalid archive storage status");
    storagePrepared = result.ready;
    storageBlocked = result.recovery_required === true;
    button.disabled = storagePrepared || storageBlocked;
    if (storagePrepared || storageBlocked) {
      invalidate();
      status.textContent = storagePrepared ?
        "Archive storage is already prepared. No new allocation is needed." :
        "Archive preparation is blocked until recovery is inspected.";
    }
    storageStatus.textContent = result.ready ?
      `Archive filesystem ${result.filesystem_uuid} and its quota are verified. ` +
        (result.service_enabled ? "The archive service is configured." :
          "Local archive service and ingestion are not enabled.") :
      result.recovery_required ?
        `Archive recovery required at ${result.step || "an unknown step"}: ` +
          `${result.error || result.phase}. Do not repeat preparation.` :
        "Archive storage has not been prepared. Local archive service is not enabled.";
  }

  function showPlan(plan) {
    if (plan.schema_version !== 1 || plan.mode !== "preview-only" ||
        typeof plan.storage_ready !== "boolean" || typeof plan.allocation_available !== "boolean" ||
        !Array.isArray(plan.blockers) || !plan.blockers.every(item => typeof item === "string"))
      throw new Error("Invalid archive storage preview");
    if (!plan.storage_ready) {
      if (!plan.blockers.length || plan.allocation_available)
        throw new Error("Invalid archive storage preview");
      status.textContent = `${plan.blockers.join("; ")}. No storage has been allocated.`;
      return;
    }
    const numbers = ["vg_free_bytes", "archive_budget_bytes", "archive_volume_bytes",
      "headroom_bytes", "additional_bytes_required"];
    if (typeof plan.resource_checks_passed !== "boolean" ||
        typeof plan.data_disk !== "string" || typeof plan.disk_serial !== "string" ||
        !numbers.every(key => Number.isSafeInteger(plan[key]) && plan[key] >= 0) ||
        plan.resource_checks_passed !== (plan.blockers.length === 0) ||
        (plan.resource_checks_passed && plan.additional_bytes_required !== 0) ||
        (plan.allocation_available && (!plan.resource_checks_passed ||
          typeof plan.preview_id !== "string" || !/^[0-9a-f]{64}$/.test(plan.preview_id) ||
          plan.confirmation_phrase !== `PREPARE ARCHIVE ${plan.data_disk} ${plan.preview_id.slice(0, 12)}`)))
      throw new Error("Invalid archive storage preview");
    const gb = value => `${(value / 1e9).toFixed(2)} GB`;
    const outcome = plan.resource_checks_passed ?
      "Capacity checks passed." : `Blocked: ${plan.blockers.join("; ")}.`;
    status.textContent = `${outcome} Disk ${plan.data_disk}` +
      (plan.disk_serial ? ` (serial ${plan.disk_serial})` : "") +
      `: ${gb(plan.vg_free_bytes)} unallocated; archive budget ${gb(plan.archive_budget_bytes)}, ` +
      `filesystem allocation ${gb(plan.archive_volume_bytes)}, headroom ${gb(plan.headroom_bytes)}; ` +
      `additional space required ${gb(plan.additional_bytes_required)}. ` +
      (plan.allocation_available ?
        "Preview only; preparation requires separate confirmation." :
        "Preview only; archive allocation is unavailable.");
    if (plan.allocation_available) {
      reviewedPlan = plan;
      element("phrase").textContent = plan.confirmation_phrase;
      element("prepare-controls").hidden = false;
    }
  }

  button.addEventListener("click", async () => {
    invalidate();
    busy(true);
    error.textContent = "";
    status.textContent = "Inspecting prepared archive storage...";
    try {
      showStorage(await hostCommand("archive-storage-status"));
      if (storagePrepared || storageBlocked)
        return;
      showPlan(await hostCommand("archive-storage-plan"));
    } catch (problem) {
      status.textContent = "Archive storage preview failed; no storage was changed.";
      error.textContent = problem.message;
    } finally {
      busy(false);
    }
  });

  async function refreshStorage() {
    if (refresh.disabled) return;
    invalidate();
    status.textContent = "Preview archive storage again before preparation.";
    busy(true);
    error.textContent = "";
    storageStatus.textContent = "Verifying archive storage...";
    try {
      showStorage(await hostCommand("archive-storage-status"));
    } catch (problem) {
      storageBlocked = true;
      storageStatus.textContent = "Archive storage verification failed.";
      error.textContent = problem.message;
    } finally {
      busy(false);
    }
  }
  refresh.addEventListener("click", refreshStorage);

  prepare.addEventListener("click", async () => {
    error.textContent = "";
    if (!reviewedPlan || element("confirmation").value !== reviewedPlan.confirmation_phrase) {
      error.textContent = "Type the exact confirmation from the reviewed archive storage plan.";
      return;
    }
    const request = {
      preview_id: reviewedPlan.preview_id,
      confirmation: element("confirmation").value
    };
    busy(true);
    storageStatus.textContent = "Preparing archive storage. Do not disconnect or power off.";
    try {
      showStorage(await hostCommand("prepare-archive-storage", request));
      await refreshService();
    } catch (problem) {
      storageStatus.textContent = "Preparation did not complete. Check archive storage status and the recovery journal.";
      error.textContent = problem.message;
    } finally {
      invalidate();
      status.textContent = storagePrepared ?
        "Archive storage is already prepared. No new allocation is needed." :
        "Preview archive storage again before preparation.";
      busy(false);
    }
  });

  function showService(result) {
    if (typeof result.enabled !== "boolean" || typeof result.phase !== "string" ||
        (result.qualification_required !== undefined && typeof result.qualification_required !== "boolean") ||
        (result.test_mode !== undefined && typeof result.test_mode !== "boolean") ||
        (result.enabled && (result.phase !== "ready" || typeof result.service !== "string" ||
          !Number.isInteger(result.retention_days) || result.retention_days < 1 ||
          result.retention_days > 30 || !Number.isFinite(result.usage_percent) || result.usage_percent < 0)) ||
        (!result.enabled && result.phase === "unconfigured" &&
          typeof result.installation_available !== "boolean") ||
        (!result.enabled && result.phase !== "unconfigured" && result.recovery_required !== true))
      throw new Error("Invalid archive service status");
    element("install-fields").disabled = result.enabled || !result.installation_available;
    element("install-form").hidden = element("install-fields").disabled;
    archiveActive = result.enabled && result.service === "active";
    element("browse").disabled = !archiveActive;
    if (!archiveActive) {
      batches = [];
      nextCursor = "";
      element("next").disabled = true;
      element("replay-fields").disabled = true;
      element("batch").replaceChildren();
    }
    const testWarning = result.test_mode ? "UNQUALIFIED TEST MODE: disposable test data only. " : "";
    element("service-status").textContent = testWarning + (result.enabled ?
      `Archive configured; service ${result.service}; retention ${result.retention_days} days; ` +
        `storage ${result.usage_percent.toFixed(1)}% used.` :
      result.recovery_required ?
        `Archive recovery required at ${result.step || "an unknown step"}: ${result.error || result.phase}. ` +
          "Do not repeat installation." :
      result.qualification_required ? "Archive installation is unavailable until appliance qualification is complete." :
        result.installation_available ? "Ready for confirmed archive installation." :
          "Prepare archive storage and activate logging before installation.");
  }

  async function refreshService() {
    if (element("service-refresh").disabled) return;
    element("service-refresh").disabled = true;
    element("install-fields").disabled = true;
    element("install-form").hidden = true;
    archiveActive = false;
    batches = [];
    nextCursor = "";
    element("browse").disabled = true;
    element("next").disabled = true;
    element("replay-fields").disabled = true;
    element("batch").replaceChildren();
    element("service-error").textContent = "";
    element("service-status").textContent = "Checking the archive service...";
    try {
      showService(await hostCommand("archive-status"));
    } catch (problem) {
      element("service-status").textContent = "Archive service status is unavailable.";
      element("service-error").textContent = problem.message;
    } finally {
      element("service-refresh").disabled = false;
    }
  }
  element("service-refresh").addEventListener("click", refreshService);

  element("install-form").addEventListener("submit", async event => {
    event.preventDefault();
    const retention = Number(element("retention").value);
    if (element("install-confirmation").value !== "INSTALL ARCHIVE" ||
        !Number.isInteger(retention) || retention < 1 || retention > 30) {
      element("service-error").textContent = "Choose 1-30 days and type INSTALL ARCHIVE exactly.";
      return;
    }
    element("install-fields").disabled = true;
    element("service-refresh").disabled = true;
    element("service-error").textContent = "";
    element("service-status").textContent = "Installing archive; ingest will briefly stop. Do not disconnect.";
    try {
      showService(await hostCommand("install-archive", {
        confirmation: "INSTALL ARCHIVE", retention_days: retention
      }));
    } catch (problem) {
      element("service-status").textContent = "Installation failed; inspect archive status before recovery.";
      element("service-error").textContent = problem.message;
    } finally {
      element("install-confirmation").value = "";
      element("service-refresh").disabled = false;
    }
  });

  async function browse(cursor) {
    element("browse").disabled = true;
    element("next").disabled = true;
    element("replay-fields").disabled = true;
    element("replay-error").textContent = "";
    element("browse-status").textContent = "Reading archive batches...";
    try {
      const result = await hostCommand("archive-batches", { cursor });
      if (!Array.isArray(result.batches) || typeof result.next_cursor !== "string" ||
          !result.batches.every(batch => typeof batch.key === "string" && typeof batch.etag === "string" &&
            Number.isSafeInteger(batch.size) && batch.size >= 0 && typeof batch.modified === "string"))
        throw new Error("Invalid archive batch listing");
      batches = result.batches;
      nextCursor = result.next_cursor;
      element("batch").replaceChildren();
      batches.forEach((batch, index) => {
        const option = document.createElement("option");
        option.value = String(index);
        option.textContent = `${batch.modified} - ${batch.size} bytes - ${batch.key}`;
        element("batch").append(option);
      });
      element("browse-status").textContent = batches.length ?
        `${batches.length} batches on this page.` : "No batches on this page.";
      element("replay-fields").disabled = batches.length === 0;
      element("next").disabled = !nextCursor;
    } catch (problem) {
      batches = [];
      nextCursor = "";
      element("browse-status").textContent = "Archive batch listing failed.";
      element("replay-error").textContent = problem.message;
    } finally {
      element("browse").disabled = !archiveActive;
    }
  }

  element("browse").addEventListener("click", () => browse(""));
  element("next").addEventListener("click", () => browse(nextCursor));
  element("replay-form").addEventListener("submit", async event => {
    event.preventDefault();
    const index = Number(element("batch").value);
    if (!archiveActive || !Number.isInteger(index) || !batches[index] ||
        element("replay-confirmation").value !== "REPLAY ARCHIVE") {
      element("replay-error").textContent = "Select a batch and type REPLAY ARCHIVE exactly.";
      return;
    }
    const batch = batches[index];
    element("replay-fields").disabled = true;
    element("browse").disabled = true;
    element("next").disabled = true;
    element("service-refresh").disabled = true;
    element("replay-error").textContent = "";
    element("replay-status").textContent = "Replaying into a separate index; do not disconnect.";
    try {
      const result = await hostCommand("replay-archive", {
        key: batch.key, etag: batch.etag, confirmation: "REPLAY ARCHIVE"
      });
      if (typeof result.index !== "string" || !/^atls-replay-[0-9a-f]{32}$/.test(result.index) ||
          !Number.isSafeInteger(result.events) || result.events < 1 ||
          typeof result.batch_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(result.batch_sha256))
        throw new Error("Invalid archive replay result; inspect the replay journal");
      element("replay-status").textContent =
        `Replayed ${result.events} events into ${result.index}; batch SHA-256 ${result.batch_sha256}.`;
    } catch (problem) {
      element("replay-status").textContent = "Replay failed; inspect the replay journal and any partial index.";
      element("replay-error").textContent = problem.message;
    } finally {
      element("replay-confirmation").value = "";
      element("replay-fields").disabled = !archiveActive || batches.length === 0;
      element("browse").disabled = !archiveActive;
      element("next").disabled = !archiveActive || !nextCursor;
      element("service-refresh").disabled = false;
    }
  });

  async function refreshPage() {
    if (window.location.hash === "#archive")
      await Promise.all([refreshStorage(), refreshService()]);
  }
  window.addEventListener("hashchange", refreshPage);
  refreshPage();
})();
