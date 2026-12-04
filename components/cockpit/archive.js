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

  function invalidate() {
    reviewedPlan = null;
    element("prepare-controls").hidden = true;
    element("confirmation").value = "";
    element("phrase").textContent = "";
  }

  function busy(value) {
    button.disabled = value;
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
        (result.ready && (result.phase !== "ready" || result.service_enabled !== false ||
          result.recovery_required === true ||
          typeof result.filesystem_uuid !== "string" ||
          !Number.isSafeInteger(result.archive_budget_bytes) || result.archive_budget_bytes <= 0)) ||
        (!result.ready && result.phase === "unprepared" && result.recovery_required === true) ||
        (!result.ready && result.phase !== "unprepared" && result.recovery_required !== true))
      throw new Error("Invalid archive storage status");
    storageStatus.textContent = result.ready ?
      `Archive filesystem ${result.filesystem_uuid} and its quota are verified. ` +
        "Local archive service and ingestion are not enabled." :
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
        "Preview only; preparation requires separate confirmation. Local archive installation is unavailable." :
        "Preview only; archive allocation and installation are unavailable.");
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
      showPlan(await hostCommand("archive-storage-plan"));
    } catch (problem) {
      status.textContent = "Archive storage preview failed; no storage was changed.";
      error.textContent = problem.message;
    } finally {
      busy(false);
    }
  });

  refresh.addEventListener("click", async () => {
    invalidate();
    status.textContent = "Preview archive storage again before preparation.";
    busy(true);
    error.textContent = "";
    storageStatus.textContent = "Verifying archive storage...";
    try {
      showStorage(await hostCommand("archive-storage-status"));
    } catch (problem) {
      storageStatus.textContent = "Archive storage verification failed.";
      error.textContent = problem.message;
    } finally {
      busy(false);
    }
  });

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
    } catch (problem) {
      storageStatus.textContent = "Preparation did not complete. Check archive storage status and the recovery journal.";
      error.textContent = problem.message;
    } finally {
      invalidate();
      status.textContent = "Preview archive storage again before preparation.";
      busy(false);
    }
  });
})();
