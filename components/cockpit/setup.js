"use strict";

(() => {
  const element = id => document.getElementById(`setup-${id}`);
  const form = element("form");
  const fields = element("fields");
  const scan = element("scan");
  const error = element("error");
  const planSection = element("plan");
  let host = null;
  let reviewedPlan = null;

  function hostCommand(action, payload) {
    const options = action === "inventory" ? { err: "message" } :
      { superuser: "require", err: "message" };
    const process = cockpit.spawn(["/usr/libexec/atls-setup", action], options);
    // Cockpit deferred callbacks do not convert thrown errors into rejections.
    const response = new Promise((resolve, reject) => {
      process.then(resolve, (problem, stderr) => reject(new Error(stderr || problem.message)));
    }).then(data => JSON.parse(data));
    if (payload !== undefined)
      process.input(JSON.stringify(payload));
    return response;
  }

  function invalidate() {
    planSection.hidden = true;
    error.textContent = "";
    reviewedPlan = null;
    element("confirmation").value = "";
  }

  function addOption(select, value, text, disabled = false) {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = text;
    option.disabled = disabled;
    select.append(option);
  }

  function minimumRawDiskGb(bytes) {
    return `${(Math.ceil(bytes / 10_000_000) / 100).toFixed(2)} GB`;
  }

  function listenerFields() {
    const enabled = element("tcp514").checked || element("udp514").checked;
    element("ingest-address").disabled = !enabled;
    element("ingest-address").required = enabled;
  }

  async function loadInventory() {
    invalidate();
    fields.disabled = true;
    scan.disabled = true;
    host = null;
    element("hardware").textContent = "Reading host hardware...";
    try {
      const inventory = await hostCommand("inventory");
      const profile = element("profile");
      const previousProfile = profile.value;
      profile.replaceChildren();
      for (const [name, limits] of Object.entries(inventory.profiles)) {
        const minimum = Number.isSafeInteger(limits.minimum_raw_disk_bytes) ?
          `, minimum raw disk ${minimumRawDiskGb(limits.minimum_raw_disk_bytes)}` : "";
        addOption(profile, name,
          `${name}: ${limits.cpu_count} vCPUs, ${limits.memory_gib} GiB RAM${minimum}`);
      }
      profile.value = Object.hasOwn(inventory.profiles, previousProfile) ? previousProfile : "small";
      if (!element("retention").value)
        element("retention").value = inventory.profiles[profile.value].retention_days;
      const disk = element("disk");
      disk.replaceChildren();
      addOption(disk, "", "Select an empty dedicated data disk");
      for (const item of inventory.disks) {
        const blocked = item.blockers.length > 0;
        const identity = item.serial ? `, serial ${item.serial}` : "";
        const reason = blocked ? ` - ${item.blockers.join("; ")}` : "";
        addOption(disk, item.path,
          `${item.path}: ${(item.size_bytes / 1e9).toFixed(1)} GB${identity}${reason}`, blocked);
      }
      disk.value = "";
      const address = element("ingest-address");
      address.replaceChildren();
      addOption(address, "", "Select an assigned ingest IPv4 address");
      for (const ip of inventory.ingest_addresses)
        addOption(address, ip, ip);
      address.value = "";
      element("hardware").textContent =
        `${inventory.cpu_count} vCPUs; ${(inventory.memory_bytes / 2 ** 30).toFixed(1)} GiB usable RAM; ` +
        `${(inventory.os_free_bytes / 2 ** 30).toFixed(1)} GiB free on OS /var. ` +
        "Only whole, non-removable disks without partitions or filesystems are candidates. " +
        "Existing signatures are checked again during preview.";
      host = inventory;
      fields.disabled = false;
      listenerFields();
    } catch (problem) {
      element("hardware").textContent = "Hardware inventory unavailable";
      error.textContent = problem.message;
    } finally {
      scan.disabled = false;
    }
  }

  function showPlan(plan) {
    if (plan.schema_version !== 1 || plan.mode !== "preview-only" ||
        typeof plan.resource_checks_passed !== "boolean" ||
        !Array.isArray(plan.blockers) || !Array.isArray(plan.not_applied) ||
        typeof plan.provisioning?.available !== "boolean")
      throw new Error("Invalid setup preview response");
    const summary = element("summary");
    summary.replaceChildren();
    const config = plan.configuration;
    const rows = [
      ["Profile", config.profile], ["Dedicated data disk", config.data_disk],
      ["Disk serial (fresh inspection)", plan.selected_disk?.serial || "Not reported"],
      ["Disk kernel identity", plan.selected_disk ?
        `${plan.selected_disk.major_minor}, generation ${plan.selected_disk.diskseq}` : "Unavailable"],
      ["Search retention target", `${config.retention_days} days`],
      ["Minimum raw disk (rounded up; includes formatting overhead)", minimumRawDiskGb(plan.required_disk_bytes)],
      ["Plain TCP 514", config.tcp514 ? "Proposed; not enabled" : "Disabled"],
      ["Plain UDP 514", config.udp514 ? "Proposed, best effort; not enabled" : "Disabled"]
    ];
    if (config.tcp514 || config.udp514) {
      rows.push(["Ingest bind address", config.ingest_address],
        ["Accepted IPv4 senders", config.trusted_ingest_cidr === "0.0.0.0/0" ?
          "Any IPv4 sender (no sender allowlist)" : config.trusted_ingest_cidr]);
    }
    const labels = {
      search: "Search budget", future_archive: "Reserved for future optional archives",
      buffers: "Total buffer budget", headroom: "Unallocated data headroom"
    };
    for (const [pool, label] of Object.entries(labels))
      rows.push([label, `${plan.storage_budget_bytes[pool] / 1e9} GB`]);
    const guard = plan.guardrails_percent;
    rows.push(["Proposed guardrails",
      `Warning ${guard.warning}%; critical ${guard.critical}%; pause optional work ${guard.pause_optional}%; ` +
      `preservation ${guard.preservation}%; resume below ${guard.resume_below}%`]);
    for (const [label, value] of rows) {
      const term = document.createElement("dt");
      const description = document.createElement("dd");
      term.textContent = label;
      description.textContent = value;
      summary.append(term, description);
    }
    for (const [id, messages] of [["blockers", plan.blockers], ["not-applied", plan.not_applied]]) {
      const list = element(id);
      list.replaceChildren();
      for (const message of messages) {
        const item = document.createElement("li");
        item.textContent = message;
        list.append(item);
      }
    }
    element("result").textContent = plan.resource_checks_passed ?
      "Preliminary resource checks passed. This plan has not been applied." :
      "This plan is blocked by the following requirements.";
    planSection.hidden = false;
    reviewedPlan = plan;
    element("prepare-controls").hidden = !plan.provisioning.available;
    element("phrase").textContent = plan.provisioning.confirmation_phrase;
  }

  form.addEventListener("input", invalidate);
  form.addEventListener("change", () => { invalidate(); listenerFields(); });
  element("profile").addEventListener("change", () => {
    if (host)
      element("retention").value = host.profiles[element("profile").value].retention_days;
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    invalidate();
    if (!host) {
      error.textContent = "Refresh hardware before validating a setup plan.";
      return;
    }
    const tcp = element("tcp514").checked;
    const udp = element("udp514").checked;
    const config = {
      profile: element("profile").value, data_disk: element("disk").value,
      retention_days: Number(element("retention").value), tcp514: tcp, udp514: udp,
      ingest_address: tcp || udp ? element("ingest-address").value : "",
      trusted_ingest_cidr: tcp || udp ? "0.0.0.0/0" : ""
    };
    fields.disabled = true;
    scan.disabled = true;
    try {
      showPlan(await hostCommand("preview", config));
    } catch (problem) {
      error.textContent = problem.message;
    } finally {
      fields.disabled = false;
      scan.disabled = false;
      listenerFields();
    }
  });
  function showStorage(status) {
    if (typeof status.ready !== "boolean" || typeof status.phase !== "string")
      throw new Error("Invalid storage verification response");
    element("storage-status").textContent = status.ready ?
      "Dedicated search and buffer filesystems are mounted and hard quotas are verified. Check runtime status separately." :
      status.recovery_required ?
        `Storage recovery required at ${status.step}: ${status.error || status.phase}. Do not repeat preparation.` :
        "No dedicated storage has been prepared.";
  }
  element("storage-refresh").addEventListener("click", async () => {
    element("storage-refresh").disabled = true;
    error.textContent = "";
    element("storage-status").textContent = "Verifying dedicated storage...";
    try {
      showStorage(await hostCommand("storage-status"));
    } catch (problem) {
      element("storage-status").textContent = "Dedicated storage verification failed.";
      error.textContent = problem.message;
    } finally {
      element("storage-refresh").disabled = false;
    }
  });
  element("prepare").addEventListener("click", async () => {
    error.textContent = "";
    if (!reviewedPlan?.provisioning.available ||
        element("confirmation").value !== reviewedPlan.provisioning.confirmation_phrase) {
      error.textContent = "Type the exact disk-erasure confirmation from the reviewed plan.";
      return;
    }
    const request = {
      configuration: reviewedPlan.configuration,
      preview_id: reviewedPlan.provisioning.preview_id,
      confirmation: element("confirmation").value
    };
    element("prepare").disabled = true;
    element("confirmation").disabled = true;
    fields.disabled = true;
    scan.disabled = true;
    element("storage-refresh").disabled = true;
    element("storage-status").textContent = "Preparing dedicated storage. Do not disconnect or power off.";
    try {
      showStorage(await hostCommand("prepare-storage", request));
    } catch (problem) {
      element("storage-status").textContent = "Preparation did not complete. Check storage status and the recovery journal.";
      error.textContent = problem.message;
    } finally {
      reviewedPlan = null;
      planSection.hidden = true;
      element("confirmation").value = "";
      element("prepare").disabled = false;
      element("confirmation").disabled = false;
      fields.disabled = false;
      scan.disabled = false;
      element("storage-refresh").disabled = false;
      listenerFields();
    }
  });
  scan.addEventListener("click", loadInventory);
  loadInventory();
})();
