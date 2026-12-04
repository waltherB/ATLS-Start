"use strict";

(() => {
  const element = id => document.getElementById(`forensics-${id}`);
  const fields = element("fields");
  const refresh = element("refresh");
  const status = element("status");
  const error = element("error");

  function showStatus(result) {
    if (typeof result.prepared !== "boolean" || result.delivery_enabled !== false ||
        (result.prepared && (typeof result.endpoint !== "string" || typeof result.region !== "string" ||
          typeof result.bucket !== "string" || result.retention_days !== 30 ||
          result.retention_mode !== "COMPLIANCE" || !Number.isInteger(result.verified_at))))
      throw new Error("Invalid forensic destination status");
    status.textContent = result.prepared ?
      `Connection saved for ${result.bucket} at ${result.endpoint} (${result.region}); ` +
        `last verified ${new Date(result.verified_at * 1000).toISOString()}. ` +
        "No forensic delivery is enabled." :
      "No forensic destination is prepared. No forensic delivery is enabled.";
    fields.disabled = false;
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

  refresh.addEventListener("click", async () => {
    refresh.disabled = true;
    fields.disabled = true;
    error.textContent = "";
    status.textContent = "Reading saved forensic destination...";
    try {
      showStatus(await hostCommand("forensic-status"));
    } catch (problem) {
      status.textContent = "Forensic destination status is unavailable.";
      error.textContent = problem.message;
    } finally {
      refresh.disabled = false;
    }
  });

  element("form").addEventListener("submit", async event => {
    event.preventDefault();
    error.textContent = "";
    fields.disabled = true;
    refresh.disabled = true;
    status.textContent = "Verifying the bucket without changing it...";
    const request = {
      endpoint: element("endpoint").value, region: element("region").value,
      bucket: element("bucket").value, access_key_id: element("access-key").value,
      secret_access_key: element("secret-key").value, ca_pem: element("ca").value
    };
    try {
      showStatus(await hostCommand("prepare-forensic", request));
    } catch (problem) {
      status.textContent = "Verification or save failed; check destination status before retrying.";
      error.textContent = problem.message;
    } finally {
      element("access-key").value = "";
      element("secret-key").value = "";
      refresh.disabled = false;
    }
  });
})();
