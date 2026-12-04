"use strict";

(() => {
  const element = id => document.getElementById(`search-${id}`);
  const fields = element("fields");
  const error = element("error");
  const status = element("status");
  const refresh = element("refresh");

  function showStatus(result) {
    if (typeof result.prepared !== "boolean" || typeof result.phase !== "string" ||
        (result.prepared && typeof result.ca_fingerprint_sha256 !== "string"))
      throw new Error("Invalid search configuration status");
    if (result.prepared) {
      status.textContent = `Search credentials and certificates prepared. CA: ${result.ca_fingerprint_sha256}. ` +
        (result.retention_prepared ? `Rollover and ${result.retention_days}-day retention policy staged. ` :
          "Retention policy is not prepared. ") +
        "Check the separate runtime section for activation and service status. Certificate rotation remains unavailable.";
      fields.disabled = true;
    } else {
      status.textContent = result.recovery_required ?
        `Search setup recovery required: ${result.error || result.phase}. Do not repeat preparation.` :
        "Search configuration has not been prepared.";
      fields.disabled = !!result.recovery_required;
    }
  }

  async function hostCommand(action, payload) {
    const process = cockpit.spawn(["/usr/libexec/atls-setup", action],
      { superuser: "require", err: "message" });
    // Cockpit deferred callbacks do not convert thrown errors into rejections.
    const response = new Promise((resolve, reject) => {
      process.then(resolve, (problem, stderr) => reject(new Error(stderr || problem.message)));
    }).then(data => JSON.parse(data));
    if (payload !== undefined)
      process.input(JSON.stringify(payload));
    return response;
  }

  refresh.addEventListener("click", async () => {
    refresh.disabled = true;
    error.textContent = "";
    status.textContent = "Verifying prepared search configuration...";
    try {
      showStatus(await hostCommand("search-status"));
    } catch (problem) {
      status.textContent = "Search configuration verification failed.";
      error.textContent = problem.message;
      fields.disabled = true;
    } finally {
      refresh.disabled = false;
    }
  });

  element("form").addEventListener("submit", async event => {
    event.preventDefault();
    error.textContent = "";
    const administrator = element("administrator");
    const analyst = element("analyst");
    if (!element("confirm").checked ||
        administrator.value !== element("administrator-repeat").value ||
        analyst.value !== element("analyst-repeat").value) {
      error.textContent = "Confirm both passwords and acknowledge the setup operation.";
      return;
    }
    const request = { administrator_password: administrator.value, analyst_password: analyst.value };
    fields.disabled = true;
    refresh.disabled = true;
    status.textContent = "Generating private search certificates and password hashes...";
    try {
      showStatus(await hostCommand("prepare-search", request));
    } catch (problem) {
      status.textContent = "Search preparation did not complete. Check search status before trying again.";
      error.textContent = problem.message;
    } finally {
      for (const id of ["administrator", "administrator-repeat", "analyst", "analyst-repeat"])
        element(id).value = "";
      element("confirm").checked = false;
      refresh.disabled = false;
    }
  });
})();
