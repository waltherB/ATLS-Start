"use strict";

(() => {
  const element = id => document.getElementById(`runtime-${id}`);
  const fields = element("fields");
  const status = element("status");
  const error = element("error");
  const refresh = element("refresh");

  function plan(config) {
    if (!config)
      return "";
    const listeners = [];
    if (config.tcp514) listeners.push("TCP 514");
    if (config.udp514) listeners.push("UDP 514 (best effort)");
    return listeners.length ?
      `Saved plan: ${listeners.join(", ")} on ${config.ingest_address}; senders: ` +
        (config.trusted_ingest_cidr === "0.0.0.0/0" ? "any IPv4 sender. " : `${config.trusted_ingest_cidr}. `) :
      "Saved plan: all ingest listeners disabled. ";
  }

  function showStatus(result) {
    if (typeof result.enabled !== "boolean" || typeof result.phase !== "string")
      throw new Error("Invalid runtime status");
    fields.disabled = result.enabled || result.phase !== "unconfigured" || !result.activation_available;
    if (result.recovery_required) {
      status.textContent = `Runtime recovery required: ${result.error || result.phase}. Do not repeat activation.`;
    } else if (result.enabled) {
      const usage = Object.entries(result.usage_percent).map(([name, value]) => `${name}: ${value.toFixed(1)}%`).join(", ");
      status.textContent = plan(result.configuration) + `Search: ${result.services.opensearch}; Vector: ${result.services.vector}. ` +
        `Disk guardrail: ${result.guardrail_level}. ${usage}. ` +
        (result.ingest_paused ? "PRESERVATION: ingest stopped; senders must retry. UDP may be lost." :
          "Active service state is not an end-to-end health check.");
    } else {
      status.textContent = plan(result.configuration) +
        "Logging has not been activated. Prepare storage and secure search first, then confirm the saved plan.";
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
    try {
      showStatus(await hostCommand("runtime-status"));
    } catch (problem) {
      fields.disabled = true;
      status.textContent = "Runtime verification failed.";
      error.textContent = problem.message;
    } finally {
      refresh.disabled = false;
    }
  });

  element("form").addEventListener("submit", async event => {
    event.preventDefault();
    error.textContent = "";
    if (element("confirmation").value !== "ACTIVATE LOGGING") {
      error.textContent = "Type ACTIVATE LOGGING exactly to confirm.";
      return;
    }
    fields.disabled = true;
    refresh.disabled = true;
    status.textContent = "Loading offline images and activating logging. This can take several minutes...";
    try {
      showStatus(await hostCommand("activate-runtime", { confirmation: "ACTIVATE LOGGING" }));
    } catch (problem) {
      status.textContent = "Activation did not complete. Check runtime status before any recovery.";
      error.textContent = problem.message;
    } finally {
      element("confirmation").value = "";
      refresh.disabled = false;
    }
  });
})();
