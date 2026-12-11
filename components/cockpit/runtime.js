"use strict";

(() => {
  const element = id => document.getElementById(`runtime-${id}`);
  const fields = element("fields");
  const status = element("status");
  const error = element("error");
  const refresh = element("refresh");
  element("form").hidden = true;

  function plan(config) {
    if (!config)
      return "";
    const listeners = [];
    if (config.tcp514) listeners.push("TCP 514");
    if (config.udp514) listeners.push("UDP 514 (best effort)");
    return listeners.length ?
      `Saved plaintext plan: ${listeners.join(", ")} on ${config.ingest_address}; senders: ` +
        (config.trusted_ingest_cidr === "0.0.0.0/0" ? "any IPv4 sender. " : `${config.trusted_ingest_cidr}. `) :
      "No plaintext TCP/UDP 514 listeners selected. Check or configure TLS 6514 below. ";
  }

  function showStatus(result) {
    if (typeof result.enabled !== "boolean" || typeof result.phase !== "string")
      throw new Error("Invalid runtime status");
    fields.disabled = result.enabled || result.phase !== "unconfigured" || !result.activation_available;
    element("form").hidden = fields.disabled;
    if (result.recovery_required) {
      status.textContent = `Runtime recovery required: ${result.error || result.phase}. Do not repeat activation.`;
    } else if (result.enabled) {
      const usage = Object.entries(result.usage_percent).map(([name, value]) => `${name}: ${value.toFixed(1)}%`).join(", ");
      status.textContent = "Logging is already activated; do not activate it again. Startup after reboot is automatic. " +
        plan(result.configuration) + `Search: ${result.services.opensearch}; Vector: ${result.services.vector}. ` +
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

  async function refreshRuntime() {
    if (refresh.disabled) return;
    refresh.disabled = true;
    fields.disabled = true;
    element("form").hidden = true;
    error.textContent = "";
    status.textContent = "Checking logging activation and disk guardrails...";
    try {
      showStatus(await hostCommand("runtime-status"));
    } catch (problem) {
      fields.disabled = true;
      status.textContent = "Runtime verification failed.";
      error.textContent = problem.message;
    } finally {
      refresh.disabled = false;
    }
  }
  refresh.addEventListener("click", refreshRuntime);

  element("form").addEventListener("submit", async event => {
    event.preventDefault();
    error.textContent = "";
    if (element("confirmation").value !== "ACTIVATE LOGGING") {
      error.textContent = "Type ACTIVATE LOGGING exactly to confirm.";
      return;
    }
    fields.disabled = true;
    element("form").hidden = true;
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

  const tls = id => document.getElementById(`tls-${id}`);

  function showTlsStatus(result) {
    if (typeof result.enabled !== "boolean" || typeof result.phase !== "string")
      throw new Error("Invalid TLS syslog status");
    tls("fields").disabled = !result.configuration_available;
    if (result.recovery_required) {
      tls("status").textContent = `TLS syslog recovery required: ${result.error || result.phase}. Inspect before retrying.`;
    } else if (result.enabled) {
      if (typeof result.address !== "string" || typeof result.trusted_cidr !== "string" ||
          typeof result.server?.expires_at !== "string" || typeof result.server?.fingerprint !== "string" ||
          typeof result.client_ca?.expires_at !== "string")
        throw new Error("Incomplete TLS syslog status");
      tls("address").value = result.address;
      tls("network").value = result.trusted_cidr;
      tls("status").textContent = `Mutual TLS on ${result.address}:6514; senders ${result.trusted_cidr}. ` +
        `Server expires ${result.server.expires_at}; client CA expires ${result.client_ca.expires_at}. ` +
        `${result.server.fingerprint}. Imported certificates require manual replacement.`;
    } else {
      tls("status").textContent = result.configuration_available ?
        "TLS syslog is not configured. Import certificates to enable TCP 6514." :
        "Activate logging before configuring TLS syslog.";
    }
  }

  async function refreshTls() {
    if (tls("refresh").disabled) return;
    tls("refresh").disabled = true;
    tls("error").textContent = "";
    tls("fields").disabled = true;
    try {
      showTlsStatus(await hostCommand("syslog-tls-status"));
    } catch (problem) {
      tls("status").textContent = "TLS syslog verification failed.";
      tls("error").textContent = problem.message;
    } finally {
      tls("refresh").disabled = false;
    }
  }
  tls("refresh").addEventListener("click", refreshTls);

  tls("form").addEventListener("submit", async event => {
    event.preventDefault();
    tls("error").textContent = "";
    if (tls("confirmation").value !== "CONFIGURE TLS SYSLOG") {
      tls("error").textContent = "Type CONFIGURE TLS SYSLOG exactly to confirm.";
      return;
    }
    tls("fields").disabled = true;
    tls("refresh").disabled = true;
    try {
      const material = {};
      for (const [field, id] of [["certificate", "certificate"], ["key", "key"], ["client_ca", "ca"]]) {
        const files = tls(id).files;
        if (files.length !== 1 || files[0].size === 0 || files[0].size > 1024 * 1024)
          throw new Error("Select each PEM file, no larger than 1 MiB.");
        material[field] = await files[0].text();
      }
      showTlsStatus(await hostCommand("configure-syslog-tls", {
        confirmation: "CONFIGURE TLS SYSLOG",
        address: tls("address").value.trim(),
        trusted_cidr: tls("network").value.trim(),
        ...material
      }));
    } catch (problem) {
      tls("status").textContent = "TLS change did not complete. Check TLS status before recovery.";
      tls("error").textContent = problem.message;
    } finally {
      for (const id of ["certificate", "key", "ca", "confirmation"])
        tls(id).value = "";
      tls("refresh").disabled = false;
    }
  });

  async function refreshPage() {
    if (window.location.hash === "#logging")
      await Promise.all([refreshRuntime(), refreshTls()]);
  }
  window.addEventListener("hashchange", refreshPage);
  refreshPage();
})();
