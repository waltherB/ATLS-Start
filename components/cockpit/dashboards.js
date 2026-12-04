"use strict";

(() => {
  const element = id => document.getElementById(`dashboards-${id}`);
  const certificateElement = id => document.getElementById(`certificates-${id}`);
  const fields = element("fields");
  const refresh = element("refresh");
  const status = element("status");
  const error = element("error");
  const link = element("link");
  const hostname = element("hostname");
  let plan = null;
  let certificateState = null;

  function showStatus(result) {
    if (typeof result.enabled !== "boolean" || typeof result.phase !== "string")
      throw new Error("Invalid Dashboards status");
    link.hidden = true;
    fields.disabled = true;
    plan = null;
    if (result.recovery_required) {
      status.textContent = `Dashboards recovery required: ${result.error || result.phase}. Do not repeat installation.`;
    } else if (result.enabled) {
      if (typeof result.address !== "string" || !/^[0-9.]+$/.test(result.address) ||
          typeof result.trusted_cidr !== "string" || typeof result.fingerprint !== "string" ||
          typeof result.service !== "string" || typeof result.public_access !== "boolean")
        throw new Error("Invalid installed Dashboards status");
      if (result.public_access) {
        if (typeof result.public_hostname !== "string")
          throw new Error("Invalid public Dashboards hostname");
        status.textContent = `Public HTTPS: ${result.public_hostname}:5601; certificate ${result.fingerprint}. ` +
          `Service state is ${result.service}; this is not an end-to-end health check.`;
        link.href = `https://${result.public_hostname}:5601/`;
      } else {
        status.textContent = `Legacy management-network-only Dashboards at ${result.address}:5601. ` +
          `Certificate ${result.fingerprint}. This installation has not been opened publicly.`;
        link.href = `https://${result.address}:5601/`;
      }
      link.hidden = false;
    } else if (result.installation_available) {
      if (typeof result.address !== "string" || !/^[0-9.]+$/.test(result.address) ||
          typeof result.trusted_cidr !== "string")
        throw new Error("Invalid Dashboards installation plan");
      status.textContent = `Install a public HTTPS endpoint on ${result.address}:5601. ` +
        `Enter a public hostname and verify its DNS/routing before exposing it.`;
      plan = { address: result.address, trusted_cidr: result.trusted_cidr };
      fields.disabled = false;
    } else {
      status.textContent = "Activate logging and start OpenSearch before installing Dashboards.";
    }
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

  function updateRenewButton() {
    const service = certificateElement("service").value;
    const certificate = certificateState?.[service];
    certificateElement("renew").disabled =
      !certificate?.replaceable || certificate.source !== "generated";
  }

  function showCertificateStatus(result) {
    if (!result || typeof result.cockpit !== "object" || typeof result.dashboards !== "object")
      throw new Error("Invalid certificate status");
    certificateState = result;
    const lines = [];
    for (const service of ["cockpit", "dashboards"]) {
      const certificate = result[service];
      if (typeof certificate.configured !== "boolean" || typeof certificate.replaceable !== "boolean" ||
          typeof certificate.source !== "string")
        throw new Error(`Invalid ${service} certificate status`);
      if (certificate.configured) {
        if (typeof certificate.fingerprint !== "string" || typeof certificate.expires_at !== "string" ||
            typeof certificate.days_remaining !== "number")
          throw new Error(`Incomplete ${service} certificate status`);
        lines.push(`${service}: ${certificate.source}, expires ${certificate.expires_at} ` +
          `(${certificate.days_remaining} days remaining), ${certificate.fingerprint}`);
      } else {
        lines.push(`${service}: not configured`);
      }
    }
    certificateElement("status").textContent = lines.join(". ");
    certificateElement("fields").disabled =
      !result.cockpit.replaceable && !result.dashboards.replaceable;
    certificateElement("service").querySelector('option[value="cockpit"]').disabled =
      !result.cockpit.replaceable;
    certificateElement("service").querySelector('option[value="dashboards"]').disabled =
      !result.dashboards.replaceable;
    updateRenewButton();
  }

  refresh.addEventListener("click", async () => {
    refresh.disabled = true;
    error.textContent = "";
    try {
      showStatus(await hostCommand("dashboards-status"));
    } catch (problem) {
      plan = null;
      fields.disabled = true;
      link.hidden = true;
      status.textContent = "Dashboards status verification failed.";
      error.textContent = problem.message;
    } finally {
      refresh.disabled = false;
    }
  });

  element("form").addEventListener("submit", async event => {
    event.preventDefault();
    error.textContent = "";
    if (element("confirmation").value !== "INSTALL PUBLIC DASHBOARDS" || !plan) {
      error.textContent = "Type INSTALL PUBLIC DASHBOARDS exactly to confirm.";
      return;
    }
    fields.disabled = true;
    refresh.disabled = true;
    status.textContent = "Installing public Dashboards. This can take several minutes...";
    try {
      showStatus(await hostCommand("install-dashboards", {
        confirmation: "INSTALL PUBLIC DASHBOARDS",
        ...plan,
        public_hostname: hostname.value
      }));
    } catch (problem) {
      plan = null;
      status.textContent = "Installation did not complete. Check Dashboards status before recovery.";
      error.textContent = problem.message;
    } finally {
      element("confirmation").value = "";
      refresh.disabled = false;
    }
  });

  const certificatesRefresh = certificateElement("refresh");
  const certificatesError = certificateElement("error");
  certificatesRefresh.addEventListener("click", async () => {
    certificatesRefresh.disabled = true;
    certificatesError.textContent = "";
    try {
      showCertificateStatus(await hostCommand("certificates-status"));
    } catch (problem) {
      certificateState = null;
      certificateElement("fields").disabled = true;
      certificatesError.textContent = problem.message;
    } finally {
      certificatesRefresh.disabled = false;
    }
  });

  certificateElement("service").addEventListener("change", updateRenewButton);
  certificateElement("form").addEventListener("submit", async event => {
    event.preventDefault();
    certificatesError.textContent = "";
    const certificateFile = certificateElement("certificate").files[0];
    const keyFile = certificateElement("key").files[0];
    if (!certificateFile || !keyFile) {
      certificatesError.textContent = "Select both a certificate and a private key.";
      return;
    }
    const certificateFields = certificateElement("fields");
    certificateFields.disabled = true;
    try {
      const [certificate, privateKey] = await Promise.all([certificateFile.text(), keyFile.text()]);
      showCertificateStatus(await hostCommand("replace-certificate", {
        service: certificateElement("service").value, certificate, private_key: privateKey
      }));
      certificateElement("certificate").value = "";
      certificateElement("key").value = "";
    } catch (problem) {
      certificatesError.textContent = problem.message;
    } finally {
      certificateFields.disabled = false;
      updateRenewButton();
    }
  });

  certificateElement("renew").addEventListener("click", async () => {
    const service = certificateElement("service").value;
    certificatesError.textContent = "";
    certificateElement("fields").disabled = true;
    try {
      showCertificateStatus(await hostCommand("renew-certificate", { service }));
    } catch (problem) {
      certificatesError.textContent = problem.message;
    } finally {
      certificateElement("fields").disabled = false;
      updateRenewButton();
    }
  });
})();
