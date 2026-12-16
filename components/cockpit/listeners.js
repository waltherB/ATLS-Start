"use strict";

(() => {
  const element = id => document.getElementById(`listeners-${id}`);
  let saved = [];
  let revision = "";

  function hostCommand(action, payload) {
    const process = cockpit.spawn(["/usr/libexec/atls-setup", action],
      { superuser: "require", err: "message" });
    const response = new Promise((resolve, reject) => {
      process.then(resolve, (problem, stderr) => reject(new Error(stderr || problem.message)));
    }).then(data => JSON.parse(data));
    if (payload !== undefined) process.input(JSON.stringify(payload));
    return response;
  }

  function option(select, value, text) {
    const item = document.createElement("option");
    item.value = value;
    item.textContent = text;
    select.append(item);
  }

  function showStatus(result) {
    element("fields").disabled = true;
    if (typeof result.configuration_available !== "boolean" || typeof result.phase !== "string" ||
        !Array.isArray(result.interfaces) || !Array.isArray(result.listeners) || !Array.isArray(result.bindings))
      throw new Error("Invalid additional listener status");
    for (const item of result.listeners) {
      if (typeof item.name !== "string" || typeof item.interface !== "string" ||
          ![4, 6].includes(item.family) || !["tcp", "udp", "tls"].includes(item.protocol) ||
          !Number.isInteger(item.port) || typeof item.trusted_cidr !== "string")
        throw new Error("Invalid additional listener configuration");
    }
    if (result.interfaces.some(item => typeof item.name !== "string") ||
        result.bindings.some(item => typeof item.name !== "string" || typeof item.address !== "string"))
      throw new Error("Incomplete additional listener status");
    if (result.configuration_available && typeof result.revision !== "string")
      throw new Error("Missing additional listener revision");
    saved = result.listeners;
    revision = result.revision || "";
    element("list").replaceChildren();
    element("interface").replaceChildren();
    element("remove-name").replaceChildren();
    option(element("interface"), "", "Select an interface");
    option(element("remove-name"), "", "Select a listener");
    for (const item of result.interfaces)
      option(element("interface"), item.name, item.name);
    for (const item of saved) {
      const addresses = result.bindings.filter(binding => binding.name === item.name).map(binding => binding.address);
      const row = document.createElement("li");
      row.textContent = `${item.name}: ${item.interface}, IPv${item.family}, ${item.protocol.toUpperCase()} ${item.port}, ` +
        `senders ${item.trusted_cidr}; ${addresses.length ? addresses.join(", ") : "waiting for a ready address"}`;
      element("list").append(row);
      option(element("remove-name"), item.name, item.name);
    }
    element("fields").disabled = !result.configuration_available;
    element("status").textContent = result.configuration_available ?
      "Additional listeners are checked against interface addresses approximately every minute." :
      result.error ? `Additional listeners are unavailable: ${result.error}` :
        "Activate logging with an initial plaintext or TLS listener before adding listeners.";
  }

  async function refresh() {
    if (element("refresh").disabled) return;
    element("refresh").disabled = true;
    element("fields").disabled = true;
    element("error").textContent = "";
    try {
      showStatus(await hostCommand("additional-listeners-status"));
    } catch (problem) {
      saved = [];
      revision = "";
      element("list").replaceChildren();
      element("status").textContent = "Additional listener verification failed.";
      element("error").textContent = problem.message;
    } finally {
      element("refresh").disabled = false;
    }
  }

  async function configure(listeners) {
    element("error").textContent = "";
    if (element("confirmation").value !== "CONFIGURE LISTENERS") {
      element("error").textContent = "Type CONFIGURE LISTENERS exactly to confirm.";
      return;
    }
    element("fields").disabled = true;
    element("refresh").disabled = true;
    element("status").textContent = "Validating and configuring listeners...";
    try {
      showStatus(await hostCommand("configure-additional-listeners",
        { confirmation: "CONFIGURE LISTENERS", revision, listeners }));
    } catch (problem) {
      saved = [];
      revision = "";
      element("status").textContent = "Listener change did not complete. Check runtime status before recovery.";
      element("error").textContent = problem.message;
    } finally {
      element("confirmation").value = "";
      element("refresh").disabled = false;
    }
  }

  element("refresh").addEventListener("click", refresh);
  element("form").addEventListener("submit", event => {
    event.preventDefault();
    return configure([...saved, {
      name: element("name").value.trim(), interface: element("interface").value,
      family: Number(element("family").value), protocol: element("protocol").value,
      port: Number(element("port").value), trusted_cidr: element("cidr").value.trim()
    }]);
  });
  element("remove").addEventListener("click", () => {
    const name = element("remove-name").value;
    if (!name || !saved.some(item => item.name === name)) {
      element("error").textContent = "Select a listener to remove.";
      return;
    }
    return configure(saved.filter(item => item.name !== name));
  });
  function refreshPage() {
    if (window.location.hash === "#logging") return refresh();
  }
  window.addEventListener("hashchange", refreshPage);
  refreshPage();
})();
