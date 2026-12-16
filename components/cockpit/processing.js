"use strict";

(() => {
  const element = id => document.getElementById(`processing-${id}`);
  const inputs = [["tcp", "syslog_tcp"], ["udp", "syslog_udp"], ["tls", "syslog_tls"]];
  let revision = "";
  let listenerRows = [];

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

  function showStatus(result) {
    if (typeof result.configuration_available !== "boolean" || typeof result.phase !== "string")
      throw new Error("Invalid search processing status");
    element("fields").disabled = true;
    if (!result.configuration_available) {
      revision = "";
      listenerRows = [];
      element("listener-settings").replaceChildren();
      element("status").textContent = result.error ?
        `Search processing is unavailable: ${result.error}` :
        "Activate logging and configure a listener before changing search processing.";
      return;
    }
    const settings = result.settings;
    if (!settings?.inputs || !settings.listeners || !Array.isArray(result.additional_listeners) ||
        typeof result.revision !== "string" || inputs.some(([, name]) => {
      const input = settings.inputs[name];
      return !input || typeof input.label !== "string" || typeof input.cisco !== "boolean" ||
        typeof input.vrl !== "string";
    }))
      throw new Error("Incomplete search processing status");
    const names = new Set();
    for (const listener of result.additional_listeners) {
      if (typeof listener.name !== "string" || !["tcp", "udp", "tls"].includes(listener.protocol) ||
          names.has(listener.name))
        throw new Error("Invalid additional listener processing status");
      names.add(listener.name);
    }
    for (const [name, input] of Object.entries(settings.listeners)) {
      if (!names.has(name) || !input || typeof input.label !== "string" ||
          typeof input.cisco !== "boolean" || typeof input.vrl !== "string")
        throw new Error("Invalid additional listener processing settings");
    }
    for (const [id, name] of inputs) {
      element(`${id}-label`).value = settings.inputs[name].label;
      element(`${id}-cisco`).checked = settings.inputs[name].cisco;
      element(`${id}-vrl`).value = settings.inputs[name].vrl;
    }
    revision = result.revision;
    listenerRows = [];
    element("listener-settings").replaceChildren();
    for (const listener of result.additional_listeners) {
      const selected = settings.listeners[listener.name];
      const values = selected || settings.inputs[`syslog_${listener.protocol}`];
      const group = document.createElement("fieldset");
      const title = document.createElement("legend");
      title.textContent = `${listener.name} (${listener.protocol.toUpperCase()})`;
      const toggleLabel = document.createElement("label");
      const enabled = document.createElement("input");
      enabled.type = "checkbox";
      enabled.checked = Boolean(selected);
      toggleLabel.append(enabled, document.createTextNode(" Use independent settings"));
      const labelLabel = document.createElement("label");
      labelLabel.textContent = "Source label (optional)";
      const label = document.createElement("input");
      label.type = "text";
      label.maxLength = 128;
      label.value = values.label;
      labelLabel.append(label);
      const ciscoLabel = document.createElement("label");
      const cisco = document.createElement("input");
      cisco.type = "checkbox";
      cisco.checked = values.cisco;
      ciscoLabel.append(cisco, document.createTextNode(" Extract standard Cisco syslog fields"));
      const vrlLabel = document.createElement("label");
      vrlLabel.textContent = "Custom VRL (optional; maximum 16 KiB)";
      const vrl = document.createElement("textarea");
      vrl.rows = 5;
      vrl.cols = 70;
      vrl.spellcheck = false;
      vrl.value = values.vrl;
      vrlLabel.append(vrl);
      group.append(title, toggleLabel, labelLabel, ciscoLabel, vrlLabel);
      element("listener-settings").append(group);
      listenerRows.push({ name: listener.name, enabled, label, cisco, vrl });
    }
    element("fields").disabled = false;
    element("status").textContent = "Search processing is ready. Archive events are not transformed.";
  }

  async function refresh() {
    if (element("refresh").disabled) return;
    element("refresh").disabled = true;
    element("fields").disabled = true;
    element("error").textContent = "";
    try {
      showStatus(await hostCommand("search-processing-status"));
    } catch (problem) {
      revision = "";
      listenerRows = [];
      element("listener-settings").replaceChildren();
      element("status").textContent = "Search processing verification failed.";
      element("error").textContent = problem.message;
    } finally {
      element("refresh").disabled = false;
    }
  }

  element("refresh").addEventListener("click", refresh);
  element("form").addEventListener("submit", async event => {
    event.preventDefault();
    element("error").textContent = "";
    if (element("confirmation").value !== "CONFIGURE SEARCH PROCESSING") {
      element("error").textContent = "Type CONFIGURE SEARCH PROCESSING exactly to confirm.";
      return;
    }
    const settings = { inputs: Object.fromEntries(inputs.map(([id, name]) => [name, {
      label: element(`${id}-label`).value, cisco: element(`${id}-cisco`).checked,
      vrl: element(`${id}-vrl`).value
    }])), listeners: Object.fromEntries(listenerRows.filter(row => row.enabled.checked).map(row => [row.name, {
      label: row.label.value, cisco: row.cisco.checked, vrl: row.vrl.value
    }])) };
    element("fields").disabled = true;
    element("refresh").disabled = true;
    element("status").textContent = "Validating and configuring search processing...";
    try {
      showStatus(await hostCommand("configure-search-processing",
        { confirmation: "CONFIGURE SEARCH PROCESSING", revision, settings }));
    } catch (problem) {
      revision = "";
      listenerRows = [];
      element("status").textContent = "Search processing was not configured. Check runtime status before recovery.";
      element("error").textContent = problem.message;
    } finally {
      element("confirmation").value = "";
      element("refresh").disabled = false;
    }
  });
  function refreshPage() {
    if (window.location.hash === "#logging") return refresh();
  }
  window.addEventListener("hashchange", refreshPage);
  refreshPage();
})();
