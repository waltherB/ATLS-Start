"use strict";

(() => {
  const status = document.getElementById("health-status");
  const active = document.getElementById("health-alerts");
  const history = document.getElementById("health-history");
  const refresh = document.getElementById("health-refresh");
  let running = false;

  function renderIncident(item, recovered) {
    if (typeof item.title !== "string" || typeof item.detail !== "string" ||
        typeof item.action !== "string" || !["warning", "critical"].includes(item.severity))
      throw new Error("Invalid health incident");
    const line = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = `${recovered ? "Recovered" : item.severity.toUpperCase()}: ${item.title}`;
    const detail = document.createElement("p");
    detail.textContent = item.detail;
    const time = document.createElement("p");
    const timestamp = recovered ? item.recovered_at : item.first_seen;
    if (!Number.isInteger(timestamp))
      throw new Error("Invalid incident timestamp");
    time.textContent = `${recovered ? "Recovered" : "First seen"}: ${new Date(timestamp * 1000).toLocaleString()}`;
    const action = document.createElement("p");
    action.textContent = `Action: ${item.action}`;
    line.append(title, detail, time, action);
    return line;
  }

  async function update() {
    if (running) return;
    running = true;
    refresh.disabled = true;
    try {
      const output = await new Promise((resolve, reject) => {
        cockpit.spawn(["/usr/libexec/atls-health", "status"], { superuser: "require", err: "message" })
          .then(resolve, (problem, stderr) => reject(new Error(stderr || problem.message)));
      });
      const result = JSON.parse(output);
      if (typeof result.available !== "boolean")
        throw new Error("Invalid collector status");
      const incidents = result.incidents || [];
      if (!Array.isArray(incidents))
        throw new Error("Invalid incident list");
      const activeItems = incidents.filter(item => item.recovered_at === null).map(item => renderIncident(item, false));
      const historyItems = incidents.filter(item => item.recovered_at !== null).map(item => renderIncident(item, true));
      active.replaceChildren(...activeItems);
      history.replaceChildren(...historyItems);
      if (!result.available) {
        status.textContent = `Monitoring unavailable: ${result.reason || "No current report."}`;
      } else {
        if (!Number.isInteger(result.checked_at))
          throw new Error("Invalid collector timestamp");
        const checked = new Date(result.checked_at * 1000).toLocaleString();
        status.textContent = `${activeItems.length} active alert(s). Last checked: ${checked}. ` +
          (result.phase === "unconfigured" ? "Logging is not yet configured." :
            result.phase === "activating" ? "Logging activation is in progress." : "");
      }
    } catch (problem) {
      status.textContent = `Monitoring unavailable: ${problem.message}`;
    } finally {
      refresh.disabled = false;
      running = false;
    }
  }

  refresh.addEventListener("click", update);
  update();
  window.setInterval(update, 30000);
})();
