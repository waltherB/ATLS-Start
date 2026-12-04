"use strict";

const services = [
  ["Vector", "atls-vector.service"],
  ["OpenSearch", "atls-opensearch.service"],
  ["OpenSearch Dashboards", "atls-dashboards.service"],
  ["Local archive", "atls-archive.service"],
  ["Keycloak", "atls-keycloak.service"],
  ["Forensic delivery", "atls-forensics.service"]
];

function serviceState(output) {
  const properties = Object.fromEntries(output.trim().split("\n").map(line => {
    const split = line.indexOf("=");
    return split < 0 ? [line, ""] : [line.slice(0, split), line.slice(split + 1)];
  }));
  if (properties.LoadState === "not-found")
    return "Not installed";
  if (properties.LoadState !== "loaded" || !properties.ActiveState)
    throw new Error("Incomplete systemd status");
  return `Systemd: ${properties.ActiveState}`;
}

async function refresh() {
  const button = document.getElementById("refresh");
  const error = document.getElementById("refresh-error");
  button.disabled = true;
  error.textContent = "";
  try {
    await Promise.all(services.map(async ([name, unit], index) => {
      const cell = document.getElementById(`status-${index}`);
      cell.textContent = "Checking";
      cell.title = "";
      try {
        const output = await cockpit.spawn(
          ["systemctl", "show", "--no-pager", "--property=LoadState", "--property=ActiveState", unit],
          { err: "message" }
        );
        cell.textContent = serviceState(output);
      } catch (problem) {
        cell.textContent = "Status unavailable";
        cell.title = `${name}: ${problem.message}`;
        error.textContent = "Some service statuses could not be read.";
      }
    }));
  } finally {
    button.disabled = false;
  }
}

const table = document.getElementById("services");
services.forEach(([name], index) => {
  const row = document.createElement("tr");
  const label = document.createElement("th");
  const status = document.createElement("td");
  label.scope = "row";
  label.textContent = name;
  status.id = `status-${index}`;
  status.textContent = "Checking";
  row.append(label, status);
  table.append(row);
});
document.getElementById("refresh").addEventListener("click", refresh);
refresh();
