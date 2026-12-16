"use strict";

(() => {
  const element = id => document.getElementById(`interfaces-${id}`);

  async function refresh() {
    if (element("refresh").disabled) return;
    element("refresh").disabled = true;
    element("error").textContent = "";
    element("list").replaceChildren();
    element("status").textContent = "Reading network interfaces...";
    try {
      const process = cockpit.spawn(["/usr/libexec/atls-setup", "network-inventory"], { err: "message" });
      const response = await new Promise((resolve, reject) => {
        process.then(resolve, (problem, stderr) => reject(new Error(stderr || problem.message)));
      });
      const result = JSON.parse(response);
      if (!Array.isArray(result.interfaces))
        throw new Error("Invalid network interface inventory");
      for (const item of result.interfaces) {
        if (typeof item.name !== "string" || typeof item.up !== "boolean" ||
            !Array.isArray(item.addresses) || item.addresses.some(address =>
              typeof address.address !== "string" || ![4, 6].includes(address.family) ||
              typeof address.scope !== "string" || typeof address.ready !== "boolean"))
          throw new Error("Incomplete network interface inventory");
      }
      for (const item of result.interfaces) {
        const row = document.createElement("li");
        const addresses = item.addresses.map(address =>
          `IPv${address.family} ${address.address} (${address.scope}${address.ready ? "" : ", not ready"})`).join(", ");
        row.textContent = `${item.name}: ${item.up ? "up" : "down"}; ${addresses || "no IP addresses reported"}`;
        element("list").append(row);
      }
      element("status").textContent = result.interfaces.length ?
        "Reported interface addresses; configuration is not changed." : "No non-loopback interfaces reported.";
    } catch (problem) {
      element("list").replaceChildren();
      element("status").textContent = "Network interface inventory failed.";
      element("error").textContent = problem.message;
    } finally {
      element("refresh").disabled = false;
    }
  }
  element("refresh").addEventListener("click", refresh);
  function refreshPage() {
    if (window.location.hash === "#logging") return refresh();
  }
  window.addEventListener("hashchange", refreshPage);
  refreshPage();
})();
