"use strict";

(() => {
  const element = id => document.getElementById(`ifconfig-${id}`);
  let inspected = null;
  let phase = "";

  function command(program, action, payload, privileged = true) {
    const process = cockpit.spawn([program, action], { superuser: privileged ? "require" : undefined, err: "message" });
    const response = new Promise((resolve, reject) => {
      process.then(resolve, (problem, stderr) => reject(new Error(stderr || problem.message)));
    }).then(data => JSON.parse(data));
    if (payload !== undefined) process.input(JSON.stringify(payload));
    return response;
  }

  function showState(result) {
    if (!result || !["idle", "pending", "committing", "ended"].includes(result.phase))
      throw new Error("Invalid interface change status");
    if (result.phase !== "idle" &&
        (typeof result.interface !== "string" || !result.settings ||
         typeof result.settings["ipv4.method"] !== "string" || typeof result.settings["ipv4.addresses"] !== "string" ||
         typeof result.settings["ipv6.method"] !== "string" || typeof result.settings["ipv6.addresses"] !== "string"))
      throw new Error("Incomplete interface change status");
    phase = result.phase;
    inspected = null;
    element("fields").disabled = true;
    element("select-fields").disabled = phase !== "idle";
    element("pending").disabled = phase === "idle";
    element("confirm").disabled = phase !== "pending";
    element("cancel").disabled = !["pending", "committing"].includes(phase);
    element("acknowledge").disabled = phase !== "ended";
    if (phase === "idle") {
      element("status").textContent = "Select and inspect an interface.";
      element("details").textContent = "";
    } else {
      element("details").textContent = `${result.interface}: IPv4 ${result.settings["ipv4.method"]} ` +
        `${result.settings["ipv4.addresses"] || ""}; IPv6 ${result.settings["ipv6.method"]} ` +
        `${result.settings["ipv6.addresses"] || ""}`;
      element("status").textContent = phase === "ended" ?
        "The checkpoint ended. Inspect the active and saved network configuration before acknowledging." :
        phase === "committing" ?
          "Confirmation was interrupted. Roll back or inspect recovery." :
          "Temporary change requested. Verify addresses and connectivity and confirm within five minutes, or roll back.";
    }
  }

  async function refresh() {
    if (element("refresh").disabled) return;
    element("refresh").disabled = true;
    element("fields").disabled = true;
    element("select-fields").disabled = true;
    element("pending").disabled = true;
    element("error").textContent = "";
    try {
      const [state, inventory] = await Promise.all([
        command("/usr/libexec/atls-ifconfig", "status"),
        command("/usr/libexec/atls-setup", "network-inventory", undefined, false)
      ]);
      if (!Array.isArray(inventory.interfaces) || inventory.interfaces.some(item => typeof item.name !== "string"))
        throw new Error("Invalid network interface inventory");
      element("interface").replaceChildren();
      const blank = document.createElement("option");
      blank.value = "";
      blank.textContent = "Select an interface";
      element("interface").append(blank);
      for (const item of inventory.interfaces) {
        const option = document.createElement("option");
        option.value = item.name;
        option.textContent = item.name;
        element("interface").append(option);
      }
      showState(state);
    } catch (problem) {
      phase = "";
      inspected = null;
      element("status").textContent = "Interface change verification failed.";
      element("error").textContent = problem.message;
    } finally {
      element("refresh").disabled = false;
    }
  }

  element("refresh").addEventListener("click", refresh);
  element("interface").addEventListener("change", () => {
    inspected = null;
    element("fields").disabled = true;
  });
  element("ipv4-method").addEventListener("change", () => {
    element("ipv4-address").disabled = element("ipv4-method").value !== "manual";
    if (element("ipv4-address").disabled) element("ipv4-address").value = "";
  });
  element("inspect").addEventListener("click", async () => {
    const name = element("interface").value;
    if (!name || phase !== "idle") {
      element("error").textContent = "Select an interface first.";
      return;
    }
    element("select-fields").disabled = true;
    element("fields").disabled = true;
    element("error").textContent = "";
    try {
      const result = await command("/usr/libexec/atls-ifconfig", "inspect", { interface: name });
      if (result.interface !== name || typeof result.revision !== "string" || typeof result.management !== "boolean" ||
          !result.ipv4 || !result.ipv6 || (!result.management && !["auto", "manual"].includes(result.ipv4.method)) ||
          !["auto", "manual", "disabled"].includes(result.ipv6.method) ||
          typeof result.ipv4.address !== "string" || typeof result.ipv6.address !== "string")
        throw new Error("Invalid interface inspection");
      inspected = { name, revision: result.revision };
      element("ipv4-method").value = result.management ? "keep" : result.ipv4.method;
      element("ipv4-method").disabled = result.management;
      element("ipv4-address").disabled = result.management || result.ipv4.method !== "manual";
      element("ipv4-address").value = !result.management && result.ipv4.method === "manual" ? result.ipv4.address : "";
      element("ipv6-method").value = result.ipv6.method === "disabled" ? "auto" : result.ipv6.method;
      element("ipv6-address").value = result.ipv6.method === "manual" ? result.ipv6.address : "";
      element("fields").disabled = false;
      element("status").textContent = result.management ?
        "Management IPv4 remains unchanged. Review the IPv6 no-default-route, no-automatic-DNS policy." :
        "Review both address families and the no-default-route, no-automatic-DNS policy.";
    } catch (problem) {
      inspected = null;
      element("error").textContent = problem.message;
    } finally {
      element("select-fields").disabled = false;
    }
  });
  element("form").addEventListener("submit", async event => {
    event.preventDefault();
    if (!inspected || element("confirmation").value !== "CONFIGURE INTERFACE") {
      element("error").textContent = "Inspect the interface and type CONFIGURE INTERFACE exactly.";
      return;
    }
    element("fields").disabled = true;
    element("select-fields").disabled = true;
    element("error").textContent = "";
    const request = { interface: inspected.name, revision: inspected.revision, confirmation: "CONFIGURE INTERFACE",
      settings: {
        ipv4: { method: element("ipv4-method").value, address: element("ipv4-address").value.trim() },
        ipv6: { method: element("ipv6-method").value, address: element("ipv6-address").value.trim() }
      } };
    try {
      showState(await command("/usr/libexec/atls-ifconfig", "apply", request));
    } catch (problem) {
      inspected = null;
      element("status").textContent = "Interface change failed. Check the change status and inspect recovery.";
      element("error").textContent = problem.message;
    } finally {
      element("confirmation").value = "";
    }
  });
  for (const [action, phrase] of [["confirm", "CONFIRM INTERFACE"], ["cancel", "CANCEL INTERFACE"],
    ["acknowledge", "ACKNOWLEDGE INTERFACE"]]) {
    element(action).addEventListener("click", async () => {
      if (element("finish-confirmation").value !== phrase) {
        element("error").textContent = `Type ${phrase} exactly.`;
        return;
      }
      element("pending").disabled = true;
      element("error").textContent = "";
      try {
        showState(await command("/usr/libexec/atls-ifconfig", action, { confirmation: phrase }));
      } catch (problem) {
        element("status").textContent = "Interface change was not completed. Check status and inspect recovery.";
        element("error").textContent = problem.message;
      } finally {
        element("finish-confirmation").value = "";
      }
    });
  }
  function refreshPage() {
    if (window.location.hash === "#logging") return refresh();
  }
  window.addEventListener("hashchange", refreshPage);
  refreshPage();
})();
