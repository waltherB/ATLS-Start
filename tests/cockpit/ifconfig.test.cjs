"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

function fixture() {
  const elements = new Map();
  for (const id of ["refresh", "status", "error", "select-fields", "interface", "inspect", "form", "fields",
    "ipv4-method", "ipv4-address", "ipv6-method", "ipv6-address", "confirmation", "pending", "details",
    "finish-confirmation", "confirm", "cancel", "acknowledge"]) {
    elements.set(id, {
      value: "", disabled: false, textContent: "", children: [],
      addEventListener(name, callback) { this[name] = callback; },
      replaceChildren() { this.children = []; this.value = ""; },
      append(child) { this.children.push(child); }
    });
  }
  const requests = [];
  let state = { phase: "idle" };
  let failure = "";
  const cockpit = { spawn(args, options) {
    assert.equal(options.superuser, args[1] === "network-inventory" ? undefined : "require");
    const request = { action: args[1] };
    requests.push(request);
    if (args[1] === "network-inventory")
      return Promise.resolve(JSON.stringify({ interfaces: [{ name: "ens192" }, { name: "ens224" }] }));
    if (args[1] === "status") return Promise.resolve(JSON.stringify(state));
    let resolve;
    let reject;
    const process = new Promise((ok, fail) => { resolve = ok; reject = fail; });
    const then = process.then.bind(process);
    process.then = (ok, fail) => then(ok, error => fail(error, failure));
    process.input = data => {
      request.payload = JSON.parse(data);
      if (failure) return reject(new Error("exit 2"));
      if (args[1] === "inspect") {
        const management = request.payload.interface === "ens192";
        return resolve(JSON.stringify({ interface: request.payload.interface, revision: "revision-1",
          management, ipv4: { method: "auto", address: "" }, ipv6: { method: "disabled", address: "" } }));
      }
      if (args[1] === "apply") {
        state = { phase: "pending", interface: "ens224", settings: {
          "ipv4.method": "manual", "ipv4.addresses": "192.0.2.20/24",
          "ipv6.method": "auto", "ipv6.addresses": ""
        } };
        return resolve(JSON.stringify(state));
      }
      state = { phase: "idle" };
      return resolve(JSON.stringify(state));
    };
    return process;
  } };
  vm.runInNewContext(fs.readFileSync(process.env.IFCONFIG_JS, "utf8"), {
    document: {
      getElementById: id => elements.get(id.replace("ifconfig-", "")),
      createElement: () => ({ value: "", textContent: "" })
    },
    cockpit, window: { location: { hash: "" }, addEventListener() {} }
  });
  return { get: id => elements.get(id), requests, fail(value) { failure = value; }, state(value) { state = value; } };
}

test("requires reviewed settings and explicit confirmation to apply and save", async () => {
  const app = fixture();
  await app.get("refresh").click();
  app.get("interface").value = "ens224";
  await app.get("inspect").click();
  assert.equal(app.get("fields").disabled, false);
  app.get("ipv4-method").value = "manual";
  app.get("ipv4-address").value = "192.0.2.20/24";
  await app.get("form").submit({ preventDefault() {} });
  assert.equal(app.requests.filter(item => item.action === "apply").length, 0);
  app.get("confirmation").value = "CONFIGURE INTERFACE";
  await app.get("form").submit({ preventDefault() {} });
  assert.deepEqual(app.requests.find(item => item.action === "apply").payload, {
    interface: "ens224", revision: "revision-1", confirmation: "CONFIGURE INTERFACE",
    settings: { ipv4: { method: "manual", address: "192.0.2.20/24" },
      ipv6: { method: "auto", address: "" } }
  });
  assert.equal(app.get("select-fields").disabled, true);
  assert.match(app.get("details").textContent, /192\.0\.2\.20\/24/);
  await app.get("confirm").click();
  assert.equal(app.requests.filter(item => item.action === "confirm").length, 0);
  app.get("finish-confirmation").value = "CONFIRM INTERFACE";
  await app.get("confirm").click();
  assert.equal(app.requests.at(-1).action, "confirm");
  assert.equal(app.get("select-fields").disabled, false);
});

test("ended checkpoints require inspection and explicit acknowledgement", async () => {
  const app = fixture();
  app.state({ phase: "ended", interface: "ens224", settings: {
    "ipv4.method": "auto", "ipv4.addresses": "", "ipv6.method": "auto", "ipv6.addresses": ""
  } });
  await app.get("refresh").click();
  assert.equal(app.get("confirm").disabled, true);
  assert.equal(app.get("cancel").disabled, true);
  assert.equal(app.get("acknowledge").disabled, false);
  assert.match(app.get("status").textContent, /Inspect/);
  app.get("finish-confirmation").value = "ACKNOWLEDGE INTERFACE";
  await app.get("acknowledge").click();
  assert.equal(app.requests.at(-1).action, "acknowledge");
});

test("management interface preserves IPv4 while configuring IPv6", async () => {
  const app = fixture();
  await app.get("refresh").click();
  app.get("interface").value = "ens192";
  await app.get("inspect").click();
  assert.equal(app.get("ipv4-method").value, "keep");
  assert.equal(app.get("ipv4-method").disabled, true);
  assert.equal(app.get("ipv4-address").disabled, true);
  app.get("ipv6-method").value = "manual";
  app.get("ipv6-address").value = "2001:db8::20/64";
  app.get("confirmation").value = "CONFIGURE INTERFACE";
  await app.get("form").submit({ preventDefault() {} });
  assert.deepEqual(app.requests.find(item => item.action === "apply").payload.settings, {
    ipv4: { method: "keep", address: "" }, ipv6: { method: "manual", address: "2001:db8::20/64" }
  });
});

test("surfaces failed changes and requires a fresh status check", async () => {
  const app = fixture();
  await app.get("refresh").click();
  app.get("interface").value = "ens224";
  await app.get("inspect").click();
  app.get("confirmation").value = "CONFIGURE INTERFACE";
  app.fail("Checkpoint failed");
  await app.get("form").submit({ preventDefault() {} });
  assert.equal(app.get("fields").disabled, true);
  assert.match(app.get("error").textContent, /Checkpoint failed/);
});
