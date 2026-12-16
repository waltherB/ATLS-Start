"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

function fixture() {
  const elements = new Map();
  for (const id of ["refresh", "status", "error", "list", "form", "fields", "name", "interface",
    "family", "protocol", "port", "cidr", "confirmation", "remove-name", "remove"]) {
    elements.set(id, {
      value: "", disabled: false, textContent: "", children: [],
      addEventListener(name, callback) { this[name] = callback; },
      replaceChildren() { this.children = []; this.value = ""; },
      append(child) { this.children.push(child); }
    });
  }
  const requests = [];
  let failure = "";
  const result = {
    configuration_available: true, phase: "ready", revision: "revision-1",
    interfaces: [{ name: "ens192" }, { name: "ens224" }],
    listeners: [{ name: "existing", interface: "ens192", family: 4, protocol: "tcp",
      port: 5514, trusted_cidr: "192.0.2.0/24" }],
    bindings: [{ name: "existing", address: "192.0.2.10" }]
  };
  const cockpit = { spawn(args, options) {
    assert.equal(options.superuser, "require");
    requests.push({ action: args[1] });
    if (args[1] === "additional-listeners-status")
      return Promise.resolve(JSON.stringify(result));
    let resolve;
    let reject;
    const process = new Promise((ok, fail) => { resolve = ok; reject = fail; });
    const then = process.then.bind(process);
    process.then = (ok, fail) => then(ok, error => fail(error, failure));
    process.input = data => {
      requests.at(-1).payload = JSON.parse(data);
      if (failure) reject(new Error("exit 2"));
      else resolve(JSON.stringify(result));
    };
    return process;
  } };
  vm.runInNewContext(fs.readFileSync(process.env.LISTENERS_JS, "utf8"), {
    document: {
      getElementById: id => elements.get(id.replace("listeners-", "")),
      createElement: () => ({ value: "", textContent: "" })
    },
    cockpit, window: { location: { hash: "" }, addEventListener() {} }
  });
  return { get: id => elements.get(id), requests, fail(value) { failure = value; } };
}

test("adds a listener only with confirmation and the reviewed revision", async () => {
  const app = fixture();
  await app.get("refresh").click();
  assert.match(app.get("list").children[0].textContent, /existing: ens192.*192\.0\.2\.10/);
  app.get("name").value = "secondary";
  app.get("interface").value = "ens224";
  app.get("family").value = "6";
  app.get("protocol").value = "udp";
  app.get("port").value = "5514";
  app.get("cidr").value = "2001:db8::/32";
  await app.get("form").submit({ preventDefault() {} });
  assert.equal(app.requests.length, 1);
  app.get("confirmation").value = "CONFIGURE LISTENERS";
  await app.get("form").submit({ preventDefault() {} });
  assert.deepEqual(app.requests[1], { action: "configure-additional-listeners", payload: {
    confirmation: "CONFIGURE LISTENERS", revision: "revision-1", listeners: [
      { name: "existing", interface: "ens192", family: 4, protocol: "tcp", port: 5514, trusted_cidr: "192.0.2.0/24" },
      { name: "secondary", interface: "ens224", family: 6, protocol: "udp", port: 5514, trusted_cidr: "2001:db8::/32" }
    ]
  } });
  assert.equal(app.get("confirmation").value, "");
});

test("rejects stale configuration and leaves controls disabled", async () => {
  const app = fixture();
  await app.get("refresh").click();
  app.get("remove-name").value = "existing";
  app.get("confirmation").value = "CONFIGURE LISTENERS";
  app.fail("Additional listeners changed since the last refresh");
  await app.get("remove").click();
  assert.equal(app.get("fields").disabled, true);
  assert.match(app.get("error").textContent, /changed since the last refresh/);
  assert.deepEqual(app.requests[1].payload.listeners, []);
});
