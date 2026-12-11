"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

function fixture() {
  const elements = new Map();
  for (const id of ["form", "fields", "status", "error", "refresh", "confirmation"]) {
    elements.set(`runtime-${id}`, {
      value: "", disabled: false, textContent: "",
      addEventListener(name, callback) { this[name] = callback; }
    });
  }
  for (const id of ["form", "fields", "status", "error", "refresh", "confirmation",
    "address", "network", "certificate", "key", "ca"]) {
    elements.set(`tls-${id}`, {
      value: "", files: [], disabled: false, textContent: "",
      addEventListener(name, callback) { this[name] = callback; }
    });
  }
  const requests = [];
  let current = { enabled: false, phase: "unconfigured", activation_available: true };
  let failure = "";
  const cockpit = {
    spawn(args, options) {
      assert.equal(options.superuser, "require");
      requests.push({ action: args[1] });
      if (args[1] === "runtime-status" || args[1] === "syslog-tls-status")
        return Promise.resolve(JSON.stringify(current));
      assert.ok(["activate-runtime", "configure-syslog-tls"].includes(args[1]));
      let respond;
      let reject;
      const process = new Promise((resolve, fail) => { respond = resolve; reject = fail; });
      const then = process.then.bind(process);
      process.then = (success, failed) => then(success, problem => failed(problem, failure));
      process.input = text => {
        requests.at(-1).payload = JSON.parse(text);
        if (failure)
          reject(new Error("exit 2"));
        else
          respond(JSON.stringify(current));
      };
      return process;
    }
  };
  vm.runInNewContext(fs.readFileSync(process.env.RUNTIME_JS, "utf8"), {
    document: { getElementById: id => elements.get(id) }, cockpit
  });
  return {
    get: id => elements.get(`runtime-${id}`), tls: id => elements.get(`tls-${id}`), requests,
    status(value) { current = value; }, fail(message) { failure = message; },
    submit() { return elements.get("runtime-form").submit({ preventDefault() {} }); }
  };
}

test("activation requires exact explicit confirmation and uses privileged stdin", async () => {
  const app = fixture();
  await app.submit();
  assert.equal(app.requests.length, 0);
  app.get("confirmation").value = "ACTIVATE LOGGING";
  app.fail("Bootstrap failed; recovery required");
  await app.submit();
  assert.deepEqual(app.requests[0], {
    action: "activate-runtime", payload: { confirmation: "ACTIVATE LOGGING" }
  });
  assert.equal(app.get("fields").disabled, true);
  assert.equal(app.get("confirmation").value, "");
  assert.match(app.get("error").textContent, /Bootstrap failed/);
});

test("TLS import requires confirmation and sends PEM material only through privileged stdin", async () => {
    const app = fixture();
    await app.tls("form").submit({ preventDefault() {} });
    assert.equal(app.requests.length, 0);
    app.tls("confirmation").value = "CONFIGURE TLS SYSLOG";
    app.tls("address").value = "192.0.2.10";
    app.tls("network").value = "192.0.2.0/24";
    for (const id of ["certificate", "key", "ca"])
      app.tls(id).files = [{ size: 20, text: async () => `test-${id}-pem` }];
    app.fail("Certificate does not cover the ingest IP");
    await app.tls("form").submit({ preventDefault() {} });
    assert.deepEqual(app.requests[0], {
      action: "configure-syslog-tls", payload: {
        confirmation: "CONFIGURE TLS SYSLOG", address: "192.0.2.10", trusted_cidr: "192.0.2.0/24",
        certificate: "test-certificate-pem", key: "test-key-pem", client_ca: "test-ca-pem"
      }
    });
    assert.match(app.tls("error").textContent, /does not cover/);
    for (const id of ["certificate", "key", "ca", "confirmation"])
      assert.equal(app.tls(id).value, "");
});

test("TLS status blocks unsafe retries and shows certificate expiry", async () => {
    const app = fixture();
    app.status({ enabled: false, phase: "failed", error: "secret creation failed", recovery_required: true });
    await app.tls("refresh").click();
    assert.equal(app.tls("fields").disabled, true);
    assert.match(app.tls("status").textContent, /secret creation failed/);
    app.status({
      enabled: true, phase: "ready", configuration_available: true, address: "192.0.2.10",
      trusted_cidr: "192.0.2.0/24", server: { expires_at: "2027-01-01", fingerprint: "SHA256=example" },
      client_ca: { expires_at: "2028-01-01" }
    });
    await app.tls("refresh").click();
    assert.equal(app.tls("fields").disabled, false);
    assert.match(app.tls("status").textContent, /192.0.2.10:6514/);
    assert.match(app.tls("status").textContent, /2028-01-01/);
});

test("runtime refresh shows preservation and blocks retries after partial activation", async () => {
  const app = fixture();
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, false);
  app.status({ enabled: false, phase: "failed", error: "Missing data disk", recovery_required: true });
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, true);
  assert.match(app.get("status").textContent, /Do not repeat/);
  app.status({
    enabled: true, phase: "preservation", services: { opensearch: "active", vector: "inactive" },
    usage_percent: { search: 90.1, buffers: 4, os: 30 }, guardrail_level: "preservation",
    ingest_paused: true
  });
  await app.get("refresh").click();
  assert.match(app.get("status").textContent, /search: 90.1%/);
  assert.match(app.get("status").textContent, /UDP may be lost/);
  assert.equal(app.get("fields").disabled, true);
});
