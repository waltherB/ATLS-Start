"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

function fixture() {
  const elements = new Map();
  const certificateOptions = { cockpit: { disabled: false }, dashboards: { disabled: false } };
  const html = fs.readFileSync(path.join(path.dirname(process.env.DASHBOARDS_JS), "index.html"), "utf8");
  for (const [, id] of html.matchAll(/\bid="([^"]+)"/g)) {
    elements.set(id, {
      value: "", disabled: false, textContent: "", hidden: false, href: "", files: [],
      querySelector(selector) {
        return selector.includes("dashboards") ? certificateOptions.dashboards : certificateOptions.cockpit;
      },
      addEventListener(name, callback) { this[name] = callback; }
    });
  }
  elements.get("certificates-service").value = "cockpit";
  const requests = [];
  let current = {
    enabled: false, phase: "unconfigured", installation_available: true,
    address: "192.0.2.10", trusted_cidr: "192.0.2.0/24"
  };
  const certificates = {
    cockpit: {
      configured: true, replaceable: true, source: "generated",
      fingerprint: "SHA256 Fingerprint=AA", expires_at: "2030-01-01T00:00:00+00:00", days_remaining: 2
    },
    dashboards: {
      configured: true, replaceable: true, source: "customer",
      fingerprint: "SHA256 Fingerprint=BB", expires_at: "2030-01-01T00:00:00+00:00", days_remaining: 10
    }
  };
  let failure = "";
  const cockpit = {
    spawn(args, options) {
      assert.equal(options.superuser, "require");
      requests.push({ action: args[1] });
      if (args[1] === "dashboards-status")
        return Promise.resolve(JSON.stringify(current));
      if (args[1] === "certificates-status")
        return Promise.resolve(JSON.stringify(certificates));
      assert.ok(["install-dashboards", "replace-certificate", "renew-certificate"].includes(args[1]));
      let respond;
      let reject;
      const process = new Promise((resolve, fail) => { respond = resolve; reject = fail; });
      const then = process.then.bind(process);
      process.then = (success, failed) => then(success, problem => failed(problem, failure));
      process.input = text => {
        requests.at(-1).payload = JSON.parse(text);
        if (failure) reject(new Error("exit 2"));
        else respond(JSON.stringify(args[1] === "install-dashboards" ? current : certificates));
      };
      return process;
    }
  };
  vm.runInNewContext(fs.readFileSync(process.env.DASHBOARDS_JS, "utf8"), {
    document: { getElementById: id => elements.get(id) ?? null }, cockpit
  });
  return {
    get: id => elements.get(id.startsWith("certificates-") ? id : `dashboards-${id}`), requests,
    option: service => certificateOptions[service],
    status(value) { current = value; }, fail(message) { failure = message; },
    submit() { return elements.get("dashboards-form").submit({ preventDefault() {} }); }
  };
}

test("installation requires an explicit confirmation and preserves failure diagnostics", async () => {
  const app = fixture();
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, false);
  assert.match(app.get("status").textContent, /public HTTPS endpoint/);
  await app.submit();
  assert.equal(app.requests.length, 1);
  app.get("hostname").value = "logs.example.com";
  app.get("confirmation").value = "INSTALL PUBLIC DASHBOARDS";
  app.fail("Installation interrupted; inspect the journal");
  await app.submit();
  assert.deepEqual(app.requests[1], {
    action: "install-dashboards", payload: {
      confirmation: "INSTALL PUBLIC DASHBOARDS", address: "192.0.2.10",
      trusted_cidr: "192.0.2.0/24", public_hostname: "logs.example.com"
    }
  });
  assert.match(app.get("error").textContent, /inspect the journal/);
  assert.equal(app.get("confirmation").value, "");
  assert.equal(app.get("refresh").disabled, false);
  assert.equal(app.get("fields").disabled, true);
});

test("certificate status shows expiry and never offers auto-renewal for customer certificates", async () => {
  const app = fixture();
  await app.get("certificates-refresh").click();
  assert.match(app.get("certificates-status").textContent, /cockpit: generated/);
  assert.match(app.get("certificates-status").textContent, /dashboards: customer/);
  assert.equal(app.get("certificates-renew").disabled, false);
  app.get("certificates-service").value = "dashboards";
  await app.get("certificates-service").change();
  assert.equal(app.get("certificates-renew").disabled, true);
  assert.equal(app.option("dashboards").disabled, false);
});

test("certificate replacement and renewal use the page controls", async () => {
  const app = fixture();
  await app.get("certificates-refresh").click();
  app.get("certificates-certificate").files = [{ text: async () => "certificate" }];
  app.get("certificates-key").files = [{ text: async () => "private key" }];
  await app.get("certificates-form").submit({ preventDefault() {} });
  assert.deepEqual(app.requests[1], {
    action: "replace-certificate",
    payload: { service: "cockpit", certificate: "certificate", private_key: "private key" }
  });
  await app.get("certificates-renew").click();
  assert.deepEqual(app.requests[2], {
    action: "renew-certificate", payload: { service: "cockpit" }
  });
});

test("status exposes a verified endpoint and blocks recovery retries", async () => {
  const app = fixture();
  app.status({
    enabled: true, phase: "ready", service: "active", address: "192.0.2.10",
    trusted_cidr: "192.0.2.0/24", fingerprint: "SHA256 Fingerprint=AA",
    public_access: true, public_hostname: "logs.example.com"
  });
  await app.get("refresh").click();
  assert.equal(app.get("link").href, "https://logs.example.com:5601/");
  assert.equal(app.get("link").hidden, false);
  assert.match(app.get("status").textContent, /SHA256 Fingerprint=AA/);
  app.status({ enabled: false, phase: "failed", error: "Interrupted", recovery_required: true });
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, true);
  assert.equal(app.get("link").hidden, true);
  assert.match(app.get("status").textContent, /Do not repeat/);
});
