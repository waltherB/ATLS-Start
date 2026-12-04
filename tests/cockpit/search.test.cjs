"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

function fixture({ cockpitDeferred = false, malformed = false } = {}) {
  const elements = new Map();
  for (const id of ["form", "fields", "error", "status", "refresh", "administrator",
    "administrator-repeat", "analyst", "analyst-repeat", "confirm"]) {
    elements.set(`search-${id}`, {
      value: "", checked: false, disabled: false, textContent: "",
      addEventListener(name, callback) { this[name] = callback; }
    });
  }
  const get = id => elements.get(`search-${id}`);
  const requests = [];
  let failure = "";
  let current = { prepared: false, phase: "unprepared" };
  const cockpit = {
    spawn(args, options) {
      assert.deepEqual(Array.from(args), ["/usr/libexec/atls-setup", args[1]]);
      assert.equal(options.superuser, "require");
      requests.push({ action: args[1] });
      if (args[1] === "search-status")
        return Promise.resolve(JSON.stringify(current));
      assert.equal(args[1], "prepare-search");
      let respond;
      let reject;
      const operation = new Promise((resolve, fail) => { respond = resolve; reject = fail; });
      const then = operation.then.bind(operation);
      function callback(handler, values) {
        if (!cockpitDeferred)
          return handler(...values);
        try {
          return handler(...values);
        } catch {
          // Cockpit leaves a deferred pending when its callback throws.
          return new Promise(() => {});
        }
      }
      operation.then = (success, failed) => then(
        data => callback(success, [data]),
        problem => callback(failed, [problem, failure]));
      operation.input = text => {
        requests.at(-1).payload = JSON.parse(text);
        if (failure)
          reject(new Error("Process exited with code 2"));
        else
          respond(malformed ? "not-json" :
            JSON.stringify({ prepared: true, phase: "prepared", ca_fingerprint_sha256: "SHA256 test CA" }));
      };
      return operation;
    }
  };
  vm.runInNewContext(fs.readFileSync(process.env.SEARCH_JS, "utf8"), {
    document: { getElementById: id => elements.get(id) }, cockpit
  });
  for (const id of ["administrator", "administrator-repeat"])
    get(id).value = "test-only-admin-passphrase";
  for (const id of ["analyst", "analyst-repeat"])
    get(id).value = "test-only-analyst-passphrase";
  get("confirm").checked = true;
  return {
    get, requests,
    fail(message) { failure = message; },
    status(value) { current = value; },
    submit() { return get("form").submit({ preventDefault() {} }); }
  };
}

test("requires matching passwords and acknowledgment before sending credentials", async () => {
  const app = fixture();
  app.get("administrator-repeat").value = "different";
  await app.submit();
  assert.equal(app.requests.length, 0);
  assert.match(app.get("error").textContent, /Confirm both/);
  app.get("administrator-repeat").value = app.get("administrator").value;
  app.get("confirm").checked = false;
  await app.submit();
  assert.equal(app.requests.length, 0);
});

test("prepares only through privileged input and clears password fields after success or failure", async () => {
  for (const failed of [false, true]) {
    const app = fixture();
    if (failed)
      app.fail("Certificate generation failed; inspect search status");
    await app.submit();
    assert.equal(app.requests.length, 1);
    assert.deepEqual(app.requests[0].payload, {
      administrator_password: "test-only-admin-passphrase", analyst_password: "test-only-analyst-passphrase"
    });
    for (const id of ["administrator", "administrator-repeat", "analyst", "analyst-repeat"])
      assert.equal(app.get(id).value, "");
    assert.equal(app.get("fields").disabled, true);
    assert.equal(app.get("refresh").disabled, false);
    assert.equal(app.get("confirm").checked, false);
    if (failed)
      assert.match(app.get("error").textContent, /Certificate generation failed/);
    else
      assert.match(app.get("status").textContent, /separate runtime section/);
    assert.doesNotMatch(app.get("status").textContent, /test-only/);
  }
});

test("status permits a fresh setup but blocks repeat preparation and recovery states", async () => {
  const app = fixture();
  app.get("fields").disabled = true;
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, false);
  app.status({ prepared: false, phase: "failed", error: "Disk write failed", recovery_required: true });
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, true);
  assert.match(app.get("status").textContent, /Do not repeat/);
  app.status({ prepared: true, phase: "prepared", ca_fingerprint_sha256: "SHA256 test CA" });
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, true);
  assert.match(app.get("status").textContent, /Retention policy is not prepared/);
  app.status({
    prepared: true, phase: "prepared", ca_fingerprint_sha256: "SHA256 test CA",
    retention_prepared: true, retention_days: 7
  });
  await app.get("refresh").click();
  assert.match(app.get("status").textContent, /7-day retention policy staged/);
});

test("Cockpit deferred response errors surface diagnostics and release the pending form",
  { timeout: 1000 }, async () => {
    for (const malformed of [false, true]) {
      const app = fixture({ cockpitDeferred: true, malformed });
      if (!malformed)
        app.fail("Administrator and analyst passwords must differ");
      await app.submit();
      assert.match(app.get("error").textContent, malformed ? /JSON/ : /passwords must differ/);
      assert.equal(app.get("refresh").disabled, false);
      for (const id of ["administrator", "administrator-repeat", "analyst", "analyst-repeat"])
        assert.equal(app.get(id).value, "");
    }
  });
