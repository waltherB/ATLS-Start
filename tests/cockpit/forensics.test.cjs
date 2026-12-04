"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

function fixture() {
  const elements = new Map();
  const html = fs.readFileSync(path.join(path.dirname(process.env.FORENSICS_JS), "index.html"), "utf8");
  for (const [, id] of html.matchAll(/\bid="([^"]+)"/g)) {
    elements.set(id, {
      value: "", disabled: false, textContent: "",
      addEventListener(name, callback) { this[name] = callback; }
    });
  }
  const get = id => elements.get(`forensics-${id}`);
  const requests = [];
  let state = { prepared: false, delivery_enabled: false };
  let failure = "";
  const cockpit = {
    spawn(args, options) {
      assert.equal(args[0], "/usr/libexec/atls-setup");
      assert.equal(options.superuser, "require");
      requests.push({ action: args[1] });
      if (args[1] === "forensic-status")
        return Promise.resolve(JSON.stringify(state));
      assert.equal(args[1], "prepare-forensic");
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
          respond(JSON.stringify({
            prepared: true, delivery_enabled: false, endpoint: "https://s3.example",
            bucket: "forensic-example", region: "us-east-1", verified_at: 1700000000,
            retention_days: 30, retention_mode: "COMPLIANCE"
          }));
      };
      return process;
    }
  };
  vm.runInNewContext(fs.readFileSync(process.env.FORENSICS_JS, "utf8"), {
    document: { getElementById: id => elements.get(id) ?? null }, cockpit
  });
  return {
    get, requests,
    fail(message) { failure = message; },
    state(value) { state = value; },
    submit() { return get("form").submit({ preventDefault() {} }); }
  };
}

test("saves a verified connection without claiming forensic delivery is enabled", async () => {
  const app = fixture();
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, false);
  for (const [field, value] of Object.entries({
    endpoint: "https://s3.example", region: "us-east-1", bucket: "forensic-example",
    "access-key": "test-access", "secret-key": "test-secret", ca: "public-ca"
  }))
    app.get(field).value = value;
  await app.submit();
  assert.deepEqual(app.requests.at(-1), {
    action: "prepare-forensic",
    payload: {
      endpoint: "https://s3.example", region: "us-east-1", bucket: "forensic-example",
      access_key_id: "test-access", secret_access_key: "test-secret", ca_pem: "public-ca"
    }
  });
  assert.equal(app.get("access-key").value, "");
  assert.equal(app.get("secret-key").value, "");
  assert.match(app.get("status").textContent, /No forensic delivery is enabled/);
  assert.doesNotMatch(app.get("status").textContent, /test-secret|test-access/);
});

test("clears credentials on error and refuses an unexpected enabled status", async () => {
  const app = fixture();
  await app.get("refresh").click();
  app.get("access-key").value = "test-access";
  app.get("secret-key").value = "test-secret";
  app.fail("Destination is unavailable");
  await app.submit();
  assert.equal(app.get("access-key").value, "");
  assert.equal(app.get("secret-key").value, "");
  assert.match(app.get("error").textContent, /unavailable/);
  assert.equal(app.get("fields").disabled, true);
  app.state({ prepared: true, delivery_enabled: true });
  await app.get("refresh").click();
  assert.match(app.get("error").textContent, /Invalid forensic/);
  assert.equal(app.get("fields").disabled, true);
});
