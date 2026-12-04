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
  const requests = [];
  let current = { enabled: false, phase: "unconfigured", activation_available: true };
  let failure = "";
  const cockpit = {
    spawn(args, options) {
      assert.equal(options.superuser, "require");
      requests.push({ action: args[1] });
      if (args[1] === "runtime-status")
        return Promise.resolve(JSON.stringify(current));
      assert.equal(args[1], "activate-runtime");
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
    get: id => elements.get(`runtime-${id}`), requests,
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
