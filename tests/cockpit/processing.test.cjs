"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

function fixture() {
  const elements = new Map();
  for (const id of ["form", "fields", "status", "error", "refresh", "confirmation",
    "tcp-label", "tcp-cisco", "tcp-vrl", "udp-label", "udp-cisco", "udp-vrl",
    "tls-label", "tls-cisco", "tls-vrl", "listener-settings"]) {
    elements.set(id, {
      value: "", checked: false, disabled: false, textContent: "", children: [],
      append(...children) { this.children.push(...children); },
      replaceChildren() { this.children = []; },
      addEventListener(name, callback) { this[name] = callback; }
    });
  }
  const requests = [];
  let result = { configuration_available: true, phase: "ready", revision: "revision-1",
    additional_listeners: [], settings: {
    inputs: {
      syslog_tcp: { label: "edge", cisco: true, vrl: ".x = 1" },
      syslog_udp: { label: "", cisco: false, vrl: ".x = 2" },
      syslog_tls: { label: "secure", cisco: true, vrl: "" }
    }, listeners: {}
  } };
  let failure = "";
  const cockpit = {
    spawn(args, options) {
      assert.equal(options.superuser, "require");
      requests.push({ action: args[1] });
      if (args[1] === "search-processing-status")
        return failure ? Promise.reject(new Error(failure)) : Promise.resolve(JSON.stringify(result));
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
    }
  };
  vm.runInNewContext(fs.readFileSync(process.env.PROCESSING_JS, "utf8"), {
    document: {
      getElementById: id => elements.get(id.replace("processing-", "")),
      createElement: tag => ({ tag, children: [], append(...children) { this.children.push(...children); } }),
      createTextNode: text => ({ textContent: text })
    },
    cockpit, window: { location: { hash: "" }, addEventListener() {} }
  });
  return { get: id => elements.get(id), requests,
    fail(message) { failure = message; },
    status(value) { result = value; } };
}

test("processing loads settings and requires confirmation before privileged changes", async () => {
  const app = fixture();
  await app.get("refresh").click();
  assert.equal(app.get("tcp-label").value, "edge");
  assert.equal(app.get("tcp-cisco").checked, true);
  assert.equal(app.get("udp-cisco").checked, false);
  assert.equal(app.get("udp-vrl").value, ".x = 2");
  await app.get("form").submit({ preventDefault() {} });
  assert.equal(app.requests.length, 1);
  app.get("confirmation").value = "CONFIGURE SEARCH PROCESSING";
  await app.get("form").submit({ preventDefault() {} });
  assert.deepEqual(app.requests[1], { action: "configure-search-processing", payload: {
    confirmation: "CONFIGURE SEARCH PROCESSING", revision: "revision-1",
    settings: { inputs: {
      syslog_tcp: { label: "edge", cisco: true, vrl: ".x = 1" },
      syslog_udp: { label: "", cisco: false, vrl: ".x = 2" },
      syslog_tls: { label: "secure", cisco: true, vrl: "" }
    }, listeners: {} }
  } });
  assert.equal(app.get("confirmation").value, "");
});

test("processing leaves controls disabled and reports a failed change", async () => {
  const app = fixture();
  app.get("confirmation").value = "CONFIGURE SEARCH PROCESSING";
  app.fail("Invalid VRL");
  await app.get("form").submit({ preventDefault() {} });
  assert.equal(app.get("fields").disabled, true);
  assert.match(app.get("error").textContent, /Invalid VRL/);
  assert.match(app.get("status").textContent, /Check runtime status/);
});

test("processing rejects incomplete input settings without enabling changes", async () => {
  const app = fixture();
  app.status({ configuration_available: true, phase: "ready", settings: { inputs: {} } });
  await app.get("refresh").click();
  assert.equal(app.get("fields").disabled, true);
  assert.match(app.get("error").textContent, /Incomplete search processing status/);
});

test("additional listener settings can override or inherit transport processing", async () => {
  const app = fixture();
  app.status({
    configuration_available: true, phase: "ready", revision: "revision-2",
    additional_listeners: [{ name: "edge", protocol: "tls" }, { name: "branch", protocol: "udp" }],
    settings: {
      inputs: {
        syslog_tcp: { label: "default", cisco: true, vrl: "" },
        syslog_udp: { label: "udp-default", cisco: false, vrl: ".transport_default = true" },
        syslog_tls: { label: "", cisco: true, vrl: "" }
      },
      listeners: { edge: { label: "site", cisco: false, vrl: ".site = true" } }
    }
  });
  await app.get("refresh").click();
  const [edge, branch] = app.get("listener-settings").children;
  assert.equal(edge.children[1].children[0].checked, true);
  assert.equal(edge.children[2].children[0].value, "site");
  assert.equal(branch.children[1].children[0].checked, false);
  assert.equal(branch.children[2].children[0].value, "udp-default");
  edge.children[1].children[0].checked = false;
  branch.children[1].children[0].checked = true;
  branch.children[2].children[0].value = "branch";
  app.get("confirmation").value = "CONFIGURE SEARCH PROCESSING";
  await app.get("form").submit({ preventDefault() {} });
  assert.deepEqual(app.requests[1].payload.settings.listeners, {
    branch: { label: "branch", cisco: false, vrl: ".transport_default = true" }
  });
  assert.equal(app.requests[1].payload.revision, "revision-2");
});
