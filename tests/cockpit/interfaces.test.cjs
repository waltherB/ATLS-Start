"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

function fixture() {
  const elements = new Map();
  for (const id of ["refresh", "status", "error", "list"]) {
    elements.set(id, {
      disabled: false, textContent: "", children: [],
      addEventListener(name, callback) { this[name] = callback; },
      replaceChildren() { this.children = []; },
      append(child) { this.children.push(child); }
    });
  }
  let response = { interfaces: [
    { name: "ens192", up: true, addresses: [
      { address: "192.0.2.10/24", family: 4, scope: "global", ready: true },
      { address: "2001:db8::1/64", family: 6, scope: "global", ready: true }
    ] },
    { name: "ens224", up: false, addresses: [] }
  ] };
  let failure = "";
  const cockpit = { spawn(args, options) {
    assert.equal(args[1], "network-inventory");
    assert.equal(options.superuser, undefined);
    return failure ? Promise.reject(new Error(failure)) : Promise.resolve(JSON.stringify(response));
  } };
  vm.runInNewContext(fs.readFileSync(process.env.INTERFACES_JS, "utf8"), {
    document: {
      getElementById: id => elements.get(id.replace("interfaces-", "")),
      createElement: () => ({ textContent: "" })
    },
    cockpit, window: { location: { hash: "" }, addEventListener() {} }
  });
  return { get: id => elements.get(id), fail(message) { failure = message; },
    status(value) { response = value; } };
}

test("inventory displays interface status and both address families", async () => {
  const app = fixture();
  await app.get("refresh").click();
  assert.match(app.get("list").children[0].textContent, /ens192: up; IPv4 192\.0\.2\.10\/24.*IPv6 2001:db8::1\/64/);
  assert.match(app.get("list").children[1].textContent, /ens224: down; no IP addresses/);
  assert.match(app.get("status").textContent, /configuration is not changed/);
});

test("inventory clears stale data and reports failures", async () => {
  const app = fixture();
  await app.get("refresh").click();
  app.fail("ip command failed");
  await app.get("refresh").click();
  assert.equal(app.get("list").children.length, 0);
  assert.match(app.get("error").textContent, /ip command failed/);
  assert.equal(app.get("refresh").disabled, false);
});
