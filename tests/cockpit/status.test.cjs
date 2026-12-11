"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

test("shows real service states and reports and recovers from errors", async () => {
  const elements = new Map();
  class Element {
    constructor() {
      this.children = [];
      this.textContent = "";
      this.title = "";
    }
    set id(value) { elements.set(value, this); }
    append(...children) { this.children.push(...children); }
    addEventListener(name, callback) { this[name] = callback; }
  }
  for (const id of ["services", "refresh", "refresh-error"])
    elements.set(id, new Element());

  let failing = true;
  const cockpit = {
    spawn(args) {
      assert.equal(args[0], "systemctl");
      const unit = args.at(-1);
      if (failing && unit === "atls-opensearch.service")
        return Promise.reject(new Error("denied"));
      if (unit === "atls-vector.service")
        return Promise.resolve("LoadState=loaded\nActiveState=active\n");
      return Promise.resolve("LoadState=not-found\nActiveState=inactive\n");
    }
  };
  const document = {
    getElementById(id) { return elements.get(id); },
    createElement() { return new Element(); }
  };
  vm.runInNewContext(fs.readFileSync(process.env.APP_JS, "utf8"), { document, cockpit });
  await new Promise(resolve => setImmediate(resolve));

  assert.equal(elements.get("status-0").textContent, "Systemd: active");
  assert.equal(elements.get("status-1").textContent, "Status unavailable");
  assert.match(elements.get("refresh-error").textContent, /could not be read/);
  assert.equal(elements.get("status-2").textContent, "Not installed");
  assert.equal(elements.get("refresh").disabled, false);
  const serviceLabels = elements.get("services").children.map(row => row.children[0].textContent);
  assert.deepEqual(serviceLabels, ["Vector", "OpenSearch", "OpenSearch Dashboards", "Local archive"]);

  failing = false;
  await elements.get("refresh").click();
  assert.equal(elements.get("status-1").textContent, "Not installed");
  assert.equal(elements.get("status-1").title, "");
  assert.equal(elements.get("refresh-error").textContent, "");
});
