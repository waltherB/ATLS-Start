"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

test("health alerts show failures, recovery and stale monitoring", async () => {
  const elements = new Map();
  class Element {
    constructor() { this.children = []; this.textContent = ""; }
    append(...items) { this.children.push(...items); }
    replaceChildren(...items) { this.children = items; }
    addEventListener(name, callback) { this[name] = callback; }
  }
  for (const id of ["health-status", "health-alerts", "health-history", "health-refresh"])
    elements.set(id, new Element());
  let response = { available: true, checked_at: 100, phase: "ready", incidents: [
    { title: "Queue full", detail: "80% used", action: "Inspect", severity: "critical", first_seen: 80, recovered_at: null },
    { title: "Search stopped", detail: "Was down", action: "Inspect", severity: "warning", recovered_at: 90 }
  ] };
  const document = { getElementById: id => elements.get(id), createElement: () => new Element() };
  const cockpit = { spawn: () => Promise.resolve(JSON.stringify(response)) };
  vm.runInNewContext(fs.readFileSync(process.env.HEALTH_JS, "utf8"), {
    document, cockpit, window: { setInterval() {} }
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.match(elements.get("health-status").textContent, /1 active alert/);
  assert.equal(elements.get("health-alerts").children[0].children[0].textContent, "CRITICAL: Queue full");
  assert.equal(elements.get("health-history").children[0].children[0].textContent, "Recovered: Search stopped");
  response = { available: false, reason: "Collector is stale", incidents: response.incidents };
  await elements.get("health-refresh").click();
  assert.match(elements.get("health-status").textContent, /Monitoring unavailable: Collector is stale/);
  assert.equal(elements.get("health-alerts").children.length, 1);
});

test("ATLS navigation shows only the selected configuration group", () => {
  const links = ["overview", "storage", "search"].map(name => ({
    dataset: { atlsLink: name }, attributes: {},
    setAttribute(key, value) { this.attributes[key] = value; },
    removeAttribute(key) { delete this.attributes[key]; }
  }));
  const sections = ["overview", "storage", "search", "overview"].map(name => ({
    dataset: { atlsPage: name }, hidden: false
  }));
  const document = { querySelectorAll: selector => selector.includes("link") ? links : sections };
  const window = {
    location: { hash: "#storage" },
    addEventListener(name, callback) { this[name] = callback; }
  };
  vm.runInNewContext(fs.readFileSync(process.env.NAVIGATION_JS, "utf8"), { document, window });
  assert.deepEqual(sections.map(section => section.hidden), [true, false, true, true]);
  assert.equal(links[1].attributes["aria-current"], "page");
  window.location.hash = "#unknown";
  window.hashchange();
  assert.deepEqual(sections.map(section => section.hidden), [false, true, true, false]);
});
