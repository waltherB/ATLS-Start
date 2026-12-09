"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

function fixture({ eligible = false } = {}) {
  const elements = new Map();
  class Element {
    constructor() {
      this.children = [];
      this.value = "";
      this.checked = false;
      this.disabled = false;
      this.hidden = false;
      this.textContent = "";
    }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    addEventListener(name, callback) { this[name] = callback; }
  }
  for (const id of ["form", "fields", "scan", "error", "plan", "hardware", "profile", "disk",
    "retention", "tcp514", "udp514", "ingest-address", "summary", "result",
    "blockers", "not-applied", "confirmation", "prepare-controls", "prepare", "phrase",
    "storage-refresh", "storage-status"])
    elements.set(`setup-${id}`, new Element());
  const get = id => elements.get(`setup-${id}`);
  const inventory = {
    cpu_count: 4, memory_bytes: 16 * 2 ** 30, os_free_bytes: 40 * 2 ** 30,
    profiles: {
      small: {
        cpu_count: 4, memory_gib: 16, retention_days: 7,
        minimum_raw_disk_bytes: 1021299547136
      },
      medium: {
        cpu_count: 8, memory_gib: 32, retention_days: 14,
        minimum_raw_disk_bytes: 6104300195840
      },
      large: {
        cpu_count: 16, memory_gib: 64, retention_days: 14,
        minimum_raw_disk_bytes: 24404299104256
      }
    },
    disks: [
      { path: "/dev/vda", size_bytes: 80e9, serial: "", blockers: ["Contains OS partitions"] },
      { path: "/dev/vdb", size_bytes: 1e12, serial: "data-disk", blockers: [] }
    ],
    ingest_addresses: ["192.0.2.10"]
  };
  let failure = "";
  let submitted = null;
  const cockpit = {
    spawn(args, options) {
      assert.equal(args[0], "/usr/libexec/atls-setup");
      if (args[1] === "inventory")
        return Promise.resolve(JSON.stringify(inventory));
      assert.ok(["preview", "prepare-storage"].includes(args[1]));
      assert.equal(options.superuser, "require");
      let respond;
      let reject;
      const operation = new Promise((resolve, fail) => { respond = resolve; reject = fail; });
      const then = operation.then.bind(operation);
      operation.then = (success, failed) => then(success, problem => failed(problem, failure));
      operation.input = text => {
        submitted = JSON.parse(text);
        if (failure) {
          reject(new Error("Process exited with code 2"));
          return;
        }
        if (args[1] === "prepare-storage") {
          respond(JSON.stringify({ ready: true, phase: "ready", applications_enabled: false }));
          return;
        }
        respond(JSON.stringify({
          schema_version: 1, mode: "preview-only", configuration: submitted,
          required_disk_bytes: 1011e9,
          selected_disk: { serial: "data-disk", major_minor: "252:16", diskseq: "7" },
          provisioning: { available: eligible, preview_id: "test-plan", confirmation_phrase: "ERASE /dev/vdb test-plan" },
          resource_checks_passed: eligible, blockers: eligible ? [] : ["Additional OS reserve required"],
          storage_budget_bytes: { search: 250e9, future_archive: 500e9, buffers: 100e9, headroom: 150e9 },
          guardrails_percent: { warning: 70, critical: 80, pause_optional: 85, preservation: 90, resume_below: 75 },
          not_applied: ["No disk is formatted", "No services or firewall ports are enabled"]
        }));
      };
      return operation;
    }
  };
  const document = {
    getElementById(id) { return elements.get(id); },
    createElement() { return new Element(); }
  };
  vm.runInNewContext(fs.readFileSync(process.env.SETUP_JS, "utf8"), { document, cockpit });
  return {
    get, inventory, submitted: () => submitted,
    failPreview(message) { failure = message; },
    submit() { return get("form").submit({ preventDefault() {} }); }
  };
}

test("previews only a deliberately selected disk and displays blockers without implying activation", async () => {
  const app = fixture();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(app.get("disk").value, "");
  for (const [profile, size] of [
    ["small", "1021.30"], ["medium", "6104.31"], ["large", "24404.30"]
  ]) {
    const option = app.get("profile").children.find(item => item.value === profile);
    assert.match(option.textContent, new RegExp(`minimum raw disk ${size} GB`));
  }
  const choices = app.get("disk").children;
  assert.equal(choices.find(option => option.value === "/dev/vda").disabled, true);
  assert.equal(choices.find(option => option.value === "/dev/vdb").disabled, false);
  assert.equal(app.get("ingest-address").disabled, true);
  app.get("disk").value = "/dev/vdb";
  await app.submit();
  assert.equal(app.submitted().data_disk, "/dev/vdb");
  assert.equal(app.submitted().tcp514, false);
  assert.equal(app.submitted().udp514, false);
  assert.equal(app.submitted().trusted_ingest_cidr, "");
  assert.match(app.get("result").textContent, /blocked/);
  assert.equal(app.get("blockers").children[0].textContent, "Additional OS reserve required");
  assert.equal(app.get("plan").hidden, false);
  assert.match(app.get("not-applied").children[0].textContent, /No disk is formatted/);
  app.get("form").input();
  assert.equal(app.get("plan").hidden, true);
});

test("opts in all IPv4 senders without an allowlist and surfaces privilege errors", async () => {
  const app = fixture();
  await new Promise(resolve => setImmediate(resolve));
  app.get("disk").value = "/dev/vdb";
  app.get("tcp514").checked = true;
  app.get("form").change();
  assert.equal(app.get("ingest-address").disabled, false);
  assert.equal(app.get("ingest-address").required, true);
  app.get("ingest-address").value = "192.0.2.10";
  app.get("retention").value = "8";
  await app.submit();
  assert.equal(app.submitted().tcp514, true);
  assert.equal(app.submitted().retention_days, 8);
  assert.equal(app.submitted().trusted_ingest_cidr, "0.0.0.0/0");
  assert.ok(app.get("summary").children.some(item => item.textContent === "Any IPv4 sender (no sender allowlist)"));
  app.failPreview("Administrative access denied");
  await app.submit();
  assert.equal(app.get("plan").hidden, true);
  assert.match(app.get("error").textContent, /Administrative access denied/);
  assert.equal(app.get("fields").disabled, false);
  assert.equal(app.get("scan").disabled, false);
});

test("disk preparation requires the reviewed erasure phrase and preserves failure diagnostics", async () => {
  for (const fail of [false, true]) {
    const app = fixture({ eligible: true });
    await new Promise(resolve => setImmediate(resolve));
    app.get("disk").value = "/dev/vdb";
    await app.submit();
    assert.equal(app.get("prepare-controls").hidden, false);
    app.get("confirmation").value = "wrong confirmation";
    await app.get("prepare").click();
    assert.match(app.get("error").textContent, /exact disk-erasure/);
    assert.equal(app.submitted().preview_id, undefined);
    app.get("confirmation").value = "ERASE /dev/vdb test-plan";
    if (fail)
      app.failPreview("Storage write failed; recovery required");
    await app.get("prepare").click();
    assert.equal(app.submitted().preview_id, "test-plan");
    assert.equal(app.submitted().configuration.data_disk, "/dev/vdb");
    assert.equal(app.get("plan").hidden, true);
    if (fail)
      assert.match(app.get("error").textContent, /Storage write failed/);
    else
      assert.match(app.get("storage-status").textContent, /Check runtime status separately/);
  }
});
