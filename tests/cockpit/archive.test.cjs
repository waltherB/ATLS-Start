"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

function fixture() {
  const elements = new Map();
  const html = fs.readFileSync(path.join(path.dirname(process.env.ARCHIVE_JS), "index.html"), "utf8");
  for (const [, id] of html.matchAll(/\bid="([^"]+)"/g)) {
    elements.set(id, {
      disabled: false, hidden: false, value: "", textContent: "",
      addEventListener(name, callback) { this[name] = callback; }
    });
  }
  const get = id => elements.get(`archive-${id}`);
  const calls = [];
  let plan = { schema_version: 1, mode: "preview-only", storage_ready: false,
    allocation_available: false, blockers: ["Prepare storage first"] };
  let storage = { ready: false, phase: "unprepared" };
  let failure = "";
  let submitted = null;
  const cockpit = {
    spawn(args, options) {
      assert.equal(args[0], "/usr/libexec/atls-setup");
      assert.ok(["archive-storage-plan", "archive-storage-status", "prepare-archive-storage"].includes(args[1]));
      assert.equal(options.superuser, "require");
      calls.push(args[1]);
      if (args[1] !== "prepare-archive-storage")
        return failure ? Promise.reject(new Error(failure)) :
          Promise.resolve(JSON.stringify(args[1] === "archive-storage-plan" ? plan : storage));
      let respond;
      let reject;
      const operation = new Promise((resolve, fail) => { respond = resolve; reject = fail; });
      operation.input = text => {
        submitted = JSON.parse(text);
        if (failure)
          reject(new Error(failure));
        else
          respond(JSON.stringify(storage));
      };
      return operation;
    }
  };
  vm.runInNewContext(fs.readFileSync(process.env.ARCHIVE_JS, "utf8"), {
    document: { getElementById: id => elements.get(id) ?? null }, cockpit
  });
  return {
    get, calls, submitted: () => submitted,
    plan(value) { plan = value; },
    storage(value) { storage = value; },
    fail(value) { failure = value; }
  };
}

test("reports a read-only archive capacity preview without claiming installation", async () => {
  const app = fixture();
  await app.get("preview").click();
  assert.match(app.get("status").textContent, /Prepare storage first/);
  app.plan({
    schema_version: 1, mode: "preview-only", storage_ready: true,
    allocation_available: false, resource_checks_passed: true, blockers: [],
    data_disk: "/dev/vdb", disk_serial: "disk-test", vg_free_bytes: 700e9,
    archive_budget_bytes: 500e9, archive_volume_bytes: 511e9, headroom_bytes: 150e9,
    additional_bytes_required: 0
  });
  await app.get("preview").click();
  assert.match(app.get("status").textContent, /Capacity checks passed/);
  assert.match(app.get("status").textContent, /511.00 GB/);
  assert.match(app.get("status").textContent, /allocation and installation are unavailable/);
  assert.deepEqual(app.calls, ["archive-storage-plan", "archive-storage-plan"]);
});

test("surfaces blockers and rejects inconsistent allocation or failed inspections", async () => {
  const app = fixture();
  const plan = {
    schema_version: 1, mode: "preview-only", storage_ready: true,
    allocation_available: false, resource_checks_passed: false,
    blockers: ["Not enough free space"], data_disk: "/dev/vdb", disk_serial: "",
    vg_free_bytes: 600e9, archive_budget_bytes: 500e9, archive_volume_bytes: 511e9,
    headroom_bytes: 150e9, additional_bytes_required: 61e9
  };
  app.plan(plan);
  await app.get("preview").click();
  assert.match(app.get("status").textContent, /Blocked: Not enough free space/);
  assert.match(app.get("status").textContent, /61.00 GB/);
  app.plan({ ...plan, allocation_available: true });
  await app.get("preview").click();
  assert.match(app.get("error").textContent, /Invalid archive/);
  app.fail("LVM inspection failed");
  await app.get("preview").click();
  assert.match(app.get("error").textContent, /LVM inspection failed/);
  assert.equal(app.get("preview").disabled, false);
});

test("requires a reviewed exact confirmation and does not claim the archive service is enabled", async () => {
  const app = fixture();
  const previewId = "a".repeat(64);
  const phrase = `PREPARE ARCHIVE /dev/vdb ${previewId.slice(0, 12)}`;
  app.plan({
    schema_version: 1, mode: "preview-only", storage_ready: true,
    allocation_available: true, resource_checks_passed: true, blockers: [],
    preview_id: previewId, confirmation_phrase: phrase, data_disk: "/dev/vdb",
    disk_serial: "disk-test", vg_free_bytes: 700e9, archive_budget_bytes: 500e9,
    archive_volume_bytes: 511e9, headroom_bytes: 150e9, additional_bytes_required: 0
  });
  app.storage({
    ready: true, phase: "ready", service_enabled: false,
    filesystem_uuid: "12345678-1234-1234-1234-123456789abc", archive_budget_bytes: 500e9
  });
  await app.get("preview").click();
  assert.equal(app.get("prepare-controls").hidden, false);
  assert.equal(app.get("phrase").textContent, phrase);
  app.get("confirmation").value = "wrong";
  await app.get("prepare").click();
  assert.match(app.get("error").textContent, /exact confirmation/);
  assert.equal(app.submitted(), null);
  app.get("confirmation").value = phrase;
  await app.get("prepare").click();
  assert.deepEqual(app.submitted(), { preview_id: previewId, confirmation: phrase });
  assert.match(app.get("storage-status").textContent, /service and ingestion are not enabled/);
  assert.equal(app.get("prepare-controls").hidden, true);
  assert.equal(app.get("confirmation").value, "");
  assert.deepEqual(app.calls, ["archive-storage-plan", "prepare-archive-storage"]);
});

test("invalidates a reviewed plan on refresh or failure and reports recovery", async () => {
  const app = fixture();
  const previewId = "b".repeat(64);
  const phrase = `PREPARE ARCHIVE /dev/vdb ${previewId.slice(0, 12)}`;
  app.plan({
    schema_version: 1, mode: "preview-only", storage_ready: true,
    allocation_available: true, resource_checks_passed: true, blockers: [],
    preview_id: previewId, confirmation_phrase: phrase, data_disk: "/dev/vdb",
    disk_serial: "", vg_free_bytes: 700e9, archive_budget_bytes: 500e9,
    archive_volume_bytes: 511e9, headroom_bytes: 150e9, additional_bytes_required: 0
  });
  await app.get("preview").click();
  app.get("confirmation").value = phrase;
  await app.get("storage-refresh").click();
  assert.equal(app.get("prepare-controls").hidden, true);
  assert.equal(app.get("confirmation").value, "");
  await app.get("prepare").click();
  assert.equal(app.submitted(), null);
  await app.get("preview").click();
  app.get("confirmation").value = phrase;
  app.fail("Storage operation failed");
  await app.get("prepare").click();
  assert.match(app.get("error").textContent, /Storage operation failed/);
  assert.match(app.get("storage-status").textContent, /recovery journal/);
  assert.equal(app.get("prepare-controls").hidden, true);
  app.fail("");
  app.storage({ ready: false, phase: "failed", step: "formatting-archive",
    error: "format failed", recovery_required: true });
  await app.get("storage-refresh").click();
  assert.match(app.get("storage-status").textContent, /formatting-archive: format failed/);
  assert.match(app.get("storage-status").textContent, /Do not repeat/);
  await app.get("prepare").click();
  assert.deepEqual(app.calls, [
    "archive-storage-plan", "archive-storage-status", "archive-storage-plan",
    "prepare-archive-storage", "archive-storage-status"
  ]);
  app.storage({ ready: true, phase: "ready", service_enabled: true,
    filesystem_uuid: "unexpected", archive_budget_bytes: 500e9 });
  await app.get("storage-refresh").click();
  assert.match(app.get("error").textContent, /Invalid archive storage status/);
  assert.match(app.get("storage-status").textContent, /verification failed/);
});
