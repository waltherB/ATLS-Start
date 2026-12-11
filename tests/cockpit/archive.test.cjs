"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

function fixture(options = {}) {
  const elements = new Map();
  const html = fs.readFileSync(path.join(path.dirname(process.env.ARCHIVE_JS), "index.html"), "utf8");
  for (const [, id] of html.matchAll(/\bid="([^"]+)"/g)) {
    elements.set(id, {
      disabled: false, hidden: false, value: "", textContent: "", children: [],
      replaceChildren() { this.children = []; this.value = ""; },
      append(child) { if (!this.children.length) this.value = child.value; this.children.push(child); },
      addEventListener(name, callback) { this[name] = callback; }
    });
  }
  const get = id => elements.get(`archive-${id}`);
  const calls = [];
  let plan = { schema_version: 1, mode: "preview-only", storage_ready: false,
    allocation_available: false, blockers: ["Prepare storage first"] };
  let storage = options.storage || { ready: false, phase: "unprepared" };
  let service = options.service || { enabled: false, phase: "unconfigured", installation_available: false };
  let batchList = { batches: [], next_cursor: "" };
  let replay = { index: "atls-replay-" + "a".repeat(32), events: 1, batch_sha256: "b".repeat(64) };
  let failure = "";
  let submitted = null;
  const handlers = {};
  const window = {
    location: { hash: options.hash || "" },
    addEventListener(name, callback) { handlers[name] = callback; }
  };
  const cockpit = {
    spawn(args, options) {
      assert.equal(args[0], "/usr/libexec/atls-setup");
      assert.ok(["archive-storage-plan", "archive-storage-status", "prepare-archive-storage",
        "archive-status", "install-archive", "archive-batches", "replay-archive"].includes(args[1]));
      assert.equal(options.superuser, "require");
      calls.push(args[1]);
      if (!["prepare-archive-storage", "install-archive", "archive-batches", "replay-archive"].includes(args[1]))
        return failure ? Promise.reject(new Error(failure)) :
          Promise.resolve(JSON.stringify(args[1] === "archive-storage-plan" ? plan :
            args[1] === "archive-status" ? service : storage));
      let respond;
      let reject;
      const operation = new Promise((resolve, fail) => { respond = resolve; reject = fail; });
      operation.input = text => {
        submitted = JSON.parse(text);
        if (failure)
          reject(new Error(failure));
        else
          respond(JSON.stringify(args[1] === "install-archive" ? service :
            args[1] === "archive-batches" ? batchList : args[1] === "replay-archive" ? replay : storage));
      };
      return operation;
    }
  };
  vm.runInNewContext(fs.readFileSync(process.env.ARCHIVE_JS, "utf8"), {
    document: { getElementById: id => elements.get(id) ?? null, createElement: () => ({}) }, cockpit, window
  });
  return {
    get, calls, submitted: () => submitted,
    plan(value) { plan = value; },
    storage(value) { storage = value; },
    service(value) { service = value; },
    batches(value) { batchList = value; },
    replay(value) { replay = value; },
    navigate(hash) { window.location.hash = hash; return handlers.hashchange(); },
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
  assert.match(app.get("status").textContent, /allocation is unavailable/);
  assert.deepEqual(app.calls, ["archive-storage-status", "archive-storage-plan",
    "archive-storage-status", "archive-storage-plan"]);
});

test("browses and replays the selected batch only after confirmation", async () => {
  const app = fixture();
  app.service({ enabled: true, phase: "ready", service: "active", retention_days: 30, usage_percent: 5 });
  app.batches({ batches: [{ key: "ingest/test.json.gz", etag: '"abc"', size: 23,
    modified: "2026-12-07T08:00:00+00:00" }], next_cursor: "next" });
  await app.get("service-refresh").click();
  await app.get("browse").click();
  assert.deepEqual(app.submitted(), { cursor: "" });
  assert.equal(app.get("batch").children.length, 1);
  assert.equal(app.get("next").disabled, false);
  await app.get("replay-form").submit({ preventDefault() {} });
  assert.match(app.get("replay-error").textContent, /REPLAY ARCHIVE/);
  app.get("replay-confirmation").value = "REPLAY ARCHIVE";
  await app.get("replay-form").submit({ preventDefault() {} });
  assert.deepEqual(app.submitted(), { key: "ingest/test.json.gz", etag: '"abc"', confirmation: "REPLAY ARCHIVE" });
  assert.match(app.get("replay-status").textContent, /Replayed 1 events into atls-replay-/);
  assert.equal(app.get("replay-confirmation").value, "");
  await app.get("next").click();
  assert.deepEqual(app.submitted(), { cursor: "next" });
});

test("keeps installation disabled while appliance qualification is required", async () => {
  const app = fixture();
  app.service({ enabled: false, phase: "unconfigured", installation_available: false, qualification_required: true });
  await app.get("service-refresh").click();
  assert.equal(app.get("install-fields").disabled, true);
  assert.match(app.get("service-status").textContent, /unavailable until appliance qualification/);
});

test("standard archive installation remains separately confirmed", async () => {
  const app = fixture();
  app.service({ enabled: false, phase: "unconfigured", installation_available: true });
  await app.get("service-refresh").click();
  assert.equal(app.get("install-fields").disabled, false);
  assert.match(app.get("service-status").textContent, /Ready for confirmed archive installation/);
  await app.get("install-form").submit({ preventDefault() {} });
  assert.deepEqual(app.calls, ["archive-status"]);
  assert.match(app.get("service-error").textContent, /INSTALL ARCHIVE/);
});

test("clears stale batch selection when service status refresh fails", async () => {
  const app = fixture();
  app.service({ enabled: true, phase: "ready", service: "active", retention_days: 30, usage_percent: 5 });
  app.batches({ batches: [{ key: "ingest/test.json.gz", etag: '"abc"', size: 23, modified: "now" }], next_cursor: "" });
  await app.get("service-refresh").click();
  await app.get("browse").click();
  assert.equal(app.get("replay-fields").disabled, false);
  app.fail("status unavailable");
  await app.get("service-refresh").click();
  assert.equal(app.get("browse").disabled, true);
  assert.equal(app.get("replay-fields").disabled, true);
  assert.equal(app.get("batch").children.length, 0);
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
  await app.get("preview").click();
  app.storage({
    ready: true, phase: "ready", service_enabled: false,
    filesystem_uuid: "12345678-1234-1234-1234-123456789abc", archive_budget_bytes: 500e9
  });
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
  assert.deepEqual(app.calls, ["archive-storage-status", "archive-storage-plan",
    "prepare-archive-storage", "archive-status"]);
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
    "archive-storage-status", "archive-storage-plan", "archive-storage-status",
    "archive-storage-status", "archive-storage-plan",
    "prepare-archive-storage", "archive-storage-status"
  ]);
  app.storage({ ready: true, phase: "ready", service_enabled: "unexpected",
    filesystem_uuid: "unexpected", archive_budget_bytes: 500e9 });
  await app.get("storage-refresh").click();
  assert.match(app.get("error").textContent, /Invalid archive storage status/);
  assert.match(app.get("storage-status").textContent, /verification failed/);
});

test("opening archive shows an installed service without offering preparation or installation again", async () => {
  const app = fixture({
    hash: "#archive",
    storage: { ready: true, phase: "ready", service_enabled: true,
      filesystem_uuid: "12345678-1234-1234-1234-123456789abc", archive_budget_bytes: 500e9 },
    service: { enabled: true, phase: "ready", service: "active", retention_days: 30, usage_percent: 5 }
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(app.calls, ["archive-storage-status", "archive-status"]);
  assert.match(app.get("status").textContent, /already prepared/);
  assert.match(app.get("service-status").textContent, /service active/);
  assert.equal(app.get("preview").disabled, true);
  assert.equal(app.get("install-form").hidden, true);
  assert.equal(app.get("browse").disabled, false);
  await app.get("preview").click();
  assert.equal(app.calls.includes("archive-storage-plan"), false);
});

test("archive entry surfaces missing prerequisites and permits installation only when ready", async () => {
  const app = fixture();
  await app.navigate("#archive");
  assert.match(app.get("storage-status").textContent, /has not been prepared/);
  assert.equal(app.get("preview").disabled, false);
  assert.equal(app.get("install-form").hidden, true);
  app.service({ enabled: false, phase: "unconfigured", installation_available: true });
  await app.navigate("#archive");
  assert.equal(app.get("install-form").hidden, false);
  app.fail("Storage journal cannot be verified");
  await app.navigate("#archive");
  assert.equal(app.get("preview").disabled, true);
  assert.equal(app.get("install-form").hidden, true);
  assert.match(app.get("error").textContent, /cannot be verified/);
});

test("installs only with explicit confirmation and reports recovery failures", async () => {
  const app = fixture();
  app.service({ enabled: false, phase: "unconfigured", installation_available: true });
  await app.get("service-refresh").click();
  assert.equal(app.get("install-fields").disabled, false);
  app.get("retention").value = "30";
  app.get("install-confirmation").value = "wrong";
  await app.get("install-form").submit({ preventDefault() {} });
  assert.match(app.get("service-error").textContent, /INSTALL ARCHIVE/);
  assert.equal(app.submitted(), null);
  app.get("install-confirmation").value = "INSTALL ARCHIVE";
  app.service({ enabled: true, phase: "ready", service: "active", retention_days: 30, usage_percent: 5 });
  await app.get("install-form").submit({ preventDefault() {} });
  assert.deepEqual(app.submitted(), { confirmation: "INSTALL ARCHIVE", retention_days: 30 });
  assert.match(app.get("service-status").textContent, /service active/);
  assert.equal(app.get("install-confirmation").value, "");
  assert.equal(app.get("install-fields").disabled, true);
  app.service({ enabled: false, phase: "failed", step: "provisioning-bucket",
    error: "connection failed", recovery_required: true });
  await app.get("service-refresh").click();
  assert.match(app.get("service-status").textContent, /recovery required.*connection failed/i);
  assert.equal(app.get("install-fields").disabled, true);
});
