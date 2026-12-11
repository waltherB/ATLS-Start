"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

test("v1 defers forensic credentials and does not load the forensic client", () => {
  const html = fs.readFileSync(path.join(path.dirname(process.env.APP_JS), "index.html"), "utf8");
  assert.doesNotMatch(html, /<script[^>]+src="forensics\.js"/);
  assert.doesNotMatch(html, /id="forensics-(form|access-key|secret-key)"/);
  assert.match(html, /Forensic protection and Keycloak integration are deferred to version 2/);
});
