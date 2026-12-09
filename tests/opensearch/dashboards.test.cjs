"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const https = require("node:https");
const { test } = require("node:test");

const ca = readFileSync("/certs/ca.crt");
const credentials = JSON.parse(readFileSync("/certs/credentials.json", "utf8"));

function request(port, path, { method = "GET", body, auth, cookie } = {}) {
    return new Promise((resolve, reject) => {
        const headers = { "Content-Type": "application/json", "osd-xsrf": "atls-test" };
        if (auth)
            headers.Authorization = `Basic ${Buffer.from(`${auth.username}:${auth.password}`).toString("base64")}`;
        if (cookie)
            headers.Cookie = cookie;
        const req = https.request({
            hostname: "localhost", family: 4, port, path, method, headers,
            ca: port === 9200 ? ca : readFileSync("/certs/dashboards/dashboard.crt"),
        }, response => {
            let text = "";
            response.setEncoding("utf8");
            response.on("data", chunk => { text += chunk; });
            response.on("error", reject);
            response.on("end", () => resolve({ status: response.statusCode, body: text, headers: response.headers }));
        });
        req.setTimeout(8000, () => req.destroy(new Error(`Timed out: ${method} ${path}`)));
        req.on("error", reject);
        req.end(body === undefined ? undefined : JSON.stringify(body));
    });
}

async function expectStatus(port, path, expected, options) {
    const result = await request(port, path, options);
    assert.equal(result.status, expected, `${options?.method || "GET"} ${path}: ${result.body}`);
    return result;
}

if (process.env.PHASE === "ready") {
    test("wait for the isolated Dashboards HTTPS endpoint", { timeout: 180000 }, async () => {
        const deadline = Date.now() + 170000;
        let lastError;
        while (Date.now() < deadline) {
            try {
                const result = await request(5601, "/app/login");
                if (result.status === 200) return;
                lastError = new Error(`Unexpected HTTP status ${result.status}`);
            } catch (error) {
                lastError = error;
            }
            await new Promise(resolve => setTimeout(resolve, 2000));
        }
        throw new Error(`Dashboards did not become ready: ${lastError?.message}`);
    });
} else if (process.env.PHASE === "verify") {
    test("Dashboards serves verified HTTPS and keeps analyst log access read-only", async () => {
        await expectStatus(5601, "/app/login", 200);
        await expectStatus(5601, "/auth/login", 401, {
            method: "POST", body: { username: credentials.analyst.username, password: "wrong-test-password" },
        });
        await expectStatus(9200, "/atls-logs-write/_search", 200, { auth: credentials.analyst });
        await expectStatus(9200, "/atls-logs-write/_doc/forbidden", 403, {
            method: "PUT", auth: credentials.analyst, body: { message: "forbidden" },
        });
        await expectStatus(9200, "/private-sentinel/_search", 403, { auth: credentials.analyst });
        for (const role of ["analyst", "administrator"]) {
            const login = await expectStatus(5601, "/auth/login", 200, {
                method: "POST", body: { username: credentials[role].username, password: credentials[role].password },
            });
            assert.ok(login.headers["set-cookie"]?.some(cookie =>
                /^security_authentication=[^;]+;/i.test(cookie) && /;\s*secure/i.test(cookie)),
            `Expected a secure ${role} login cookie`);
            const cookie = login.headers["set-cookie"]
                .find(value => /^security_authentication=[^;]+;/i.test(value)).split(";")[0];
            const settings = await expectStatus(5601, "/api/opensearch-dashboards/settings", 200, { cookie });
            assert.equal(JSON.parse(settings.body).settings.defaultIndex.userValue, "atls-logs-default");
            const pattern = await expectStatus(5601, "/api/saved_objects/index-pattern/atls-logs-default", 200,
                { cookie });
            assert.equal(JSON.parse(pattern.body).attributes.title, "atls-logs-*");
            assert.equal(JSON.parse(pattern.body).attributes.displayName, "ATLS Logs");
            assert.equal(JSON.parse(pattern.body).attributes.timeFieldName, "received_at");
            const fields = JSON.parse(JSON.parse(pattern.body).attributes.fields);
            assert.ok(fields.some(field => field.name === "received_at" && field.type === "date"));
            assert.ok(fields.some(field => field.name === "log_profile"));
            assert.ok(fields.some(field => field.name === "cisco.mnemonic"));
            const dashboard = await expectStatus(5601, "/api/saved_objects/dashboard/atls-log-overview", 200,
                { cookie });
            const overview = JSON.parse(dashboard.body);
            assert.equal(overview.attributes.title, "ATLS log overview");
            assert.equal(JSON.parse(overview.attributes.panelsJSON).length, 6);
            for (const id of ["atls-cisco-events", "atls-cisco-severe", "atls-unix-services",
                "atls-auth-services", "atls-other-syslog", "atls-unparsed"]) {
                const search = await expectStatus(5601, `/api/saved_objects/search/${id}`, 200, { cookie });
                const saved = JSON.parse(search.body);
                assert.ok(saved.references.some(ref => ref.type === "index-pattern" && ref.id === "atls-logs-default"));
                assert.equal(JSON.parse(saved.attributes.kibanaSavedObjectMeta.searchSourceJSON).query.language, "kuery");
                assert.ok(overview.references.some(ref => ref.type === "search" && ref.id === id));
            }
            if (role === "analyst") {
                const result = await expectStatus(5601,
                    "/api/console/proxy?path=atls-logs-write%2F_search&method=GET", 200,
                    { method: "POST", cookie });
                assert.ok(JSON.parse(result.body).hits.total.value >= 2, "Expected ingested test logs through Dashboards");
                await expectStatus(5601,
                    "/api/console/proxy?path=atls-logs-write%2F_doc%2Fforbidden&method=PUT", 403,
                    { method: "POST", cookie, body: { message: "forbidden" } });
                await expectStatus(5601,
                    "/api/console/proxy?path=private-sentinel%2F_search&method=GET", 403,
                    { method: "POST", cookie });
            } else {
                await expectStatus(5601, "/api/saved_objects/_find?type=index-pattern", 200,
                    { method: "GET", cookie });
                const id = "atls-searchadmin-permissions";
                await expectStatus(5601, `/api/saved_objects/index-pattern/${id}`, 200, {
                    method: "POST", cookie, body: { attributes: { title: "atls-logs-*" } },
                });
                await expectStatus(5601, `/api/saved_objects/index-pattern/${id}`, 200,
                    { method: "DELETE", cookie });
            }
        }
    });
} else {
    throw new Error("Specify a disposable Dashboards test phase");
}
