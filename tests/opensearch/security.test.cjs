const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const https = require("node:https");
const { test } = require("node:test");

const ca = readFileSync("/certs/ca.crt");
const preparedSearch = process.env.PREPARED_SEARCH === "yes";
const passwords = preparedSearch ? JSON.parse(readFileSync("/certs/credentials.json", "utf8")) : null;
const payload = "<34>1 2003-10-11T22:14:15.003Z host.example su 123 ID47 - login failed";

function request(identity, method, path, body) {
    return new Promise((resolve, reject) => {
        const passwordRole = preparedSearch &&
            (identity === "analyst" ? "analyst" : ["human-admin", "wrong-password"].includes(identity) ? "administrator" : null);
        const credentials = identity && !passwordRole ? {
            cert: readFileSync(`/certs/${identity}.crt`),
            key: readFileSync(`/certs/${identity}.key`),
        } : {};
        const authorization = passwordRole ? {
            Authorization: `Basic ${Buffer.from(`${passwords[passwordRole].username}:${
                identity === "wrong-password" ? "incorrect-test-password" : passwords[passwordRole].password
            }`).toString("base64")}`,
        } : {};
        const req = https.request({
            hostname: "localhost", family: 4, port: 9200, ca, ...credentials,
            method, path, headers: { "Content-Type": "application/json", ...authorization },
        }, response => {
            let text = "";
            response.setEncoding("utf8");
            response.on("data", chunk => { text += chunk; });
            response.on("error", reject);
            response.on("end", () => {
                resolve({ status: response.statusCode, body: text });
            });
        });
        req.setTimeout(8000, () => req.destroy(new Error(`Timed out: ${method} ${path}`)));
        req.on("error", reject);
        req.end(body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body));
    });
}

async function expectStatus(identity, method, path, status, body) {
    const result = await request(identity, method, path, body);
    assert.equal(result.status, status, `${identity || "anonymous"} ${method} ${path}: ${result.body}`);
    return result.body && status < 400 ? JSON.parse(result.body) : undefined;
}

if (process.env.PHASE === "lifecycle") {
    test("ISM rolls the alias and deletes only a completed index after its retention interval",
        { timeout: 600000 }, async () => {
            const production = JSON.parse(readFileSync("/certs/bundle/retention-policy.json", "utf8"));
            const installed = await expectStatus("admin", "GET", "/_plugins/_ism/policies/atls-retention", 200);
            assert.deepEqual(installed.policy.states, production.policy.states);
            assert.equal(installed.policy.states[0].transitions[0].conditions.min_rollover_age, "7d");
            await expectStatus("admin", "GET", "/atls-logs-000001", 200);
            await expectStatus("vector", "POST", "/atls-logs-write/_rollover", 403, {});
            await expectStatus("analyst", "DELETE", "/_plugins/_ism/policies/atls-retention", 403);

            const accelerated = structuredClone(production);
            accelerated.policy.ism_template[0].index_patterns = ["atls-lifecycle-*"];
            accelerated.policy.states[0].actions[0].rollover = { min_doc_count: 1, copy_alias: false };
            accelerated.policy.states[0].transitions[0].conditions.min_rollover_age = "1s";
            await expectStatus("admin", "PUT", "/_cluster/settings", 200, { persistent: {
                "plugins.index_state_management.job_interval": 1,
                "plugins.index_state_management.jitter": 0,
            } });
            await expectStatus("admin", "PUT", "/_plugins/_ism/policies/atls-lifecycle-test", 201, accelerated);
            const template = JSON.parse(readFileSync("/certs/bundle/log-template.json", "utf8"));
            template.index_patterns = ["atls-lifecycle-*"];
            template.template.settings["plugins.index_state_management.rollover_alias"] = "atls-lifecycle-write";
            await expectStatus("admin", "PUT", "/_index_template/atls-lifecycle-test", 200, template);
            await expectStatus("admin", "PUT", "/atls-lifecycle-000001", 200, {
                aliases: { "atls-lifecycle-write": { is_write_index: true } },
            });
            await expectStatus("admin", "POST", "/atls-lifecycle-write/_doc?refresh=true", 201, {
                event_id: "lifecycle-probe", received_at: new Date().toISOString(),
            });

            let rolled = false;
            let deleted = false;
            const deadline = Date.now() + 560000;
            while (Date.now() < deadline) {
                const aliases = await expectStatus("admin", "GET", "/_alias/atls-lifecycle-write", 200);
                const writers = Object.entries(aliases).filter(([, index]) =>
                    index.aliases["atls-lifecycle-write"].is_write_index === true);
                assert.equal(writers.length, 1, "Exactly one live write index is required");
                rolled ||= writers[0][0] !== "atls-lifecycle-000001";
                const original = await request("admin", "GET", "/atls-lifecycle-000001");
                assert.ok([200, 404].includes(original.status));
                if (original.status === 404) {
                    assert.equal(rolled, true, "The active write index must never be deleted");
                    deleted = true;
                    break;
                }
                const explain = await expectStatus("admin", "GET",
                    "/_plugins/_ism/explain/atls-lifecycle-000001?show_policy=true", 200);
                assert.notEqual(explain["atls-lifecycle-000001"].action?.failed, true, JSON.stringify(explain));
                await new Promise(resolve => setTimeout(resolve, 5000));
            }
            assert.ok(rolled && deleted, "ISM did not complete rollover and retention deletion before the deadline");
            await expectStatus("admin", "POST", "/atls-lifecycle-write/_doc?refresh=true", 201,
                { event_id: "after-retention" });
            await expectStatus("admin", "GET", "/atls-logs-000001", 200);
        });
} else if (process.env.PHASE === "setup") {
    test("admin provisions strict mappings and write alias", { timeout: 30000 }, async () => {
        const template = JSON.parse(readFileSync(
            preparedSearch ? "/certs/bundle/log-template.json" : "/component/log-template.json", "utf8"));
        if (preparedSearch) {
            const policy = JSON.parse(readFileSync("/certs/bundle/retention-policy.json", "utf8"));
            await expectStatus("admin", "PUT", "/_plugins/_ism/policies/atls-retention", 201, policy);
        }
        await expectStatus("admin", "PUT", "/_index_template/atls-logs", 200, template);
        await expectStatus("admin", "PUT", "/atls-logs-000001", 200, preparedSearch ?
            JSON.parse(readFileSync("/certs/bundle/bootstrap-index.json", "utf8")) : {
            aliases: { "atls-logs-write": { is_write_index: true } },
        });
        await expectStatus("admin", "PUT", "/private-sentinel/_doc/1", 201, { message: "private" });
    });
    if (preparedSearch) {
        test("generated password credentials authenticate without a client certificate", { timeout: 30000 }, async () => {
            await expectStatus("wrong-password", "GET", "/_cluster/health", 401);
            await expectStatus("human-admin", "GET", "/_cluster/health", 200);
            await expectStatus("human-admin", "PUT", "/atls-logs-admin-check", 200, {});
            await expectStatus("human-admin", "DELETE", "/atls-logs-admin-check", 200);
            await expectStatus("analyst", "GET", "/atls-logs-write/_search", 200);
        });
        test("searchadmin receives Dashboard write access only to global and private tenants", async () => {
            const role = await expectStatus("admin", "GET",
                "/_plugins/_security/api/roles/atls_administrator", 200);
            assert.deepEqual(role.atls_administrator.tenant_permissions, [{
                tenant_patterns: ["global", "searchadmin"],
                allowed_actions: ["kibana_all_write"],
            }]);
        });
    }
} else {
    test("certificate roles enforce write/read/admin separation", { timeout: 30000 }, async () => {
        await expectStatus(null, "GET", "/atls-logs-write/_search", 401);
        await expectStatus("vector", "GET", "/_cluster/health", 200);
        await expectStatus("vector", "GET", "/atls-logs-write/_search", 403);
        await expectStatus("vector", "DELETE", "/atls-logs-write/_doc/denied", 403);
        await expectStatus("vector", "DELETE", "/atls-logs-000001", 403);
        await expectStatus("vector", "PUT", "/atls-logs-rogue", 403, {});
        await expectStatus("vector", "PUT", "/private-sentinel/_doc/2", 403, { message: "denied" });
        const bulk = await expectStatus("vector", "POST", "/_bulk", 200,
            '{"index":{"_index":"private-sentinel","_id":"denied"}}\n{"message":"denied"}\n');
        assert.equal(bulk.errors, true);
        assert.equal(bulk.items[0].index.status, 403);
        await expectStatus("vector", "GET", "/_plugins/_security/api/roles", 403);
        await expectStatus("analyst", "PUT", "/atls-logs-write/_doc/denied", 403, { message: "denied" });
        await expectStatus("analyst", "GET", "/private-sentinel/_search", 403);
        await expectStatus("analyst", "DELETE", "/atls-logs-000001", 403);
        await expectStatus("analyst", "GET", "/_plugins/_security/api/roles", 403);
    });

    test("analyst reads exact envelopes indexed by Vector over verified TLS", { timeout: 30000 }, async () => {
        await expectStatus("admin", "POST", "/atls-logs-write/_refresh", 200);
        const result = await expectStatus("analyst", "GET", "/atls-logs-write/_search", 200);
        const copies = process.env.PHASE === "verify-replay" ? 2 : 1;
        assert.equal(result.hits.total.value, 2 * copies);
        const events = result.hits.hits.map(hit => hit._source);
        const parsed = events.find(event => event.parse_status === "parsed");
        const unparsed = events.find(event => event.parse_status === "unparsed");
        assert.equal(parsed.original_payload_base64, Buffer.from(payload).toString("base64"));
        assert.equal(parsed.syslog.message, "login failed");
        assert.equal(unparsed.original_payload_base64, "aW52YWxpZDr/");
        assert.equal(events.filter(event => event.parse_status === "parsed").length, copies);
        assert.equal(events.filter(event => event.parse_status === "unparsed").length, copies);
        assert.ok(result.hits.hits.every(hit =>
            /^[0-9a-f-]{36}$/.test(hit._id) && hit._source.received_at &&
            hit._source.event_id === hit._id));
        const users = await expectStatus("admin", "GET", "/_plugins/_security/api/internalusers", 200);
        assert.deepEqual(Object.keys(users).sort(), preparedSearch ? ["searchadmin", "searchanalyst"] : [],
            "Only explicitly prepared local accounts may be installed");
    });
}
