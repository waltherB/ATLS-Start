const assert = require("node:assert/strict");
const dgram = require("node:dgram");
const net = require("node:net");
const http = require("node:http");
const { setTimeout: delay } = require("node:timers/promises");
const { test } = require("node:test");
const { events, waitForEvents } = require("./events.cjs");

function sendTcp(chunks, port = 514, host = "127.0.0.1") {
    return new Promise((resolve, reject) => {
        const socket = net.connect(port, host);
        socket.setTimeout(8000, () => socket.destroy(new Error("TCP exchange timed out")));
        socket.on("error", reject);
        socket.on("close", resolve);
        socket.once("connect", async () => {
            for (const chunk of chunks) {
                if (socket.destroyed) return;
                socket.write(chunk);
                await delay(10);
            }
            socket.end();
        });
    });
}

function sendUdp(payload, port = 514, host = "127.0.0.1", family = "udp4") {
    return new Promise((resolve, reject) => {
        const socket = dgram.createSocket(family);
        socket.on("error", reject);
        socket.send(payload, port, host, error => {
            socket.close();
            if (error) reject(error);
            else resolve();
        });

    });
}

function counted(payload) {
    return Buffer.concat([Buffer.from(`${payload.length} `), payload]);
}

test("TCP and UDP share port 514 with correct framing and transport identity", { timeout: 30000 }, async () => {
    let ready = false;
    for (let attempt = 0; attempt < 50; attempt++) {
        try {
            await sendTcp([]);
            ready = true;
            break;
        } catch (error) {
            if (error.code !== "ECONNREFUSED") throw error;
            await delay(100);
        }
    }
    assert.ok(ready, "Vector TCP listener did not become ready");

    const rfc5424 = Buffer.from("<34>1 2003-10-11T22:14:15.003Z host.example su 123 ID47 - login failed");
    const rfc3164 = Buffer.from("<13>Dec  3 09:00:00 legacy app: legacy event");
    const tcp = [
        rfc5424, rfc3164,
        Buffer.from("multibyte: \u00e6\u00f8\u00e5\nembedded newline"),
        Buffer.alloc(65536, 0x78),
    ];
    const stream = Buffer.concat(tcp.map(counted));
    await sendTcp([stream.subarray(0, 1), stream.subarray(1, 7), stream.subarray(7)]);
    const newlineRecord = Buffer.from("newline-framed record");
    await sendTcp([Buffer.concat([newlineRecord, Buffer.from("\n")])]);
    tcp.push(newlineRecord);
    await sendTcp([counted(Buffer.alloc(65537, 0x79))]);
    const marker = Buffer.from("tcp-after-rejection");
    await sendTcp([counted(marker)]);
    tcp.push(marker);

    const udp = [
        rfc5424, rfc3164,
        Buffer.from("one datagram\nwith embedded and trailing newline\n"),
        Buffer.alloc(65507, 0x7a),
    ];
    for (const payload of udp) await sendUdp(payload);
    const result = await waitForEvents(tcp.length + udp.length);
    await delay(500);
    assert.equal(events().length, tcp.length + udp.length,
        "Oversized TCP frames must not emit partial events");
    for (const [transport, expected] of [["syslog_tcp", tcp], ["syslog_udp", udp]]) {
        const received = result.filter(event => event.transport === transport);
        assert.deepEqual(received.map(event => event.original_payload_base64).sort(),
            expected.map(payload => payload.toString("base64")).sort());
        assert.ok(received.every(event => event.source_address === "127.0.0.1" &&
            event.event_id && event.received_at));
        const parsed = received.filter(event => event.parse_status === "parsed");
        assert.equal(parsed.length, 2, "Both RFC 3164 and RFC 5424 must parse");
        assert.ok(parsed.some(event => event.syslog.message === "login failed"));
    }
    let metrics = "";
    for (let attempt = 0; attempt < 30; attempt++) {
        metrics = await new Promise((resolve, reject) => {
            http.get("http://127.0.0.1:9598/metrics", response => {
                let body = "";
                response.setEncoding("utf8");
                response.on("data", chunk => { body += chunk; });
                response.on("end", () => resolve(body));
            }).on("error", reject);
        });
        if (metrics.includes("atls_unparsed_events_total") && metrics.includes("vector_buffer_size_bytes"))
            break;
        await delay(500);
    }
    assert.match(metrics, /atls_unparsed_events_total(?:\{[^}]*\})?\s+[1-9]/);
    assert.match(metrics, /vector_component_sent_events_total\{[^}]*component_id="ingest_tcp"/);
    assert.match(metrics, /vector_buffer_size_bytes\{[^}]*component_id="search"/);
    assert.match(metrics, /vector_buffer_max_size_bytes\{[^}]*component_id="search"/);
    const errors = metrics.split("\n").filter(line => /component_(errors|discarded)_events_total|component_errors_total/.test(line));
    assert.ok(errors.some(line => /component_id="syslog_tcp"/.test(line)), errors.join("\n"));
});

test("additional IPv4 TCP and IPv6 UDP listeners accept events", { timeout: 30000 }, async () => {
    const before = events().length;
    const tcp = Buffer.from("extra-ipv4-tcp");
    const udp = Buffer.from("extra-ipv6-udp");
    await sendTcp([counted(tcp)], 15514, "127.0.0.2");
    await sendUdp(udp, 15514, "::1", "udp6");
    const result = await waitForEvents(before + 2);
    for (const [payload, transport] of [[tcp, "syslog_tcp"], [udp, "syslog_udp"]])
        assert.ok(result.some(event => event.original_payload_base64 === payload.toString("base64") &&
            event.transport === transport));
    const search = await waitForEvents(before + 2, "/output/search-events.jsonl");
    const extraTcp = search.find(event => event.original_payload_base64 === tcp.toString("base64"));
    const extraUdp = search.find(event => event.original_payload_base64 === udp.toString("base64"));
    assert.equal(extraTcp.source_label, "second");
    assert.equal(extraTcp.independent, true);
    assert.equal(extraTcp.atls_skip_cisco, true);
    assert.equal(extraUdp.source_label, "transport");
    assert.equal(extraUdp.independent, undefined);
    const mainTcp = search.find(event => event.transport === "syslog_tcp" &&
        event.original_payload_base64 !== tcp.toString("base64"));
    assert.equal(mainTcp.source_label, "transport");
    assert.equal(mainTcp.independent, undefined);
    const archived = result.find(event => event.original_payload_base64 === tcp.toString("base64"));
    assert.equal(archived.source_label, undefined);
    assert.equal(archived.independent, undefined);
    assert.equal(archived.atls_listener, undefined);
});
