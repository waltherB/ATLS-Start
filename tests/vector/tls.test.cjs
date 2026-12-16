const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const net = require("node:net");
const tls = require("node:tls");
const { setTimeout: delay } = require("node:timers/promises");
const { test } = require("node:test");
const { events, waitForEvents } = require("./events.cjs");

const octetCounting = process.env.FRAMING === "octet_counting";
const ca = readFileSync("/certs/ca.crt");
const credentials = {
    cert: readFileSync("/certs/client.crt"),
    key: readFileSync("/certs/client.key"),
};
const valid = Buffer.from("<34>1 2003-10-11T22:14:15.003Z host.example su 123 ID47 - login failed");
const binary = Buffer.from([0x69, 0x6e, 0x76, 0x61, 0x6c, 0x69, 0x64, 0x3a, 0xff]);

function frame(payload) {
    return octetCounting
        ? Buffer.concat([Buffer.from(`${payload.length} `), payload])
        : Buffer.concat([payload, Buffer.from("\n")]);
}

function connect(options = {}) {
    return tls.connect({
        host: "127.0.0.1",
        port: 6514,
        servername: "localhost",
        ca,
        ...credentials,
        // Make server-side client-certificate rejection observable at handshake.
        maxVersion: "TLSv1.2",
        ...options,
    });
}

function send(chunks, options = {}) {
    return new Promise((resolve, reject) => {
        const socket = connect(options);
        const timer = setTimeout(() => {
            socket.destroy(new Error("TLS exchange timed out"));
        }, 8000);
        socket.on("error", reject);
        socket.on("close", () => {
            clearTimeout(timer);
            resolve();
        });
        socket.once("secureConnect", async () => {
            for (const chunk of chunks) {
                if (socket.destroyed) return;
                socket.write(chunk);
                await delay(10);
            }
            socket.end();
        });
    });
}

test("TLS listener preserves supported payloads and rejects invalid input", { timeout: 45000 }, async () => {
    // The test runner starts after Vector; retry only connection-startup failures.
    let ready = false;
    for (let attempt = 0; attempt < 50; attempt++) {
        try {
            await send([]);
            ready = true;
            break;
        } catch (error) {
            if (error.code !== "ECONNREFUSED") throw error;
            await delay(100);
        }
    }
    assert.ok(ready, "Vector TLS listener did not become ready");

    await assert.rejects(send([], {
        minVersion: "TLSv1.1", maxVersion: "TLSv1.1", ciphers: "DEFAULT:@SECLEVEL=0",
    }));
    await assert.rejects(send([frame(Buffer.from("no-client-certificate"))], {
        cert: undefined, key: undefined,
    }));
    await assert.rejects(send([frame(Buffer.from("untrusted-client"))], {
        cert: readFileSync("/certs/untrusted.crt"),
        key: readFileSync("/certs/untrusted.key"),
    }));
    await assert.rejects(send([], { servername: "wrong.example" }), {
        code: "ERR_TLS_CERT_ALTNAME_INVALID",
    });

    await assert.rejects(send([], { ca: readFileSync("/certs/untrusted.crt") }));

    await new Promise((resolve, reject) => {
        const socket = net.connect(6514, "127.0.0.1");
        socket.setTimeout(8000, () => socket.destroy(new Error("Plaintext connection not closed")));
        socket.once("connect", () => socket.end(frame(Buffer.from("plaintext-must-not-pass"))));
        socket.on("error", error => {
            if (error.code !== "ECONNRESET") reject(error);
        });
        socket.on("close", resolve);
    });

    const unicode = Buffer.from("multibyte: \u00e6\u00f8\u00e5");
    const boundary = Buffer.alloc(65536, 0x78);
    const expected = [valid, unicode, boundary];
    if (octetCounting) {
        expected.push(Buffer.from("embedded\nnewline\r\nkept"), binary);
    } else {
        expected.push(binary, Buffer.from("carriage-return\rkept\r"));
    }
    // Fragment both length prefixes and payloads; coalesce multiple frames too.
    const stream = Buffer.concat(expected.map(frame));
    await send([stream.subarray(0, 1), stream.subarray(1, 9), stream.subarray(9)]);
    const result = await waitForEvents(expected.length);
    assert.equal(result.length, expected.length);
    assert.deepEqual(result.map(event => event.original_payload_base64),
        expected.map(payload => payload.toString("base64")));
    assert.equal(result[0].parse_status, "parsed");
    assert.equal(result[0].syslog.message, "login failed");
    assert.equal(result[0].source_address, "127.0.0.1");
    assert.ok(result.every(event => event.transport === "syslog_tls" && event.event_id && event.received_at));

    await send([frame(Buffer.alloc(65537, 0x79))]);
    // A fresh connection must still work after an oversized/malformed frame.
    const marker = Buffer.from("after-rejection");
    await send([frame(marker)]);
    const final = await waitForEvents(expected.length + 1);
    await delay(500);
    assert.equal((await events()).length, expected.length + 1,
        "Rejected connections or frames must not emit accepted/partial events");
    assert.equal(final.at(-1).original_payload_base64, marker.toString("base64"));
});

if (!octetCounting) {
    test("additional IPv4 and IPv6 TLS listeners require client certificates and route independently",
        { timeout: 30000 }, async () => {
            const before = events().length;
            const payload4 = Buffer.from("extra-tls-ipv4");
            const payload6 = Buffer.from("extra-tls-ipv6");
            const ipv4 = { host: "127.0.0.2", port: 16514 };
            const ipv6 = { host: "::1", port: 16514 };
            await assert.rejects(send([frame(Buffer.from("no-certificate"))], { ...ipv4, cert: undefined, key: undefined }));
            await assert.rejects(send([frame(Buffer.from("untrusted-client"))], {
                ...ipv6, cert: readFileSync("/certs/untrusted.crt"), key: readFileSync("/certs/untrusted.key"),
            }));
            await send([frame(payload4)], ipv4);
            await send([frame(payload6)], ipv6);
            const archive = await waitForEvents(before + 2);
            const search = await waitForEvents(before + 2, "/output/search-events.jsonl");
            const find = (list, payload) => list.find(event => event.original_payload_base64 === payload.toString("base64"));
            assert.equal(find(search, payload4).source_label, "secure-branch");
            assert.equal(find(search, payload4).site, "edge");
            assert.equal(find(search, payload6).source_label, "default");
            assert.equal(find(archive, payload4).site, undefined);
            assert.equal(find(archive, payload4).source_label, undefined);
            assert.equal(find(archive, payload6).transport, "syslog_tls");
        });
}
