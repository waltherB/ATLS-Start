const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { setTimeout: delay } = require("node:timers/promises");

function events(path = "/output/events.jsonl") {
    let text;
    try {
        text = readFileSync(path, "utf8");
    } catch (error) {
        if (error.code === "ENOENT") return [];
        throw error;
    }
    // A concurrent file-sink write may leave an incomplete final line.
    return text.split("\n").slice(0, -1).filter(Boolean).map(line => JSON.parse(line));
}

async function waitForEvents(count, path) {
    for (let attempt = 0; attempt < 100; attempt++) {
        const result = events(path);
        if (result.length >= count) return result;
        await delay(100);
    }
    assert.fail(`Timed out waiting for ${count} log events`);
}

module.exports = { events, waitForEvents };
