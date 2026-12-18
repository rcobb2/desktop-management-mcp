/**
 * Unit tests for the jamf.log collection relay (jamf_request_computer_log /
 * jamf_get_computer_log): EA value parsing, scope pruning on request, and the
 * status a read reports. Self-contained: every Jamf call is stubbed.
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { JamfClient, parseCollectedJamfLog } from "../src/jamf/jamf-api.js";

process.env.JAMF_URL ??= "https://unit-test.invalid";
process.env.JAMF_CLIENT_ID ??= "unit-test";
process.env.JAMF_CLIENT_SECRET ??= "unit-test";

const SNAPSHOT = "collected=2026-12-18T21:00:00Z lines=300\n== jamf processes ==\n== /var/log/jamf.log (last 300 lines) ==\nline &lt;a&gt; &amp;amp; b";

function makeClient(opts: {
    scope?: any;
    historyById?: Record<string, any[]>;
    eaValue?: string | null;
    scopeAfterPut?: any;
}) {
    const c: any = new JamfClient();
    const calls = { puts: [] as string[], flushes: 0 };
    let scope = opts.scope ?? { all_computers: false, computers: [], computer_groups: [] };
    c.logger = { service: "jamf-api", info() {}, warn() {}, error() {} };
    c.ensureAuthenticated = async () => {};
    c.resolveComputerId = async () => "10";
    c.resolvePolicyId = async () => ({ id: "3452", name: "UTIL - Collect jamf.log" });
    c.getPolicyDetail = async () => ({ scope });
    c.fetchPolicyLogsForComputerId = async (id: string) => ({ logs: opts.historyById?.[id] ?? [] });
    c.flushPolicyLogs = async () => { calls.flushes++; return { success: true }; };
    c.client = {
        put: async (_path: string, xml: string) => {
            calls.puts.push(xml);
            scope = opts.scopeAfterPut ?? {
                all_computers: false,
                computers: [...xml.matchAll(/<computer><id>(\d+)<\/id><\/computer>/g)].map((m) => ({ id: Number(m[1]) })),
            };
            return { status: 201 };
        },
    };
    c.restGet = async () => ({
        status: 200,
        data: {
            general: { name: "CU250009M", lastContactTime: "2026-12-18T20:41:36Z", extensionAttributes: [] },
            extensionAttributes: opts.eaValue === undefined ? [] : [{ name: "Collected jamf.log", values: opts.eaValue === null ? [] : [opts.eaValue] }],
        },
    });
    return { c, calls };
}

describe("parseCollectedJamfLog", () => {
    test("reads the header and unescapes, &amp; last", () => {
        const p = parseCollectedJamfLog(SNAPSHOT)!;
        assert.equal(p.collectedAt, "2026-12-18T21:00:00Z");
        assert.equal(p.lines, 300);
        assert.match(p.text, /line <a> &amp; b$/);
    });
    test("empty value means no snapshot", () => {
        assert.equal(parseCollectedJamfLog(""), null);
        assert.equal(parseCollectedJamfLog("  \n"), null);
        assert.equal(parseCollectedJamfLog(undefined), null);
    });
    test("tolerates a missing header", () => {
        assert.equal(parseCollectedJamfLog("just text")!.collectedAt, null);
    });
});

describe("requestComputerLog", () => {
    test("adds the Mac, prunes computers that already ran it, keeps pending ones, flushes", async () => {
        const { c, calls } = makeClient({
            scope: { all_computers: false, computer_groups: [], computers: [{ id: 1, name: "done" }, { id: 2, name: "waiting" }] },
            historyById: { "1": [{ status: "Completed" }] },
        });
        const r = await c.requestComputerLog("25-0009");
        assert.deepEqual(r.prunedComputers, ["done"]);
        assert.equal(r.pendingComputers, 2);
        assert.equal(calls.puts.length, 1);
        assert.match(calls.puts[0], /<computers><size>2<\/size><computer><id>2<\/id><\/computer><computer><id>10<\/id><\/computer><\/computers>/);
        assert.equal(calls.flushes, 1);
    });
    test("refuses a policy scoped to All Computers, without writing", async () => {
        const { c, calls } = makeClient({ scope: { all_computers: true, computers: [] } });
        await assert.rejects(c.requestComputerLog("x"), /All Computers/);
        assert.equal(calls.puts.length + calls.flushes, 0);
    });
    test("refuses group scope, without writing", async () => {
        const { c, calls } = makeClient({ scope: { all_computers: false, computers: [], computer_groups: [{ id: 5 }] } });
        await assert.rejects(c.requestComputerLog("x"), /computer groups/);
        assert.equal(calls.puts.length + calls.flushes, 0);
    });
    test("doesn't flush when the scope change didn't stick", async () => {
        const { c, calls } = makeClient({ scopeAfterPut: { all_computers: false, computers: [] } });
        await assert.rejects(c.requestComputerLog("x"), /isn't in scope on re-read/);
        assert.equal(calls.flushes, 0);
    });
});

describe("getComputerLog status", () => {
    test("pending: in scope, no run yet (even with an older snapshot)", async () => {
        const { c } = makeClient({ scope: { computers: [{ id: 10 }] }, eaValue: SNAPSHOT });
        const r = await c.getComputerLog("x");
        assert.equal(r.status, "pending");
        assert.equal(r.snapshot.collectedAt, "2026-12-18T21:00:00Z");
    });
    test("collected: ran, snapshot present", async () => {
        const { c } = makeClient({ historyById: { "10": [{ status: "Completed" }] }, eaValue: SNAPSHOT });
        assert.equal((await c.getComputerLog("x")).status, "collected");
    });
    test("failed: last run failed", async () => {
        const { c } = makeClient({ historyById: { "10": [{ status: "Failed" }] }, eaValue: "" });
        assert.equal((await c.getComputerLog("x")).status, "failed");
    });
    test("none: not requested, EA empty", async () => {
        const { c } = makeClient({ eaValue: "" });
        const r = await c.getComputerLog("x");
        assert.equal(r.status, "none");
        assert.equal(r.eaFound, true);
    });
    test("reports a missing EA", async () => {
        const { c } = makeClient({});
        assert.equal((await c.getComputerLog("x")).eaFound, false);
    });
});