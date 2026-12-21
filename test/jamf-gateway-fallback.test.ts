/**
 * Unit tests for credential routing in JamfClient: restGet()'s tenant-first,
 * Gateway-fallback order, and lapsGet()'s LAPS-client-first, Gateway-fallback order.
 *
 * History: before 2026-09-04 restGet() routed all ~30 non-Classic REST GETs through
 * the Platform API Gateway unconditionally, so an expired Gateway secret took down
 * ~30 tools the tenant credential serves fine. Since 2026-10-15 the tenant client is
 * the default (least privilege — the Gateway credential can also delete records and
 * read LAPS) and the Gateway is only a fallback.
 *
 * Self-contained: uses fake credentials and stubs every axios instance, so it
 * needs no live Jamf tenant (unlike jamf-api.test.ts).
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { JamfClient } from "../src/jamf/jamf-api.js";

// JamfClient reads all of its config in the constructor, not at module load,
// so setting these here (before any makeClient() call) is sufficient.
process.env.JAMF_URL ??= "https://unit-test.invalid";
process.env.JAMF_CLIENT_ID ??= "unit-test";
process.env.JAMF_CLIENT_SECRET ??= "unit-test";

function httpError(status: number) {
    return Object.assign(new Error(`Request failed with status code ${status}`), {
        response: { status },
    });
}

/**
 * Builds a client with the Gateway "configured" and every HTTP client stubbed.
 * `tenantResults` is consumed one per tenant-client call: an Error is thrown,
 * anything else is returned as the response data.
 */
function makeClient(tenantResults: unknown[], { gateway = true } = {}) {
    process.env.JAMF_PLATFORM_TENANT_ID = "tenant-uuid";
    const c: any = new JamfClient();
    c.platformClientId = gateway ? "gw-id" : "";
    c.platformClientSecret = gateway ? "gw-secret" : "";

    const calls = { tenantMint: 0, tenant: 0, gateway: 0, gatewayPaths: [] as string[], gatewayHeaders: [] as any[] };
    c.authenticate = async () => { calls.tenantMint++; c.token = "t"; c.tokenExpiresAt = Date.now() + 60_000; };
    c.ensurePlatformAuthenticated = async () => {};
    c.client = {
        get: async () => {
            const r = tenantResults[calls.tenant++];
            if (r instanceof Error) throw r;
            return { data: r };
        },
    };
    c.platformClient = {
        get: async (p: string, cfg?: any) => {
            calls.gateway++; calls.gatewayPaths.push(p); calls.gatewayHeaders.push(cfg?.headers);
            return { data: "gateway" };
        },
    };
    c.logger = { service: "jamf-api", info() {}, warn() {}, error() {}, debug() {} };
    return { c, calls };
}

describe("restGet credential routing", () => {
    test("serves ordinary reads from the tenant client, never touching the Gateway", async () => {
        const { c, calls } = makeClient(["direct", "direct"]);
        assert.equal((await c.restGet("/api/v1/scripts")).data, "direct");
        assert.equal((await c.restGet("/api/v1/sites")).data, "direct");
        assert.equal(calls.gateway, 0);
    });

    test("falls back to the Gateway when the tenant client gets 403", async () => {
        const { c, calls } = makeClient([httpError(403)]);
        assert.equal((await c.restGet("/api/v1/scripts")).data, "gateway");
        assert.deepEqual(calls.gatewayPaths, ["/pro/v1/scripts"]);
        assert.equal(calls.gatewayHeaders[0]["X-Tenant-Id"], "tenant-uuid");
    });

    test("falls back to the Gateway's /proclassic mirror when a Classic GET is rejected", async () => {
        // Classic answers a missing privilege with 401 (pre-auth HTML page), so: 401, re-mint, 401, Gateway.
        const { c, calls } = makeClient([httpError(401), httpError(401)]);
        const res = await c.restGet("/JSSResource/ldapservers", { headers: { Accept: "application/json" } });
        assert.equal(res.data, "gateway");
        assert.deepEqual(calls.gatewayPaths, ["/proclassic/ldapservers"]);
        assert.deepEqual(calls.gatewayHeaders[0], { Accept: "application/json", "X-Tenant-Id": "tenant-uuid" });
    });

    test("printer reads fall back to /proclassic/printers by id and by name", async () => {
        // JAMF_CLIENT_* lacks Read Printers: Classic answers 401 (pre-auth HTML page), confirmed 2026-12-18.
        const { c, calls } = makeClient([httpError(401), httpError(401), httpError(401), httpError(401)]);
        await c.getPrinter("1830");
        await c.getPrinter("Ryan-101-Poster");
        assert.deepEqual(calls.gatewayPaths, ["/proclassic/printers/id/1830", "/proclassic/printers/name/Ryan-101-Poster"]);
    });

    test("re-mints the tenant token once on 401 before falling back", async () => {
        const { c, calls } = makeClient([httpError(401), "direct"]);
        assert.equal((await c.restGet("/api/v1/scripts")).data, "direct");
        assert.equal(calls.tenantMint, 2, "should mint, get 401, re-mint, then succeed");
        assert.equal(calls.gateway, 0);
    });

    test("does NOT mask a non-auth tenant failure", async () => {
        const { c, calls } = makeClient([httpError(503)]);
        await assert.rejects(() => c.restGet("/api/v1/scripts"), /503/);
        assert.equal(calls.gateway, 0, "a 5xx must propagate, not silently fall back");
    });

    test("propagates a tenant 403 when no Gateway is configured", async () => {
        const { c } = makeClient([httpError(403)], { gateway: false });
        await assert.rejects(() => c.restGet("/api/v1/scripts"), /403/);
    });

    test("concurrent requests share one tenant token mint", async () => {
        const { c, calls } = makeClient(["a", "b", "c"]);
        let release!: () => void;
        const gate = new Promise<void>(r => { release = r; });
        c.authenticate = async () => { calls.tenantMint++; await gate; c.token = "t"; c.tokenExpiresAt = Date.now() + 60_000; };
        const all = Promise.all(["/api/v1/a", "/api/v1/b", "/api/v1/c"].map(p => c.restGet(p)));
        release();
        await all;
        assert.equal(calls.tenantMint, 1);
    });
});

describe("lapsGet credential routing", () => {
    function withLaps(c: any, lapsResult: unknown) {
        c.lapsClientId = "laps-id";
        c.lapsClientSecret = "laps-secret";
        c.ensureLapsAuthenticated = async () => {};
        c.lapsClient = { get: async () => { if (lapsResult instanceof Error) throw lapsResult; return { data: lapsResult }; } };
    }

    test("uses the LAPS client when configured", async () => {
        const { c, calls } = makeClient([]);
        withLaps(c, "laps");
        assert.equal((await c.lapsGet("/api/v2/local-admin-password/m/accounts")).data, "laps");
        assert.equal(calls.gateway, 0);
    });

    test("falls back to the Gateway when the LAPS client is rejected", async () => {
        const { c, calls } = makeClient([]);
        withLaps(c, httpError(401));
        assert.equal((await c.lapsGet("/api/v2/local-admin-password/m/accounts")).data, "gateway");
        assert.deepEqual(calls.gatewayPaths, ["/pro/v2/local-admin-password/m/accounts"]);
        assert.equal(calls.gatewayHeaders[0]["X-Tenant-Id"], "tenant-uuid");
    });

    test("does NOT fall back on a 404 (no LAPS on that Mac)", async () => {
        const { c, calls } = makeClient([]);
        withLaps(c, httpError(404));
        await assert.rejects(() => c.lapsGet("/api/v2/local-admin-password/m/accounts"), /404/);
        assert.equal(calls.gateway, 0);
    });

    test("errors clearly when neither LAPS credential is configured", async () => {
        const { c } = makeClient([], { gateway: false });
        await assert.rejects(() => c.lapsGet("/api/v2/local-admin-password/m/accounts"), /JAMF_LAPS_CLIENT_ID/);
    });
});

describe("Platform API host and scope headers", () => {
    function fresh(env: Record<string, string | undefined>) {
        const saved: Record<string, string | undefined> = {};
        for (const [k, v] of Object.entries(env)) { saved[k] = process.env[k]; if (v === undefined) delete process.env[k]; else process.env[k] = v; }
        try { return new JamfClient() as any; } finally {
            for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
        }
    }

    test("uses the GA host and derives the token URL from it", () => {
        const c = fresh({ JAMF_PLATFORM_REGION: undefined, JAMF_PLATFORM_URL: undefined });
        assert.equal(c.platformClient.defaults.baseURL, "https://us.api.jamfcloud.com");
        assert.equal(c.envPlatformClient.defaults.baseURL, "https://us.api.jamfcloud.com");
        assert.equal(c.platformTokenUrl, "https://us.api.jamfcloud.com/auth/token");
    });

    test("honours JAMF_PLATFORM_REGION", () => {
        const c = fresh({ JAMF_PLATFORM_REGION: "eu", JAMF_PLATFORM_URL: undefined });
        assert.equal(c.platformClient.defaults.baseURL, "https://eu.api.jamfcloud.com");
        assert.equal(c.platformTokenUrl, "https://eu.api.jamfcloud.com/auth/token");
    });

    test("ignores a JAMF_PLATFORM_URL that points at the retired apigw host", () => {
        const c = fresh({ JAMF_PLATFORM_REGION: undefined, JAMF_PLATFORM_URL: "https://us.apigw.jamf.com/auth/token" });
        assert.equal(c.platformTokenUrl, "https://us.api.jamfcloud.com/auth/token");
    });

    test("still honours any other JAMF_PLATFORM_URL override", () => {
        const c = fresh({ JAMF_PLATFORM_URL: "https://example.invalid/auth/token" });
        assert.equal(c.platformTokenUrl, "https://example.invalid/auth/token");
    });

    test("tenant-only Gateway operations send X-Tenant-Id with no tenant in the path", async () => {
        const { c } = makeClient([]);
        const seen: any[] = [];
        c.platformClient = { get: async (p: string, cfg: any) => { seen.push([p, cfg.headers]); return { data: { results: [], totalCount: 0 } }; } };
        await c.getFilevaultStatusBulk(0, 200);
        assert.deepEqual(seen, [["/pro/v4/computers-inventory/filevault", { "X-Tenant-Id": "tenant-uuid" }]]);
    });

    test("Blueprints use the environment-scoped client with X-Environment-Id", async () => {
        const c = fresh({
            JAMF_PLATFORM_ENV_CLIENT_ID: "env-id",
            JAMF_PLATFORM_ENV_CLIENT_SECRET: "env-secret",
        });
        c.logger = { service: "jamf-api", info() {}, warn() {}, error() {}, debug() {} };
        c.mintPlatformToken = async () => ({ token: "env-token", expiresAt: Date.now() + 60_000 });
        const seen: string[] = [];
        process.env.JAMF_PLATFORM_ENVIRONMENT_ID = "env-uuid";
        try {
            c.envPlatformClient.get = async (p: string) => { seen.push(p); return { status: 200, data: { results: [], totalCount: 0 } }; };
            await c.getBlueprintComponents();
            await c.getBlueprints();
        } finally {
            delete process.env.JAMF_PLATFORM_ENVIRONMENT_ID;
        }
        assert.deepEqual(seen, ["/blueprints/v1/blueprint-components", "/blueprints/v1/blueprints"]);
        assert.equal(c.envPlatformClient.defaults.headers.common["X-Environment-Id"], "env-uuid");
        assert.equal(c.envPlatformClient.defaults.headers.common["Authorization"], "Bearer env-token");
    });

    test("Blueprints error clearly when the environment-scoped credential is missing", async () => {
        const c = fresh({ JAMF_PLATFORM_ENV_CLIENT_ID: undefined, JAMF_PLATFORM_ENV_CLIENT_SECRET: undefined, JAMF_PLATFORM_ENVIRONMENT_ID: undefined });
        await assert.rejects(() => c.getBlueprints(), /JAMF_PLATFORM_ENV_CLIENT_ID/);
    });
});

describe("upsertBlueprint diff", () => {
    const live = {
        id: "bp-1", description: "d", scope: { deviceGroups: ["g2", "g1"] }, deploymentState: { state: "DEPLOYED" },
        steps: [{ name: "Gatekeeper", activationPredicate: null, components: [{ identifier: "com.jamf.ddm-configuration-profile",
            configuration: { payloadDisplayName: "x", payloadContent: [{ payloadType: "com.apple.systempolicy.control",
                payloadUUID: "U", payloadIdentifier: "U", payloadVersion: 1, payloadOrganization: "JAMF Software",
                payloadDisplayName: "System Policy Control", EnableAssessment: true, AllowIdentifiedDevelopers: true }] } }] }],
    };
    const steps = (keys: Record<string, unknown>) => [{ name: "Gatekeeper", components: [{ identifier: "com.jamf.ddm-configuration-profile",
        configuration: { payloadContent: [{ payloadType: "com.apple.systempolicy.control", ...keys }] } }] }];
    function client() {
        const { c } = makeClient([]);
        c.resolveBlueprint = async () => live;
        c.resolveDeviceGroupIds = async (g: string[]) => g;
        return c;
    }

    test("an unchanged blueprint shows no changes despite server-filled keys", async () => {
        const r = await client().upsertBlueprint({ name: "x", description: "d", deviceGroups: ["g1", "g2"],
            steps: steps({ EnableAssessment: true, AllowIdentifiedDevelopers: true }), dryRun: true });
        assert.deepEqual(Object.keys(r.changes), []);
    });

    test("removing a payload key is a change", async () => {
        const r = await client().upsertBlueprint({ name: "x", steps: steps({ EnableAssessment: true }), dryRun: true });
        assert.deepEqual(Object.keys(r.changes), ["steps"]);
    });

    test("dryRun never writes", async () => {
        const c = client();
        c.envPlatformClient = { patch: async () => { throw new Error("wrote"); } };
        const r = await c.upsertBlueprint({ name: "x", description: "new", dryRun: true });
        assert.deepEqual(Object.keys(r.changes), ["description"]);
    });

    test("delete refuses a deployed blueprint", async () => {
        await assert.rejects(() => client().deleteBlueprint("x"), /jamf_undeploy_blueprint/);
    });
});
