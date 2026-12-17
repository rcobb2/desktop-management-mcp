/**
 * Integration test suite for JamfClient (node:test, no extra deps).
 *
 * Reads credentials from local.settings.json automatically.
 * Destructive / write operations are skipped unless JAMF_TEST_WRITE=1 is set.
 *
 * Run:  npm test
 */

import { test, describe, before } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { JamfClient } from "../src/jamf/jamf-api.js";

function requireEnv(name: string): string {
    const v = process.env[name];
    if (!v) throw new Error(`${name} environment variable is required`);
    return v;
}

// ── Test constants ────────────────────────────────────────────────────────────
const WRITE_ENABLED = process.env.JAMF_TEST_WRITE === "1";
const TEST_COMPUTER_NAME   = requireEnv("TEST_COMPUTER_NAME");
const TEST_COMPUTER_SERIAL = requireEnv("TEST_COMPUTER_SERIAL");
const TEST_USER_EMAIL      = requireEnv("TEST_USER_EMAIL");

// ── Helpers ───────────────────────────────────────────────────────────────────
function skipWrite(name: string, fn: (t?: any) => Promise<void>) {
    if (WRITE_ENABLED) {
        return test(name, fn);
    }
    return test(`[SKIP - set JAMF_TEST_WRITE=1 to enable] ${name}`, { skip: true }, fn);
}

function isPermissionOrNotFound(err: unknown): boolean {
    const msg = String(err instanceof Error ? err.message : err);
    return /40[134]|not found|permission denied/i.test(msg);
}

function permissionAwareTest(name: string, fn: () => Promise<void>) {
    return test(name, async (t) => {
        try {
            await fn();
        } catch (err) {
            if (isPermissionOrNotFound(err)) {
                t.diagnostic(`Skipping — API client lacks permission or endpoint unavailable: ${(err as Error).message}`);
                return;
            }
            throw err;
        }
    });
}

// Jamf Platform API tools need separate account.jamf.com Integration credentials from
// JAMF_CLIENT_ID/SECRET — optional in this environment, hence the early-return rather than a
// hard requireEnv() at module load. Tenant-scoped (bulk FileVault, deletes) vs.
// environment-scoped (Compliance Benchmarks, Blueprints).
function hasPlatformGateway(): boolean {
    return !!(
        process.env.JAMF_PLATFORM_CLIENT_ID &&
        process.env.JAMF_PLATFORM_CLIENT_SECRET &&
        process.env.JAMF_PLATFORM_TENANT_ID
    );
}

function hasPlatformEnvironment(): boolean {
    return !!(
        process.env.JAMF_PLATFORM_ENV_CLIENT_ID &&
        process.env.JAMF_PLATFORM_ENV_CLIENT_SECRET &&
        process.env.JAMF_PLATFORM_ENVIRONMENT_ID
    );
}

// ── Suite ─────────────────────────────────────────────────────────────────────
describe("JamfClient", () => {
    let client: JamfClient;

    before(() => {
        client = new JamfClient();
    });

    // ── Computer inventory (read) ─────────────────────────────────────────────
    describe("Computer inventory", () => {

        test("list computers returns paginated results with serial and OS", async () => {
            const data = await client.getComputersByAssetTag(undefined, 0, 5);
            assert.ok(data.totalCount > 0, "totalCount should be > 0");
            assert.ok(Array.isArray(data.results), "results should be an array");
            assert.ok(data.results.length > 0, "should return at least one computer");

            const c = data.results[0];
            assert.ok(typeof c.name === "string" && c.name.length > 0, "name should be a non-empty string");
            assert.ok(typeof c.serialNumber === "string" && c.serialNumber.length > 0, "serialNumber should be populated");
            assert.ok(typeof c.osVersion === "string" && c.osVersion.length > 0, "osVersion should be populated");
            assert.ok(typeof c.model === "string" && c.model.length > 0, "model should be populated");
        });

        test("list computers filtered by asset tag returns matching subset", async () => {
            const all = await client.getComputersByAssetTag(undefined, 0, 5);
            const firstTag = all.results.find((c: any) => c.assetTag)?.assetTag;
            if (!firstTag) {
                // no asset tags in env — just verify empty filter works
                const noTag = await client.getComputersByAssetTag("", 0, 5);
                assert.ok(Array.isArray(noTag.results));
                return;
            }
            const filtered = await client.getComputersByAssetTag(firstTag, 0, 10);
            assert.ok(filtered.results.every((c: any) => c.assetTag === firstTag), "all results should match the asset tag");
        });

        test("get computer by name returns full inventory detail", async () => {
            const data = await client.getComputerByName(TEST_COMPUTER_NAME);
            assert.ok(data.totalCount === 1, `should find exactly one computer named "${TEST_COMPUTER_NAME}"`);
            const c: any = data.results[0];
            assert.ok(c.general?.name, "general.name should be present");
            assert.ok(c.hardware, "hardware section should be present");
            assert.ok(c.operatingSystem, "operatingSystem section should be present");
        });

        test("get computer by name returns empty for unknown name", async () => {
            const data = await client.getComputerByName("DOES-NOT-EXIST-XYZ-999");
            assert.equal(data.totalCount, 0);
            assert.deepEqual(data.results, []);
        });

        test("get computer by serial returns full inventory detail", async () => {
            const data = await client.getComputerBySerial(TEST_COMPUTER_SERIAL);
            assert.ok(data.totalCount === 1, `should find exactly one computer with serial "${TEST_COMPUTER_SERIAL}"`);
            const c: any = data.results[0];
            assert.ok(c.hardware?.serialNumber === TEST_COMPUTER_SERIAL, "serialNumber should match");
        });

        test("get computer by serial returns empty for unknown serial", async () => {
            const data = await client.getComputerBySerial("XXXXXXXXXXXX");
            assert.equal(data.totalCount, 0);
        });

        test("get computers by user returns results for known user", async () => {
            const data = await client.getComputersByUserIdentifier(TEST_USER_EMAIL);
            assert.ok(typeof data.totalCount === "number");
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                const c: any = data.results[0];
                assert.ok(typeof c.name === "string", "each result should have a name");
            }
        });

        test("get computers by user returns empty for unknown user", async () => {
            const data = await client.getComputersByUserIdentifier("nobody@nowhere-fake-domain-xyz.edu");
            assert.equal(data.totalCount, 0);
            assert.deepEqual(data.results, []);
        });

        test("get FileVault status by serial returns disk encryption data", async () => {
            const data: any = await client.getFilevaultStatus(TEST_COMPUTER_SERIAL);
            assert.ok(data !== null, "should return data for known serial");
            assert.ok(data.name, "should include computer name");
            assert.ok(data.diskEncryption !== undefined, "diskEncryption section should be present");
        });

        // Routes through the Jamf Platform API Gateway (JAMF_PLATFORM_* env vars), a
        // separate credential from JAMF_CLIENT_ID/SECRET — confirmed live 2026-07-29 to
        // have the 'View Disk Encryption Recovery Key' privilege the tenant's own API
        // client lacks. Early-returns (not t.skip()) if the Platform Gateway credential
        // isn't configured in this environment, same convention as the Compliance
        // Benchmarks/Blueprints tests below.
        permissionAwareTest("list bulk FileVault status returns paginated totalCount/results", async () => {
            if (!hasPlatformGateway()) return;
            const data: any = await client.getFilevaultStatusBulk(0, 5);
            assert.equal(typeof data.totalCount, "number");
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.ok(data.results[0].computerId !== undefined);
                assert.ok("individualRecoveryKeyValidityStatus" in data.results[0]);
            }
        });
    });

    // ── Mobile devices ────────────────────────────────────────────────────────
    describe("Mobile devices", () => {

        test("get mobile device by name returns empty for unknown device", async () => {
            const data = await client.getMobileDeviceByName("DOES-NOT-EXIST-DEVICE-XYZ");
            assert.equal(data.totalCount, 0);
            assert.deepEqual(data.results, []);
        });
    });

    // ── Groups ────────────────────────────────────────────────────────────────
    describe("Groups", () => {

        test("list smart computer groups returns array with id and name", async () => {
            const data = await client.getSmartComputerGroups();
            const groups: any[] = Array.isArray(data) ? data : (data as any).results ?? [];
            assert.ok(groups.length > 0, "should have at least one smart computer group");
            assert.ok(groups[0].id !== undefined, "group should have an id");
            assert.ok(typeof groups[0].name === "string", "group should have a name");
        });

        test("list smart mobile device groups returns array", async () => {
            const data = await client.getSmartMobileDeviceGroups();
            const groups: any[] = Array.isArray(data) ? data : (data as any).results ?? [];
            assert.ok(Array.isArray(groups), "should return an array");
        });

        test("list static computer groups returns only non-smart groups", async () => {
            const data = await client.getStaticComputerGroups();
            assert.ok(typeof data.totalCount === "number");
            assert.ok(Array.isArray(data.computerGroups));
            // All returned groups should be static (not smart)
            for (const g of data.computerGroups) {
                assert.ok(!g.isSmart, `group "${g.name}" should not be a smart group`);
            }
        });

        test("get smart group members by id returns member list", async () => {
            const groups = await client.getSmartComputerGroups();
            const list: any[] = Array.isArray(groups) ? groups : (groups as any).results ?? [];
            if (list.length === 0) return;

            // Pick a small group (≤10 members) to avoid the N+1 problem at scale
            const small = list.find((g: any) => (g.memberCount ?? 999) <= 10);
            if (!small) {
                // All groups are large — just verify the method exists and returns the right shape
                // by calling a group with memberCount 0 if any
                const empty = list.find((g: any) => g.memberCount === 0);
                if (!empty) return;
                const data = await client.getSmartComputerGroupMembers(String(empty.id));
                assert.ok(typeof data.totalCount === "number");
                assert.ok(Array.isArray(data.members));
                return;
            }
            const data = await client.getSmartComputerGroupMembers(String(small.id));
            assert.ok(typeof data.totalCount === "number");
            assert.ok(Array.isArray(data.members));
        });
    });

    // ── Policies ──────────────────────────────────────────────────────────────
    describe("Policies", () => {

        test("list policies returns results with id and name", async () => {
            const data = await client.getPolicies(undefined, 0, 10);
            assert.ok(data.totalCount > 0, "should have policies");
            assert.ok(data.results.length > 0, "should return results");
            assert.ok(data.results[0].id !== undefined, "policy should have an id");
            assert.ok(typeof data.results[0].name === "string", "policy should have a name");
        });

        test("list policies filtered by name returns matching subset", async () => {
            const all = await client.getPolicies(undefined, 0, 10);
            if (all.results.length === 0) return;
            const firstName: string = all.results[0].name;
            const fragment = firstName.slice(0, 4);
            const filtered = await client.getPolicies(fragment, 0, 50);
            assert.ok(filtered.results.every((p: any) =>
                p.name.toLowerCase().includes(fragment.toLowerCase())
            ), "all results should match the name filter");
        });

        test("get policy detail returns full policy object", async () => {
            const list = await client.getPolicies(undefined, 0, 1);
            if (list.results.length === 0) return;
            const policyId = String(list.results[0].id);
            const policy: any = await client.getPolicyDetail(policyId);
            assert.ok(policy, "should return a policy");
            assert.ok(policy.general?.id !== undefined || policy.id !== undefined, "policy should have an id");
            assert.ok(policy.general?.name ?? policy.name, "policy should have a name");
        });

        test("get policy detail throws for unknown id", async () => {
            await assert.rejects(
                () => client.getPolicyDetail("999999999"),
                /not found|404/i
            );
        });
    });

    // ── Computer policy logs ──────────────────────────────────────────────────
    describe("Computer policy logs", () => {

        test("get computer policy logs returns entries sorted most-recent-first", async () => {
            const data = await client.getComputerPolicyLogs(TEST_COMPUTER_NAME, { limit: 10 });
            assert.ok(Array.isArray(data.logs), "logs should be an array");
            assert.ok(data.summary.totalLogs >= data.logs.length, "totalLogs should be >= returned logs");
            for (let i = 1; i < data.logs.length; i++) {
                assert.ok(
                    (data.logs[i - 1].date_completed_epoch ?? 0) >= (data.logs[i].date_completed_epoch ?? 0),
                    "logs should be sorted by date_completed_epoch descending"
                );
            }
        });

        test("get computer policy logs filtered by status narrows results", async () => {
            const all = await client.getComputerPolicyLogs(TEST_COMPUTER_NAME, { limit: 50 });
            if (all.logs.length === 0) return;
            const status = all.logs[0].status;
            const filtered = await client.getComputerPolicyLogs(TEST_COMPUTER_NAME, { status, limit: 50 });
            assert.ok(filtered.logs.every((l: any) => l.status === status), "all results should match the status filter");
        });

        test("get computer policy logs throws for unknown computer", async () => {
            await assert.rejects(
                () => client.getComputerPolicyLogs("zzz-definitely-not-a-real-computer-name"),
                /not found/i
            );
        });
    });

    // ── Policy fleet status ───────────────────────────────────────────────────
    describe("Policy fleet status", () => {

        test("get policy fleet status caps checked computers and reports droppedCount", async (t: any) => {
            const fixtureName = process.env.TEST_POLICY_NAME;
            if (!fixtureName) {
                t.skip("set TEST_POLICY_NAME to a policy name that already exists in JAMF Pro to exercise this test");
                return;
            }
            const data: any = await client.getPolicyFleetStatus(fixtureName, { maxComputers: 3 });
            if (data.allComputers) {
                assert.equal(data.computers.length, 0, "an All Computers policy should refuse to enumerate");
                return;
            }
            assert.ok(data.summary.checked <= 3, "checked should respect maxComputers");
            assert.equal(data.summary.checked, data.computers.length, "checked count should match returned computers");
            assert.equal(
                data.summary.totalTargeted - data.summary.checked,
                data.summary.droppedCount,
                "droppedCount should account for the remainder"
            );
        });

        test("get policy fleet status throws for unknown policy", async () => {
            await assert.rejects(
                () => client.getPolicyFleetStatus("zzz-definitely-not-a-real-policy-name"),
                /not found/i
            );
        });
    });

    // ── Configuration profiles ────────────────────────────────────────────────
    describe("Configuration profiles", () => {

        permissionAwareTest("list configuration profiles returns results", async () => {
            const data = await client.getComputerConfigurationProfiles();
            assert.ok(typeof data.totalCount === "number");
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.ok(data.results[0].id !== undefined, "profile should have an id");
                assert.ok(typeof data.results[0].name === "string", "profile should have a name");
            }
        });

        permissionAwareTest("list configuration profiles filtered by name", async () => {
            const all = await client.getComputerConfigurationProfiles();
            if (all.results.length === 0) return;
            const fragment = all.results[0].name.slice(0, 3);
            const filtered = await client.getComputerConfigurationProfiles(fragment);
            assert.ok(filtered.results.every((p: any) =>
                p.name.toLowerCase().includes(fragment.toLowerCase())
            ), "all results should match the name filter");
        });

        permissionAwareTest("get configuration profile detail by id and by name", async () => {
            const all = await client.getComputerConfigurationProfiles();
            if (all.results.length === 0) return;
            const target = all.results[0];
            const byId = await client.getConfigurationProfileDetail(String(target.id));
            assert.equal(byId.general.id, target.id);
            assert.ok(typeof byId.general.payloads === "string", "payloads should be a string");
            const byName = await client.getConfigurationProfileDetail(target.name);
            assert.equal(byName.general.id, target.id);
        });

        permissionAwareTest("get configuration profile detail throws for unknown profile", async () => {
            await assert.rejects(
                () => client.getConfigurationProfileDetail("zzz-definitely-not-a-real-profile"),
                /not found/i
            );
        });

        // Config profile create/update deliberately does NOT create-then-delete (no delete tool/permission
        // established for this object type, matching the script/smart-group/policy precedent above) — looks
        // for a pre-existing, manually-created fixture by name and only exercises the update-in-place path.
        // Also NOT YET CONFIRMED LIVE for the write path itself (see CLAUDE.md) — this is the first live check.
        skipWrite("upsert configuration profile updates a pre-existing fixture in place", async (t: any) => {
            const fixtureName = process.env.TEST_CONFIG_PROFILE_NAME;
            if (!fixtureName) {
                t.skip("set TEST_CONFIG_PROFILE_NAME to a configuration profile name that already exists in JAMF Pro to exercise this test");
                return;
            }
            const before = await client.getConfigurationProfileDetail(fixtureName);
            const result = await client.upsertConfigurationProfile({
                name: fixtureName,
                payload: before.general.payloads,
                description: before.general.description ?? "",
            });
            assert.equal(result.action, "updated");
            assert.equal(result.id, String(before.general.id));
        });

        // Fully self-cleaning (unlike the fixture-based update test above) — this profile
        // is unscoped (no target groups), so it never reaches a real Mac. Doubles as the
        // first live confirmation of both the create-path write (previously NOT YET
        // CONFIRMED LIVE per CLAUDE.md) and the new delete path (gap #24). Delete requires
        // the Platform Gateway (see deleteConfigurationProfile's doc comment) — skip rather
        // than create an orphaned profile if it isn't configured in this environment.
        skipWrite("create then delete a configuration profile cleans up fully", async (t: any) => {
            if (!hasPlatformGateway()) {
                t.skip("requires JAMF_PLATFORM_* env vars (Gateway) for the delete path");
                return;
            }
            const testName = `zzz-test-config-profile-${Date.now()}`;
            const payload = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array/>
  <key>PayloadDisplayName</key>
  <string>${testName}</string>
  <key>PayloadIdentifier</key>
  <string>edu.colgate.mcp.test.${Date.now()}</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${randomUUID()}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>`;
            const created = await client.upsertConfigurationProfile({ name: testName, payload });
            assert.equal(created.action, "created");

            const deleted = await client.deleteConfigurationProfile(created.id);
            assert.equal(deleted.success, true);

            await assert.rejects(
                () => client.getConfigurationProfileDetail(created.id),
                /not found/i
            );
        });
    });

    // ── Patch policies ────────────────────────────────────────────────────────
    describe("Patch policies", () => {

        permissionAwareTest("list patch policies returns response", async () => {
            const data = await client.getPatchPolicies(0, 10);
            assert.ok(data !== null && data !== undefined);
            assert.ok(Array.isArray((data as any).results ?? []));
        });
    });

    // ── Scripts and packages ──────────────────────────────────────────────────
    describe("Scripts and packages", () => {

        test("list scripts returns results with id and name", async () => {
            const data = await client.getScripts(undefined, 0, 10);
            const scripts: any[] = (data as any).scripts ?? (data as any).results ?? [];
            if (scripts.length > 0) {
                assert.ok(scripts[0].id !== undefined, "script should have an id");
                assert.ok(typeof scripts[0].name === "string", "script should have a name");
            }
        });

        test("list scripts filtered by name returns matching subset", async () => {
            const all = await client.getScripts(undefined, 0, 10);
            const scripts: any[] = (all as any).scripts ?? (all as any).results ?? [];
            if (scripts.length === 0) return;
            const fragment = scripts[0].name.slice(0, 4);
            const filtered = await client.getScripts(fragment, 0, 100);
            const filteredScripts: any[] = (filtered as any).scripts ?? (filtered as any).results ?? [];
            assert.ok(filteredScripts.every((s: any) =>
                s.name.toLowerCase().includes(fragment.toLowerCase())
            ), "all results should match the name filter");
        });

        test("list packages returns results", async () => {
            const data = await client.getPackages(undefined, 0, 10);
            const packages: any[] = (data as any).packages ?? (data as any).results ?? [];
            if (packages.length > 0) {
                assert.ok(packages[0].id !== undefined, "package should have an id");
            }
        });

        // Regression test: getPackages/getScripts used to fetch only the caller's
        // requested page before filtering by name, silently missing matches that sat
        // beyond that page — confirmed live with a real tenant's 110-package catalog
        // and the tool's default page-size of 100.
        test("list packages filtered by name finds matches beyond the first default-size page", async () => {
            const all = await client.getPackages(undefined, 0, 200);
            const packages: any[] = (all as any).results ?? [];
            if (packages.length < 101) return;
            const target = packages[100];
            const filtered = await client.getPackages(target.packageName, 0, 100);
            const filteredPackages: any[] = (filtered as any).results ?? [];
            assert.ok(
                filteredPackages.some((p: any) => p.id === target.id),
                "name search should find packages beyond the first default-size page"
            );
        });

        test("get script by id and by name returns scriptContents", async () => {
            const data = await client.getScripts(undefined, 0, 1);
            const scripts: any[] = (data as any).results ?? [];
            if (scripts.length === 0) return;
            const target = scripts[0];
            const byId = await client.getScript(String(target.id));
            assert.equal(byId.name, target.name);
            assert.ok(typeof byId.scriptContents === "string", "scriptContents should be a string");
            const byName = await client.getScript(target.name);
            assert.equal(String(byName.id), String(target.id));
        });

        test("get script throws for unknown script", async () => {
            await assert.rejects(
                () => client.getScript("zzz-definitely-not-a-real-script"),
                /not found/i
            );
        });

        test("list scripts filtered by name finds matches beyond the first default-size page", async () => {
            const all = await client.getScripts(undefined, 0, 200);
            const scripts: any[] = (all as any).results ?? [];
            if (scripts.length < 101) return;
            const target = scripts[100];
            const filtered = await client.getScripts(target.name, 0, 100);
            const filteredScripts: any[] = (filtered as any).results ?? [];
            assert.ok(
                filteredScripts.some((s: any) => s.id === target.id),
                "name search should find scripts beyond the first default-size page"
            );
        });
    });

    // ── Reference data ────────────────────────────────────────────────────────
    describe("Reference data", () => {

        test("list sites returns array with id and name", async () => {
            const data = await client.getSites();
            const sites: any[] = Array.isArray(data) ? data : (data as any).results ?? [];
            if (sites.length > 0) {
                assert.ok(sites[0].id !== undefined);
                assert.ok(typeof sites[0].name === "string");
            }
        });

        permissionAwareTest("list departments returns results", async () => {
            const data = await client.getDepartments();
            assert.ok(data !== null);
            const depts: any[] = (data as any).results ?? [];
            if (depts.length > 0) {
                assert.ok(depts[0].id !== undefined);
                assert.ok(typeof depts[0].name === "string");
            }
        });

        permissionAwareTest("list categories returns results with name and priority", async () => {
            const data = await client.getCategories(0, 10);
            assert.ok(data !== null);
            const cats: any[] = (data as any).results ?? [];
            if (cats.length > 0) {
                assert.ok(cats[0].id !== undefined);
                assert.ok(typeof cats[0].name === "string");
            }
        });
    });

    // ── SSO settings and Self Service branding ───────────────────────────────
    // Closes gaps #22/#23 from MCP_TOOL_GAPS.md — permissionAwareTest treats a 403 as a
    // skip since it's unconfirmed whether this tenant's API client (direct or, if
    // configured, Platform Gateway) has "Read SSO Settings"/"Read Self Service Branding
    // Configuration" — same posture as every other permission-gated read in this file.
    describe("SSO settings and Self Service branding", () => {

        permissionAwareTest("get SSO settings returns configuration type and enabled flags", async () => {
            const data: any = await client.getSsoSettings();
            assert.ok(typeof data.ssoEnabled === "boolean");
            assert.ok(typeof data.configurationType === "string");
        });

        permissionAwareTest("get Self Service macOS branding returns paginated results", async () => {
            const data = await client.getSelfServiceBranding();
            assert.ok(typeof data.totalCount === "number");
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.ok(data.results[0].id !== undefined);
            }
        });
    });

    // ── Enrollment ────────────────────────────────────────────────────────────
    describe("Enrollment", () => {

        test("list inventory preload returns paginated response", async () => {
            const data = await client.getInventoryPreload(0, 5);
            assert.ok(data !== null);
            assert.ok(Array.isArray((data as any).results ?? []));
        });

        permissionAwareTest("list prestage configs returns prestage objects", async () => {
            const data = await client.getPrestageAssignments();
            assert.ok(data !== null);
            const prestages: any[] = (data as any).results ?? [];
            if (prestages.length > 0) {
                assert.ok(prestages[0].id !== undefined);
            }
        });
    });

    // ── Auth / Disk Encryption / App Installers ──────────────────────────────
    describe("Auth, Disk Encryption Configurations, and App Installers", () => {

        permissionAwareTest("getAuthDetails returns account identity and privilegesBySite", async () => {
            const data: any = await client.getAuthDetails();
            assert.ok(data.account !== undefined);
            assert.equal(typeof data.account.username, "string");
            assert.ok(data.account.privilegesBySite !== undefined && typeof data.account.privilegesBySite === "object");
        });

        permissionAwareTest("list disk encryption configurations returns id/name pairs", async () => {
            const data = await client.getDiskEncryptionConfigurations();
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.ok(data.results[0].id !== undefined);
                assert.equal(typeof data.results[0].name, "string");
            }
        });

        permissionAwareTest("list app installer titles returns titleName/id/publisher", async () => {
            const data: any = await client.getAppInstallerTitles(0, 10);
            const titles: any[] = data.results ?? [];
            if (titles.length > 0) {
                assert.equal(typeof titles[0].id, "string");
                assert.equal(typeof titles[0].titleName, "string");
            }
        });

        permissionAwareTest("list app installer deployments returns name/enabled/computerStatuses", async () => {
            const data: any = await client.listAppInstallerDeployments(0, 10);
            const deployments: any[] = data.results ?? [];
            if (deployments.length > 0) {
                assert.equal(typeof deployments[0].id, "string");
                assert.equal(typeof deployments[0].name, "string");
                assert.equal(typeof deployments[0].enabled, "boolean");
            }
        });

        permissionAwareTest("get app installer deployment detail returns flat *Id fields and nested notificationSettings", async () => {
            const list: any = await client.listAppInstallerDeployments(0, 1);
            const first = list.results?.[0];
            if (!first) return; // nothing deployed on this tenant yet — nothing to fetch detail for
            const detail: any = await client.getAppInstallerDeploymentDetail(String(first.id));
            assert.equal(detail.id, String(first.id));
            assert.ok("appTitleId" in detail);
            assert.ok("smartGroupId" in detail);
            assert.ok("categoryId" in detail);
            assert.ok(detail.notificationSettings !== undefined && typeof detail.notificationSettings === "object");
        });
    });

    // ── Write operations (skipped unless JAMF_TEST_WRITE=1) ──────────────────
    describe("Write operations", () => {

        skipWrite("update computer record and restore original values", async () => {
            // Read current values first
            const before = await client.getComputerBySerial(TEST_COMPUTER_SERIAL);
            const loc: any = before.results[0]?.userAndLocation ?? {};

            const originalRoom = loc.room ?? "";
            const testRoom = `test-${Date.now()}`;

            // Write a test value
            const update = await client.updateComputerRecord(TEST_COMPUTER_SERIAL, { room: testRoom });
            assert.ok(update.success);

            // Restore original value
            await client.updateComputerRecord(TEST_COMPUTER_SERIAL, { room: originalRoom });
        });

        skipWrite("flush pending MDM commands from test computer", async () => {
            const result = await client.flushComputerMdmCommands(TEST_COMPUTER_SERIAL, "Pending");
            assert.ok(result.success === true);
        });

        // The API client's role has Create/Update but not Delete permission for
        // scripts, smart groups, or policies (confirmed live against the real
        // tenant) — a test that creates a new one of these would leave it behind
        // permanently. So unlike the package test below, these look for a
        // pre-existing fixture (created once, manually, via the corresponding MCP
        // tool or the JAMF Pro UI) and only exercise the update-in-place path,
        // skipping gracefully if the named fixture doesn't exist yet.

        skipWrite("upsert script updates a pre-existing fixture in place", async (t: any) => {
            const fixtureName = process.env.TEST_SCRIPT_NAME;
            if (!fixtureName) {
                t.skip("set TEST_SCRIPT_NAME to a script name that already exists in JAMF Pro to exercise this test");
                return;
            }
            const found = await client.getScripts(fixtureName, 0, 200);
            const existing = found.results.find((s: any) => s.name === fixtureName);
            if (!existing) {
                t.skip(`no script named "${fixtureName}" exists yet — create one once via jamf_create_script`);
                return;
            }
            const updated = await client.upsertScript({
                name: fixtureName,
                scriptContents: `#!/bin/sh\necho test-${Date.now()}\n`,
            });
            assert.equal(updated.action, "updated");
            assert.equal(updated.id, String(existing.id));
        });

        skipWrite("upsert application smart group updates a pre-existing fixture in place", async (t: any) => {
            const fixtureName = process.env.TEST_SMART_GROUP_NAME;
            if (!fixtureName) {
                t.skip("set TEST_SMART_GROUP_NAME to a smart group name that already exists in JAMF Pro to exercise this test");
                return;
            }
            const smart = await client.getSmartComputerGroups();
            const groups: any[] = Array.isArray(smart) ? smart : (smart as any).results ?? [];
            const existing = groups.find((g: any) => g.name === fixtureName);
            if (!existing) {
                t.skip(`no smart group named "${fixtureName}" exists yet — create one once via jamf_create_smart_group`);
                return;
            }
            const updated = await client.upsertApplicationSmartGroup({
                name: fixtureName,
                applicationTitle: "zzz-test-app.app",
                applicationVersion: `test-${Date.now()}`,
            });
            assert.equal(updated.action, "updated");
            assert.equal(updated.id, String(existing.id));
        });

        // No delete privilege exists for this object type either (confirmed live —
        // same as scripts/policies/smart groups above), so this follows the same
        // pre-existing-fixture upsert-in-place pattern rather than create-then-
        // clean-up. This session created "zzz-test-disk-encryption-config-schema-check"
        // for exactly this purpose and left it in place.
        skipWrite("upsert disk encryption configuration updates a pre-existing fixture in place", async (t: any) => {
            const fixtureName = process.env.TEST_DISK_ENCRYPTION_CONFIG_NAME;
            if (!fixtureName) {
                t.skip("set TEST_DISK_ENCRYPTION_CONFIG_NAME to a Disk Encryption Configuration name that already exists to exercise this test");
                return;
            }
            const found = await client.getDiskEncryptionConfigurations();
            const existing = found.results.find((c: any) => c.name === fixtureName);
            if (!existing) {
                t.skip(`no Disk Encryption Configuration named "${fixtureName}" exists yet — create one once via jamf_create_disk_encryption_configuration`);
                return;
            }
            const updated = await client.upsertDiskEncryptionConfiguration({
                name: fixtureName,
                fileVaultEnabledUsers: "Current or Next User",
            });
            assert.equal(updated.action, "updated");
            assert.equal(updated.id, String(existing.id));
        });

        skipWrite("update policy scope toggles enabled state and restores it", async (t: any) => {
            const fixtureName = process.env.TEST_POLICY_NAME;
            if (!fixtureName) {
                t.skip("set TEST_POLICY_NAME to a policy name that already exists in JAMF Pro to exercise this test");
                return;
            }
            const found = await client.getPolicies(fixtureName, 0, 200);
            const existing = found.results.find((p: any) => p.name === fixtureName);
            if (!existing) {
                t.skip(`no policy named "${fixtureName}" exists yet — create one once via jamf_create_policy`);
                return;
            }
            const originalDetail = await client.getPolicyDetail(String(existing.id));
            const originalEnabled: boolean = originalDetail.general.enabled;

            const flipped = await client.updatePolicyScope(fixtureName, { enabled: !originalEnabled });
            assert.equal(flipped.enabled, !originalEnabled);

            const restored = await client.updatePolicyScope(fixtureName, { enabled: originalEnabled });
            assert.equal(restored.enabled, originalEnabled);
        });

        // Confirmed live (Jamf Pro 11.29.1, against policy ID 1 "Update Inventory"):
        // frequency changes DO apply, but with several seconds of eventual-consistency
        // lag — updatePolicyScope polls (up to ~12s) before reporting frequencyChangeFailed,
        // so this asserts that polling actually converges rather than false-failing.
        skipWrite("update policy scope changes frequency (with eventual-consistency polling) and restores it", async (t: any) => {
            const fixtureName = process.env.TEST_POLICY_NAME;
            if (!fixtureName) {
                t.skip("set TEST_POLICY_NAME to a policy name that already exists in JAMF Pro to exercise this test");
                return;
            }
            const found = await client.getPolicies(fixtureName, 0, 200);
            const existing = found.results.find((p: any) => p.name === fixtureName);
            if (!existing) {
                t.skip(`no policy named "${fixtureName}" exists yet — create one once via jamf_create_policy`);
                return;
            }
            const originalDetail = await client.getPolicyDetail(String(existing.id));
            const originalFrequency: string = originalDetail.general.frequency;
            const testFrequency = originalFrequency === "Once every day" ? "Once every week" : "Once every day";

            const changed = await client.updatePolicyScope(fixtureName, { frequency: testFrequency });
            assert.equal(changed.frequency, testFrequency);
            assert.equal(changed.frequencyChangeFailed, false);

            const restored = await client.updatePolicyScope(fixtureName, { frequency: originalFrequency });
            assert.equal(restored.frequency, originalFrequency);
            assert.equal(restored.frequencyChangeFailed, false);
        });

        // Deliberately a SEPARATE fixture from TEST_POLICY_NAME above: upsertPolicy
        // (unlike updatePolicyScope) replaces general/scope/self_service/packages/
        // scripts/maintenance/disk_encryption/user_interaction wholesale, so running
        // it against a real in-use policy fixture could wipe out its actual script/
        // package config. Point this at a disposable, disabled, empty-scoped policy
        // created for exactly this purpose (e.g. via jamf_create_policy with
        // enabled=false, targetGroupNames=["<a zero-member smart group>"]) — this
        // session used "zzz-test-disk-encryption-schema-check" scoped to
        // "All Testing - SITE", left in place since policies can't be deleted by
        // this API client's role.
        skipWrite("upsert policy applies disk_encryption and user_interaction sections", async (t: any) => {
            const fixtureName = process.env.TEST_DISK_ENCRYPTION_POLICY_NAME;
            if (!fixtureName) {
                t.skip("set TEST_DISK_ENCRYPTION_POLICY_NAME to a disposable, disabled, empty-scoped policy name to exercise this test");
                return;
            }
            const found = await client.getPolicies(fixtureName, 0, 200);
            const existing = found.results.find((p: any) => p.name === fixtureName);
            if (!existing) {
                t.skip(`no policy named "${fixtureName}" exists yet — create one once via jamf_create_policy (disabled, scoped to an empty group)`);
                return;
            }

            const configs = await client.getDiskEncryptionConfigurations();
            if (configs.results.length === 0) {
                t.skip("no Disk Encryption Configurations exist on this tenant to reference");
                return;
            }
            const configName = configs.results[0].name;

            // Confirmed live: reads immediately after a disk_encryption/user_interaction
            // write can be non-monotonic (flip between old/new) for up to ~60s — poll
            // until the value matches rather than trusting a single quick GET.
            async function pollUntil(id: string, predicate: (detail: any) => boolean, timeoutMs = 90000): Promise<any> {
                const start = Date.now();
                let detail = await client.getPolicyDetail(id);
                while (!predicate(detail) && Date.now() - start < timeoutMs) {
                    await new Promise((resolve) => setTimeout(resolve, 5000));
                    detail = await client.getPolicyDetail(id);
                }
                return detail;
            }

            // upsertPolicy replaces scope wholesale, so re-assert the fixture's own
            // scope on every call rather than letting it collapse to "all computers".
            const existingDetail = await client.getPolicyDetail(String(existing.id));
            const scopeGroupNames: string[] = (existingDetail.scope?.computer_groups ?? []).map((g: any) => g.name);

            const applied = await client.upsertPolicy({
                name: fixtureName,
                enabled: false,
                targetGroupNames: scopeGroupNames,
                diskEncryption: { action: "apply", configurationName: configName, authRestart: true },
                userInteraction: { messageStart: "integration-test-start", allowUserToDefer: false },
            });
            assert.equal(applied.action, "updated");

            const afterApply = await pollUntil(applied.id, (d) => d.user_interaction?.message_start === "integration-test-start");
            assert.equal(afterApply.disk_encryption.action, "apply");
            assert.equal(String(afterApply.disk_encryption.disk_encryption_configuration_id), String(configs.results[0].id));
            assert.equal(afterApply.disk_encryption.auth_restart, true);
            assert.equal(afterApply.user_interaction.message_start, "integration-test-start");
            assert.equal(afterApply.user_interaction.allow_users_to_defer, false);

            const remediated = await client.upsertPolicy({
                name: fixtureName,
                enabled: false,
                targetGroupNames: scopeGroupNames,
                diskEncryption: { action: "remediate", remediateKeyType: "Individual" },
            });
            assert.equal(remediated.action, "updated");

            const afterRemediate = await pollUntil(remediated.id, (d) => d.disk_encryption?.action === "remediate");
            assert.equal(afterRemediate.disk_encryption.action, "remediate");
            assert.equal(afterRemediate.disk_encryption.remediate_key_type, "Individual");
        });

        // Delete permission is confirmed present for App Installer deployments
        // (unlike scripts/policies/smart groups above) — confirmed live by
        // creating a real deployment (Adobe Photoshop 2026, disabled, scoped to
        // an empty smart group), updating it, then deleting it and confirming a
        // follow-up GET 404s. So this is fully self-cleaning, like the package
        // test below, rather than needing a pre-existing manual fixture.
        // Requires TEST_APP_INSTALLER_SMART_GROUP_NAME to point at a smart
        // group safe to scope a disabled test deployment to (e.g. one with
        // zero members) — deliberately not hardcoded, since group names are
        // tenant-specific data, unlike the catalog title name below (the App
        // Catalog is global across Jamf tenants, so "Google Chrome" is a safe
        // assumption).
        skipWrite("create, update, and delete an app installer deployment", async (t: any) => {
            const smartGroupName = process.env.TEST_APP_INSTALLER_SMART_GROUP_NAME;
            if (!smartGroupName) {
                t.skip("set TEST_APP_INSTALLER_SMART_GROUP_NAME to a smart group name (ideally zero members) to exercise this test");
                return;
            }
            const testName = `zzz-test-app-installer-${Date.now()}`;
            const created = await client.createAppInstallerDeployment({
                name: testName,
                appTitleName: "Google Chrome",
                smartGroupName,
                enabled: false,
                notificationInterval: 24,
                deadline: 7,
            });
            assert.equal(created.action, "created");

            try {
                const detail: any = await client.getAppInstallerDeploymentDetail(created.id);
                assert.equal(detail.enabled, false);
                assert.equal(detail.notificationSettings?.notificationInterval, 24);
                assert.equal(detail.notificationSettings?.deadline, 7);

                const updated = await client.updateAppInstallerDeployment(created.id, {
                    enabled: true,
                    notificationInterval: 48,
                    deadline: 3,
                });
                assert.equal(updated.id, created.id);

                const updatedDetail: any = await client.getAppInstallerDeploymentDetail(created.id);
                assert.equal(updatedDetail.enabled, true);
                assert.equal(updatedDetail.notificationSettings?.notificationInterval, 48);
                assert.equal(updatedDetail.notificationSettings?.deadline, 3);
            } finally {
                await client.deleteAppInstallerDeployment(created.id);
            }
        });

        // Package delete permission is confirmed present (unlike the three above),
        // so this one is fully self-cleaning — no manual fixture needed, just a
        // small file on disk and JAMF_PACKAGE_UPLOAD_DIR pointing at its directory.
        skipWrite("upsert package uploads a fixture file then cleans up", async (t: any) => {
            const fixturePath = process.env.TEST_PACKAGE_PATH;
            if (!fixturePath) {
                t.skip("set TEST_PACKAGE_PATH (and JAMF_PACKAGE_UPLOAD_DIR) to a small .pkg/.dmg file to exercise this test");
                return;
            }
            const testName = `zzz-test-package-${Date.now()}`;
            const created = await client.upsertPackage({ localFilePath: fixturePath, packageName: testName });
            assert.equal(created.action, "created");
            await client.deletePackage(created.id);
        });
    });

    // ── Compliance Benchmarks (Platform API, environment scope) ─────────
    // Confirmed live 2026-07-29 with a real account.jamf.com Integration credential —
    // real baselines catalog returned, and `{benchmarks: []}` for this tenant (no
    // benchmarks configured, not an error). Every test here early-returns (the
    // "if (!first) return;" convention, not t.skip() — permissionAwareTest's fn
    // signature has no `t` to call t.skip() with) if the Platform Gateway credential
    // isn't configured in this environment.
    describe("Compliance Benchmarks", () => {
        permissionAwareTest("list compliance baselines returns mSCP catalog", async () => {
            if (!hasPlatformEnvironment()) return;
            const data: any = await client.getComplianceBaselines();
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.equal(typeof data.results[0].baselineId, "string");
                assert.equal(typeof data.results[0].ruleCount, "number");
            }
        });

        permissionAwareTest("list compliance benchmarks returns this tenant's configured benchmarks", async () => {
            if (!hasPlatformEnvironment()) return;
            const data: any = await client.getComplianceBenchmarks();
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.equal(typeof data.results[0].id, "string");
                assert.equal(typeof data.results[0].title, "string");
            }
        });

        permissionAwareTest("get compliance benchmark detail returns rules and enforcement mode", async () => {
            if (!hasPlatformEnvironment()) return;
            const list: any = await client.getComplianceBenchmarks();
            const first = list.results?.[0];
            if (!first) return; // no benchmarks configured on this tenant to fetch detail for
            const detail: any = await client.getComplianceBenchmarkDetail(first.id);
            assert.ok(detail !== null);
            assert.ok(Array.isArray(detail.rules));
            assert.ok("enforcementMode" in detail);
            assert.ok("compliancePercentage" in detail);
        });

        permissionAwareTest("get compliance benchmark devices returns rule pass/fail states", async () => {
            if (!hasPlatformEnvironment()) return;
            const list: any = await client.getComplianceBenchmarks();
            const first = list.results?.[0];
            if (!first) return; // no benchmarks configured on this tenant to exercise this test
            const detail: any = await client.getComplianceBenchmarkDetail(first.id);
            const firstRule = detail?.rules?.[0];
            if (!firstRule) return; // benchmark has no rules to drill into
            const data: any = await client.getComplianceBenchmarkDevices(first.id, firstRule.id, { pageSize: 5 });
            assert.equal(typeof data.totalCount, "number");
            assert.ok(Array.isArray(data.results));
        });
    });

    // ── Blueprints (Platform API, environment scope) ────────────────────
    // Confirmed live 2026-07-29 with a real account.jamf.com Integration credential —
    // 4 real blueprints and 16 real components returned for this tenant. Same
    // early-return convention as Compliance Benchmarks above.
    describe("Blueprints", () => {
        permissionAwareTest("list blueprints returns totalCount/results", async () => {
            if (!hasPlatformEnvironment()) return;
            const data: any = await client.getBlueprints();
            assert.equal(typeof data.totalCount, "number");
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.equal(typeof data.results[0].id, "string");
                assert.ok("deploymentState" in data.results[0]);
            }
        });

        permissionAwareTest("get blueprint detail returns scope/steps and a report", async () => {
            if (!hasPlatformEnvironment()) return;
            const list: any = await client.getBlueprints();
            const first = list.results?.[0];
            if (!first) return; // no blueprints configured on this tenant to fetch detail for
            const detail: any = await client.getBlueprintDetail(first.id);
            assert.ok(detail !== null);
            assert.ok(Array.isArray(detail.steps));
            assert.ok("report" in detail);
        });

        permissionAwareTest("list blueprint components returns the catalog", async () => {
            if (!hasPlatformEnvironment()) return;
            const data: any = await client.getBlueprintComponents({ pageSize: 5 });
            assert.equal(typeof data.totalCount, "number");
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.equal(typeof data.results[0].identifier, "string");
            }
        });
    });

    // ── LAPS (Platform API Gateway) ───────────────────────────────────────────
    describe("LAPS", () => {
        permissionAwareTest("list LAPS accounts returns username/guid fields", async () => {
            if (!hasPlatformEnvironment()) return;
            const data: any = await client.getLapsAccounts(TEST_COMPUTER_NAME);
            assert.ok(Array.isArray(data.results));
            if (data.results.length > 0) {
                assert.equal(typeof data.results[0].username, "string");
                assert.equal(typeof data.results[0].guid, "string");
            }
        });

        // Deliberately does not assert on the password's actual value anywhere — just
        // that a non-empty string comes back — since this is a real, live credential.
        permissionAwareTest("get LAPS password returns a real password field", async () => {
            if (!hasPlatformEnvironment()) return;
            const accounts: any = await client.getLapsAccounts(TEST_COMPUTER_NAME);
            const account = accounts.results?.[0];
            if (!account) return; // this fixture computer has no LAPS accounts to test against
            const result = await client.getLapsPassword(TEST_COMPUTER_NAME, account.username);
            assert.equal(typeof result.password, "string");
            assert.ok(result.password.length > 0);
        });
    });
});
