/**
 * JAMF Pro MCP Server
 *
 * Standalone Streamable HTTP MCP server exposing JAMF Pro inventory,
 * device management, and configuration data via the Model Context Protocol.
 *
 * Transport: Streamable HTTP — deploy behind Azure APIM or any reverse proxy.
 *
 * Environment variables:
 *   JAMF_URL                   JAMF Pro tenant URL (e.g. https://your-org.jamfcloud.com)
 *   JAMF_CLIENT_ID             OAuth client ID
 *   JAMF_CLIENT_SECRET         OAuth client secret
 *   JAMF_MCP_AUTH_TOKEN        Bearer token(s) required on /mcp requests (comma-separated to allow
 *                              rotation). Callers authenticated this way get full Jamf.Read + Jamf.Write
 *                              access, matching this token's behavior before Entra auth existed.
 *   ENTRA_OAUTH_ENABLED        "true" to additionally accept Entra-issued bearer tokens on /mcp, with
 *                              tool visibility driven by the token's `roles` claim (Jamf.Read/Jamf.Write).
 *   ENTRA_TENANT_ID            Entra tenant GUID (required when ENTRA_OAUTH_ENABLED=true)
 *   ENTRA_RESOURCE_APP_ID_URI  Application ID URI of the "Desktop Management MCP" resource app,
 *                              e.g. api://desktop-mgmt-mcp (required when ENTRA_OAUTH_ENABLED=true)
 *   ENTRA_RESOURCE_APP_ID      GUID app ID of the same resource app. Accepted as an alternate `aud`
 *                              value alongside ENTRA_RESOURCE_APP_ID_URI — a client that sends the
 *                              RFC 8707 `resource` parameter (as MCP-spec clients like OpenCode do)
 *                              gets back a token audienced to this GUID, not the URI, even on the
 *                              v2 endpoint. Optional but recommended once any such client is in use.
 *   JAMF_MCP_PUBLIC_URL        This server's externally-visible origin, e.g. https://jamf-mcp.colgate.edu
 *                              (required when ENTRA_OAUTH_ENABLED=true, used for RFC 9728 resource metadata)
 *   JAMF_PACKAGE_UPLOAD_DIR    Directory jamf_upload_package is allowed to read files from on this
 *                              server's own filesystem (not the MCP client's). Required for that tool —
 *                              it refuses every call if unset, and rejects any localFilePath outside it.
 *   JAMF_PLATFORM_CLIENT_ID     Tenant-scoped Jamf Platform API Integration (account.jamf.com) — NOT the same
 *   JAMF_PLATFORM_CLIENT_SECRET as JAMF_CLIENT_ID/SECRET above. Fallback for tenant-client 401/403s and required
 *                               by the Gateway-only tools (jamf_list_filevault_status, deletes, EA create).
 *   JAMF_PLATFORM_TENANT_ID     Tenant UUID, sent as the X-Tenant-Id header — distinct from JAMF_URL.
 *   JAMF_PLATFORM_ENV_CLIENT_ID     Environment-scoped Platform API Integration, required by the
 *   JAMF_PLATFORM_ENV_CLIENT_SECRET jamf_*_blueprint* and jamf_*_compliance_* tools (Jamf serves those at
 *                                   environment scope only).
 *   JAMF_PLATFORM_ENVIRONMENT_ID    Environment UUID, sent as the X-Environment-Id header.
 *   JAMF_PLATFORM_REGION        Optional. Platform API region: "us" (default), "eu", "apac" — host is
 *                               https://{region}.api.jamfcloud.com.
 *   JAMF_PLATFORM_URL           Optional token-endpoint override; default {host}/auth/token. A value on the
 *                               retired *.apigw.jamf.com host is ignored with a warning.
 *   PORT                       HTTP port to listen on (default: 3001)
 */

import express, { Request, Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { mcpAuthMetadataRouter, getOAuthProtectedResourceMetadataUrl } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { z } from "zod";
import { JamfClient } from "../jamf/jamf-api.js";
import { requireMcpAuth } from "../utils/auth.js";
import { createUploadRouter, startUploadSweeper } from "../utils/uploads.js";
import { createEntraVerifier, buildEntraOAuthMetadata } from "../utils/entra-jwt.js";
import { hasRole, assertRole, JAMF_READ, JAMF_WRITE, JAMF_ALL_ROLES } from "../utils/roles.js";
import { metricsMiddleware, metricsHandler, instrumentToolCalls } from "../utils/metrics.js";
import { limitConcurrentRequests } from "../utils/concurrency.js";
import { createLogger } from "../utils/logger.js";

// Audit trail for LAPS reads (who read which Mac's admin account — never the password).
const auditLogger = createLogger("jamf-audit");

// ─── Helpers ────────────────────────────────────────────────────────────────

const ResponseFormatSchema = z
    .enum(["json", "markdown"])
    .default("markdown")
    .describe('Output format: "markdown" (default, human-readable) or "json" (structured data)');

function toText(data: unknown, format: "json" | "markdown", markdownFn: () => string): string {
    if (format === "json") {
        return JSON.stringify(data, null, 2);
    }
    return markdownFn();
}

function notFound(label: string): { content: [{ type: "text"; text: string }]; isError: true } {
    return {
        isError: true,
        content: [{ type: "text", text: `Not found: ${label}` }],
    };
}

// Pulls the identifying/dependency keywords out of a PPD so a Jamf printer object can
// be checked against the driver actually installed, without returning megabytes of PPD.
const PPD_SUMMARY_KEYWORDS = [
    "FileVersion", "ModelName", "NickName", "Manufacturer", "PCFileName", "1284DeviceID",
    "cupsFilter", "cupsFilter2", "APPrinterIconPath", "APPrinterUtilityPath", "APDialogExtension",
    "cupsSNMPSupplies",
];
function summarizePpd(ppd: string): { bytes: number; keywords: Record<string, string[]> } {
    const keywords: Record<string, string[]> = {};
    for (const line of ppd.split(/\r?\n/)) {
        const m = line.match(/^\*([A-Za-z0-9]+):\s*(.*)$/);
        if (!m || !PPD_SUMMARY_KEYWORDS.includes(m[1])) continue;
        (keywords[m[1]] ??= []).push(m[2].replace(/^"|"$/g, ""));
    }
    return { bytes: Buffer.byteLength(ppd), keywords };
}

function errorResult(err: unknown): { content: [{ type: "text"; text: string }]; isError: true } {
    const msg = err instanceof Error ? err.message : String(err);
    return {
        isError: true,
        content: [{ type: "text", text: `Error: ${msg}` }],
    };
}

// Shared markdown renderer for a single computer's inventory detail — used by both
// jamf_get_computer and jamf_get_computer_by_serial, which both call a client method
// that returns the byte-identical /api/v3/computers-inventory-detail response shape
// (getComputerByName/getComputerBySerial both resolve an ID then hit the same detail
// endpoint). Previously each tool hand-rolled its own near-identical renderer, which is
// how the two drifted into reading different (and in jamf_get_computer's case, wrong)
// field paths for the same data — see the fix note in CLAUDE.md's code review section.
function renderComputerDetail(data: any, fallbackName: string): string {
    const hw = data.hardware ?? {};
    const gen = data.general ?? {};
    const loc = data.userAndLocation ?? data.location ?? {};
    const os = data.operatingSystem ?? {};
    return [
        `## ${gen.name ?? fallbackName}`,
        `- **Serial:** ${hw.serialNumber ?? "—"}`,
        `- **Asset Tag:** ${gen.assetTag ?? "—"}`,
        `- **Model:** ${hw.model ?? "—"} (${hw.modelIdentifier ?? "—"})`,
        `- **OS:** ${os.name ?? "—"} ${os.version ?? ""}`,
        `- **Last Check-in:** ${gen.lastContactTime ?? "—"}`,
        `- **IP Address:** ${gen.lastIpAddress ?? "—"}`,
        `- **Assigned User:** ${loc.username ?? "—"} (${loc.realname ?? "—"})`,
        `- **Email:** ${loc.email ?? loc.emailAddress ?? "—"}`,
        `- **Department:** ${loc.department ?? "—"}`,
        `- **Site:** ${gen.site?.name ?? "None"}`,
        `- **MDM Capable:** ${gen.mdmCapable?.capable ? "Yes" : "No"}`,
        `- **Supervised:** ${gen.supervised ? "Yes" : "No"}`,
        `- **Management:** ${gen.remoteManagement?.managed ? "Managed" : "Unmanaged"}`,
    ].join("\n");
}

// ─── Server factory ──────────────────────────────────────────────────────────

function createJamfMcpServer(roles: string[], caller: string): McpServer {
    const client = new JamfClient();

    const server = new McpServer({
        name: "jamf-mcp-server",
        version: "1.0.0",
    });
    instrumentToolCalls(server, "jamf", caller);

    // ── 1. jamf_get_computer ─────────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_computer",
            {
                description:
                    "Get full inventory details for a single Mac from JAMF Pro by computer name. " +
                    "Returns hardware specs, OS version, last check-in, user assignment, IP address, " +
                    "serial number, site, and management status.",
                inputSchema: {
                    computerName: z.string().describe("The exact or partial display name of the computer in JAMF Pro"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ computerName, response_format = "markdown" }) => {
                try {
                    const response = await client.getComputerByName(computerName);
                    if (!response || response.totalCount === 0) return notFound(`computer "${computerName}"`);
                    const data: any = response.results[0];

                    const text = toText(response, response_format, () => renderComputerDetail(data, computerName));

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 2. jamf_list_computers ───────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_computers",
            {
                description:
                    "Search or list Mac computers in JAMF Pro inventory. Optionally filter by asset tag. " +
                    "Returns a paginated list with name, serial, model, OS, last check-in, and assigned user.",
                inputSchema: {
                    assetTag: z
                        .string()
                        .optional()
                        .describe(
                            "Filter by asset tag. Omit to list ALL computers. Pass empty string to list computers without an asset tag. Pass a specific value to filter by that tag."
                        ),
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed, default: 0)"),
                    pageSize: z.number().int().min(1).max(200).default(50).describe("Results per page (default: 50, max: 200)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ assetTag, page = 0, pageSize = 50, response_format = "markdown" }) => {
                try {
                    const data = await client.getComputersByAssetTag(assetTag, page, pageSize);
                    const computers = Array.isArray(data) ? data : (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (computers.length === 0) return "No computers found.";
                        const header = assetTag !== undefined
                            ? assetTag === ""
                                ? `## Computers without asset tag (page ${page})`
                                : `## Computers with asset tag "${assetTag}" (page ${page})`
                            : `## All computers (page ${page})`;
                        const rows = computers
                            .map((c: any) => {
                                const os = [c.osName, c.osVersion].filter(Boolean).join(" ") || "—";
                                return `- **${c.name ?? "Unknown"}** | Serial: ${c.serialNumber || "—"} | Model: ${c.model || "—"} | OS: ${os} | Last seen: ${c.lastContactTime || "—"}`;
                            })
                            .join("\n");
                        return `${header}\n\n${rows}\n\n_Page ${page}, showing ${computers.length} records_`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 3. jamf_get_computers_by_user ────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_computers_by_user",
            {
                description:
                    "Find all Macs assigned to a user in JAMF Pro. Accepts email address, username, or real name. " +
                    "Searches all three fields in parallel and deduplicates results.",
                inputSchema: {
                    userIdentifier: z
                        .string()
                        .describe("The user's email address, JAMF username, or real/display name"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ userIdentifier, response_format = "markdown" }) => {
                try {
                    const computers = await client.getComputersByUserIdentifier(userIdentifier);
                    const list = Array.isArray(computers) ? computers : [];

                    const text = toText(computers, response_format, () => {
                        if (list.length === 0) return `No computers found for user "${userIdentifier}".`;
                        const rows = list
                            .map((c: any) => {
                                const gen = c.general ?? c;
                                return `- **${gen.name ?? "Unknown"}** | Serial: ${gen.serialNumber ?? "—"} | Model: ${c.hardware?.model ?? "—"} | Last seen: ${gen.lastContactTime ?? "—"}`;
                            })
                            .join("\n");
                        return `## Computers for "${userIdentifier}" (${list.length} found)\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 4. jamf_get_mobile_device ────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_mobile_device",
            {
                description:
                    "Get details for a single iOS/iPadOS/tvOS mobile device managed by JAMF Pro, looked up by device name. " +
                    "Returns model, OS, serial, UDID, assigned user, and management status.",
                inputSchema: {
                    deviceName: z.string().describe("The display name of the mobile device in JAMF Pro"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ deviceName, response_format = "markdown" }) => {
                try {
                    const response = await client.getMobileDeviceByName(deviceName);
                    if (!response || response.totalCount === 0) return notFound(`mobile device "${deviceName}"`);
                    const d: any = response.results[0];

                    const text = toText(response, response_format, () => {
                        return [
                            `## ${d.name ?? deviceName}`,
                            `- **Serial:** ${d.serialNumber ?? "—"}`,
                            `- **UDID:** ${d.udid ?? "—"}`,
                            `- **Model:** ${d.model ?? "—"} (${d.modelIdentifier ?? "—"})`,
                            `- **OS:** ${d.osType ?? "—"} ${d.osVersion ?? ""}`,
                            `- **Supervised:** ${d.supervised ? "Yes" : "No"}`,
                            `- **MDM Managed:** ${d.managed ? "Yes" : "No"}`,
                            `- **Assigned User:** ${d.locationInformation?.username ?? "—"}`,
                            `- **Email:** ${d.locationInformation?.emailAddress ?? "—"}`,
                        ].join("\n");
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 5. jamf_list_smart_groups ────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_smart_groups",
            {
                description:
                    "List all smart groups in JAMF Pro for computers or mobile devices. " +
                    "Smart groups are dynamic and update automatically based on criteria. " +
                    "Returns group ID, name, and member count.",
                inputSchema: {
                    type: z
                        .enum(["computer", "mobile_device"])
                        .describe('Type of smart groups to list: "computer" or "mobile_device"'),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ type, response_format = "markdown" }) => {
                try {
                    const data =
                        type === "computer"
                            ? await client.getSmartComputerGroups()
                            : await client.getSmartMobileDeviceGroups();

                    const groups: any[] = Array.isArray(data) ? data : (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (groups.length === 0) return `No smart ${type} groups found.`;
                        const rows = groups
                            .map((g: any) => `- **${g.name}** (ID: ${g.id}) — ${g.memberCount ?? "?"} members`)
                            .join("\n");
                        return `## Smart ${type === "computer" ? "Computer" : "Mobile Device"} Groups (${groups.length})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 6. jamf_get_smart_group_members ──────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_smart_group_members",
            {
                description:
                    "Get the list of Mac computers that currently belong to a JAMF Pro smart computer group. " +
                    "Returns each member's name and serial number. " +
                    "Use jamf_list_smart_groups first to find a group ID.",
                inputSchema: {
                    groupId: z.string().describe("The JAMF Pro ID of the smart computer group"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ groupId, response_format = "markdown" }) => {
                try {
                    const data = await client.getSmartComputerGroupMembers(groupId);
                    // getSmartComputerGroupMembers returns { totalCount, members }, each member
                    // { id, name, serialNumber } — the group-detail response this is now sourced
                    // from (see that method's doc comment) doesn't carry model/last-check-in, so
                    // this description and rendering no longer promise fields that were never
                    // actually populated (the previous per-member fetch discarded everything but
                    // name anyway).
                    const members: any[] = (data as any).members ?? [];

                    const text = toText(data, response_format, () => {
                        if (members.length === 0) return `Smart group ${groupId} has no members.`;
                        const rows = members
                            .map((m: any) => `- **${m.name ?? "Unknown"}** | Serial: ${m.serialNumber ?? "—"}`)
                            .join("\n");
                        return `## Smart Group ${groupId} Members (${members.length})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 6b. jamf_get_smart_group ──────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_smart_group",
            {
                description:
                    "Get the full definition of a JAMF Pro smart computer group, including its criteria " +
                    "(the boolean logic — field, operator, value, and/or, grouping parens — that defines " +
                    "membership). jamf_list_smart_groups only returns name/ID/member count; use this when you " +
                    "need to see or confirm how a group is actually built. Use jamf_list_smart_groups first to " +
                    "find a group ID.",
                inputSchema: {
                    groupId: z.string().describe("The JAMF Pro ID of the smart computer group"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ groupId, response_format = "markdown" }) => {
                try {
                    const data = await client.getSmartGroupDetail(groupId);

                    const text = toText(data, response_format, () => {
                        const criteria: any[] = data.criteria ?? [];
                        const rows = criteria.length
                            ? criteria
                                  .map((c: any) => `- ${c.and_or ?? ""} ${c.name} ${c.search_type} "${c.value}"`.trim())
                                  .join("\n")
                            : "No criteria defined.";
                        return `## Smart Group **${data.name}** (ID ${groupId})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 7. jamf_list_static_groups ───────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_static_groups",
            {
                description:
                    "List all static computer groups in JAMF Pro. " +
                    "Static groups have a fixed, manually-managed membership unlike smart groups. " +
                    "Returns group ID, name, and member count.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getStaticComputerGroups();
                    // getStaticComputerGroups() always returns { totalCount, computerGroups },
                    // never a bare array — this used to check Array.isArray(data), which was
                    // always false, so the markdown branch always reported zero groups.
                    const groups: any[] = Array.isArray((data as any).computerGroups) ? (data as any).computerGroups : [];

                    const text = toText(data, response_format, () => {
                        if (groups.length === 0) return "No static computer groups found.";
                        const rows = groups
                            .map((g: any) => `- **${g.name}** (ID: ${g.id}) — ${g.memberCount ?? "?"} members`)
                            .join("\n");
                        return `## Static Computer Groups (${groups.length})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 7b. jamf_list_user_groups ────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_user_groups",
            {
                description:
                    "List all JAMF Pro user groups (smart and static). Unlike computer groups, Jamf has no " +
                    "modern-API surface for user groups — this goes through the Classic API. Returns group ID, " +
                    "name, and whether it's smart or static. Use jamf_get_user_group for a group's criteria or " +
                    "member list.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getUserGroups();
                    const groups: any[] = data.results ?? [];

                    const text = toText(data, response_format, () => {
                        if (groups.length === 0) return "No user groups found.";
                        const rows = groups
                            .map((g: any) => `- **${g.name}** (ID: ${g.id}) — ${g.is_smart ? "Smart" : "Static"}`)
                            .join("\n");
                        return `## User Groups (${groups.length})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 7c. jamf_get_user_group ──────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_user_group",
            {
                description:
                    "Get the full definition of a JAMF Pro user group, including its criteria (if smart) or " +
                    "member list (if static). jamf_list_user_groups only returns name/ID/smart-vs-static; use " +
                    "this to inspect how a group is actually built or confirm current membership — e.g. the " +
                    "'Directory Service Group shows 0 members' class of investigation. Use jamf_list_user_groups " +
                    "first to find a group ID.",
                inputSchema: {
                    groupId: z.string().describe("The JAMF Pro ID of the user group"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ groupId, response_format = "markdown" }) => {
                try {
                    const data = await client.getUserGroupDetail(groupId);

                    const text = toText(data, response_format, () => {
                        const header = `## User Group **${data.name}** (ID ${groupId}) — ${data.is_smart ? "Smart" : "Static"}`;
                        if (data.is_smart) {
                            const criteria: any[] = data.criteria ?? [];
                            const rows = criteria.length
                                ? criteria.map((c: any) => `- ${c.and_or ?? ""} ${c.name} ${c.search_type} "${c.value}"`.trim()).join("\n")
                                : "No criteria defined.";
                            return `${header}\n\n${rows}`;
                        }
                        const users: any[] = data.users ?? [];
                        const rows = users.length
                            ? users.map((u: any) => `- **${u.name}** (ID: ${u.id})`).join("\n")
                            : "No members.";
                        return `${header}\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 7d. jamf_create_user_group ───────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_user_group",
            {
                description:
                    "Create or update a JAMF Pro user group (upsert by name, like jamf_create_smart_group_v2). " +
                    "Pass exactly one of `criteria` (for a smart group — any Jamf Classic API criterion, e.g. " +
                    "'Directory Service Group', 'Full Name', 'Email Address') or `memberUsernames` (for a static " +
                    "group — an explicit member list). memberUsernames must already exist as Jamf Pro User " +
                    "objects; this does not search or import from the directory service — a username with no " +
                    "matching Jamf User errors out rather than creating one.",
                inputSchema: {
                    name: z.string().describe("User group name — used as the upsert key"),
                    criteria: z
                        .array(z.object({
                            name: z.string().describe('Criterion field name, e.g. "Directory Service Group", "Full Name", "Email Address"'),
                            priority: z.number().optional().describe("Row order (defaults to array index)"),
                            and_or: z.enum(["and", "or"]).default("and"),
                            search_type: z.string().describe('Operator, e.g. "is", "is not", "like", "has"'),
                            value: z.string(),
                            opening_paren: z.boolean().optional(),
                            closing_paren: z.boolean().optional(),
                        }))
                        .optional()
                        .describe("Criteria for a smart user group — pass this OR memberUsernames, not both"),
                    memberUsernames: z
                        .array(z.string())
                        .optional()
                        .describe("Explicit member usernames for a static user group — pass this OR criteria, not both"),
                    siteId: z.string().optional(),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ name, criteria, memberUsernames, siteId, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertUserGroup({ name, criteria, memberUsernames, siteId });
                    const text = toText(result, response_format, () =>
                        result.action === "created"
                            ? `Created ${result.isSmart ? "smart" : "static"} user group **${result.name}** (ID ${result.id}).`
                            : `Updated ${result.isSmart ? "smart" : "static"} user group **${result.name}** (ID ${result.id}).`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 8. jamf_list_sites ───────────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_sites",
            {
                description:
                    "List all JAMF Pro sites (organizational units / divisions). " +
                    "Sites are used to segment JAMF management by department or location.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getSites();
                    const sites: any[] = Array.isArray(data) ? data : [];

                    const text = toText(data, response_format, () => {
                        if (sites.length === 0) return "No sites configured in JAMF Pro.";
                        const rows = sites.map((s: any) => `- **${s.name}** (ID: ${s.id})`).join("\n");
                        return `## JAMF Sites (${sites.length})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 9. jamf_list_scripts ─────────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_scripts",
            {
                description:
                    "List scripts available in JAMF Pro for deployment. " +
                    "Optionally filter by name (case-insensitive substring match) and paginate results. " +
                    "Returns script ID, name, category, and notes.",
                inputSchema: {
                    name: z
                        .string()
                        .optional()
                        .describe("Optional name filter (case-insensitive substring match)"),
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ name, page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const data = await client.getScripts(name, page, pageSize);
                    const scripts: any[] = Array.isArray(data)
                        ? data
                        : (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (scripts.length === 0) return name ? `No scripts found matching "${name}".` : "No scripts found.";
                        const rows = scripts
                            .map((s: any) => `- **${s.name}** (ID: ${s.id}) | Category: ${s.categoryName ?? "—"} | Notes: ${s.info ?? "—"}`)
                            .join("\n");
                        const title = name ? `Scripts matching "${name}"` : "All Scripts";
                        return `## ${title} (page ${page}, ${scripts.length} results)\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 9b. jamf_get_script ──────────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_script",
            {
                description:
                    "Get a single script's full details, including its actual body (scriptContents), by name or " +
                    "numeric ID. jamf_create_script is an upsert that will happily overwrite an existing script's " +
                    "body blind — use this first to see what a script currently does before changing it. " +
                    "Use jamf_list_scripts to find a script name/ID.",
                inputSchema: {
                    script: z.string().describe("Script name or numeric ID — use jamf_list_scripts to find one"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ script, response_format = "markdown" }) => {
                try {
                    const data: any = await client.getScript(script);

                    const text = toText(data, response_format, () => {
                        const lines = [
                            `## ${data.name ?? `Script ${script}`}`,
                            `- **ID:** ${data.id ?? "—"}`,
                            `- **Category:** ${data.categoryName ?? "—"}`,
                            `- **Priority:** ${data.priority ?? "—"}`,
                            `- **OS Requirements:** ${data.osRequirements || "—"}`,
                            data.info ? `- **Info:** ${data.info}` : "",
                            data.notes ? `- **Notes:** ${data.notes}` : "",
                            `\n### Script Contents\n\`\`\`\n${data.scriptContents ?? "(empty)"}\n\`\`\``,
                        ];
                        return lines.filter(Boolean).join("\n");
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 10. jamf_list_packages ───────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_packages",
            {
                description:
                    "List packages available in JAMF Pro for distribution to managed Macs. " +
                    "Optionally filter by name (case-insensitive substring match) and paginate results. " +
                    "Returns package ID, filename, category, and size.",
                inputSchema: {
                    name: z
                        .string()
                        .optional()
                        .describe("Optional name filter (case-insensitive substring match)"),
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ name, page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const data = await client.getPackages(name, page, pageSize);
                    const packages: any[] = Array.isArray(data)
                        ? data
                        : (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (packages.length === 0) return name ? `No packages found matching "${name}".` : "No packages found.";
                        const rows = packages
                            .map((p: any) => `- **${p.packageName ?? p.fileName ?? p.name}** (ID: ${p.id}) | Category: ${p.categoryId ?? "—"}`)
                            .join("\n");
                        const title = name ? `Packages matching "${name}"` : "All Packages";
                        return `## ${title} (page ${page}, ${packages.length} results)\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 11. jamf_list_inventory_preload ──────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_inventory_preload",
            {
                description:
                    "List JAMF Pro inventory preload records used to pre-populate device information " +
                    "before enrollment (serial number, asset tag, username, etc.). Paginated. Pass serialNumber " +
                    "to look up one device's record — check this before re-assigning or wiping a Mac, since a " +
                    "stale preload record re-applies its user at the next enrollment.",
                inputSchema: {
                    serialNumber: z.string().optional().describe("Return only the record for this serial number"),
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ serialNumber, page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const filter = serialNumber
                        ? `serialNumber=="${serialNumber.trim().toUpperCase().replace(/["\\]/g, "")}"`
                        : undefined;
                    const data = await client.getInventoryPreload(page, pageSize, filter);
                    const records: any[] = Array.isArray(data)
                        ? data
                        : (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (records.length === 0) return "No inventory preload records found.";
                        const rows = records
                            .map(
                                (r: any) =>
                                    `- Serial: **${r.serialNumber ?? "—"}** | Asset Tag: ${r.assetTag ?? "—"} | User: ${r.username ?? "—"} | Type: ${r.deviceType ?? "—"}`
                            )
                            .join("\n");
                        return `## Inventory Preload Records (page ${page}, ${records.length} results)\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 12. jamf_list_prestage_configs ───────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_prestage_configs",
            {
                description:
                    "List all computer prestage enrollment configurations in JAMF Pro. " +
                    "Prestages define how Macs are automatically configured during MDM enrollment via ADE/DEP. " +
                    "Returns prestage name, enrolled device count, site, and key settings.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getPrestageAssignments();
                    const prestages: any[] = Array.isArray(data)
                        ? data
                        : (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (prestages.length === 0) return "No computer prestage configurations found.";
                        const rows = prestages
                            .map(
                                (p: any) =>
                                    `- **${p.displayName ?? p.name ?? "Unnamed"}** (ID: ${p.id}) | Devices: ${p.profileUuid ? "assigned" : "unassigned"} | Site: ${p.site?.name ?? "None"}`
                            )
                            .join("\n");
                        return `## Computer Prestage Configurations (${prestages.length})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 13. jamf_get_computer_by_serial ─────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_computer_by_serial",
            {
                description:
                    "Look up a Mac in JAMF Pro by its serial number. " +
                    "Returns full inventory detail: hardware specs, OS, user assignment, IP, site, and management status.",
                inputSchema: {
                    serialNumber: z.string().optional().describe("The serial number of the Mac (e.g. C02ABC123DEF)"),
                    serial: z.string().optional().describe('Deprecated alias for serialNumber, kept for backward compatibility — prefer "serialNumber", which every other serial-number param across both servers uses.'),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ serialNumber, serial, response_format = "markdown" }) => {
                try {
                    const targetSerial = serialNumber ?? serial;
                    if (!targetSerial) {
                        return { isError: true, content: [{ type: "text", text: "Error: provide serialNumber." }] };
                    }
                    const response = await client.getComputerBySerial(targetSerial.trim().toUpperCase());
                    if (!response || response.totalCount === 0) return notFound(`serial number "${targetSerial}"`);
                    const data: any = response.results[0];

                    const text = toText(response, response_format, () => renderComputerDetail(data, targetSerial));

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 15. jamf_update_computer ─────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_update_computer",
            {
                description:
                    "Update a Mac's inventory record in JAMF Pro. " +
                    "Accepts the computer name or serial number to identify the device. " +
                    "Can update: assigned username, real name, email, department, building, room, asset tag, the " +
                    "computer's own name, and its site. " +
                    "Only fields you provide will be changed — omitted fields are left as-is. " +
                    "This changes the enrolled record only: if the Mac has an inventory preload record " +
                    "(jamf_list_inventory_preload with serialNumber), update that too with " +
                    "jamf_upsert_inventory_preload_record, or the old user comes back at the next enrollment.",
                inputSchema: {
                    computerNameOrSerial: z.string().describe("Computer display name or serial number"),
                    username: z.string().optional().describe("JAMF username to assign to this computer"),
                    realName: z.string().optional().describe("Full name of the assigned user"),
                    emailAddress: z.string().optional().describe("Email address of the assigned user"),
                    department: z.string().optional().describe("Department name (must match a JAMF department) or numeric ID"),
                    building: z.string().optional().describe("Building name (must match a JAMF building) or numeric ID"),
                    room: z.string().optional().describe("Room number or name"),
                    assetTag: z.string().optional().describe("Asset tag to assign to this computer"),
                    name: z.string().optional().describe("New computer display name (renames the Jamf record itself, not the assigned user)"),
                    site: z.string().optional().describe("Site name (must match a JAMF site — use jamf_list_sites) or numeric site ID"),
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ computerNameOrSerial, username, realName, emailAddress, department, building, room, assetTag, name, site }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.updateComputerRecord(computerNameOrSerial, {
                        username, realName, emailAddress, department, building, room, assetTag, name, site
                    });
                    const text = `Computer record updated successfully (JAMF ID: ${result.computerId}).`;
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 15b. jamf_assign_computers_to_prestage ───────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_assign_computers_to_prestage",
            {
                description:
                    "Assign one or more Mac serial numbers to a computer prestage enrollment's scope in JAMF Pro. " +
                    "Safely merges with the prestage's existing scope — existing serials already scoped there are " +
                    "left untouched. Does NOT un-scope a serial from any OTHER prestage it may currently belong to. " +
                    "Accepts the prestage by its displayName (e.g. \"Classroom\") or numeric ID — use " +
                    "jamf_list_prestage_configs to see available prestages. Adds one serial per request rather than " +
                    "one atomic batch, so a serial Jamf's ADE validation rejects (most commonly " +
                    "DEVICE_DOES_NOT_EXIST_ON_TOKEN — its Apple Business Manager assignment has moved off this MDM " +
                    "server, an ABM-side state, not a bug) only fails itself; check the `failed` list in the result " +
                    "rather than assuming an overall success means every serial was added.",
                inputSchema: {
                    prestage: z.string().describe('Prestage displayName (e.g. "Classroom") or numeric ID'),
                    serialNumbers: z.array(z.string()).min(1).describe("Mac serial numbers to add to this prestage's scope"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ prestage, serialNumbers, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.assignSerialsToPrestage(prestage, serialNumbers);
                    const text = toText(result, response_format, () => {
                        const lines = [`## Assigned to prestage **${result.prestageName}** (ID: ${result.prestageId})`];
                        lines.push(`- Newly added (${result.added.length}): ${result.added.length ? result.added.join(", ") : "none"}`);
                        if (result.alreadyScoped.length) {
                            lines.push(`- Already scoped, skipped (${result.alreadyScoped.length}): ${result.alreadyScoped.join(", ")}`);
                        }
                        if (result.failed.length) {
                            lines.push(`- ⚠️ Failed (${result.failed.length}):`);
                            for (const f of result.failed) lines.push(`  - ${f.serial}: ${f.error}`);
                        }
                        lines.push(`- Total serials now scoped: ${result.totalScoped}`);
                        return lines.join("\n");
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 15c. jamf_upsert_inventory_preload_record ────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_upsert_inventory_preload_record",
            {
                description:
                    "Create or update a JAMF Pro inventory preload record, identified by serial number. " +
                    "Inventory Preload records pre-populate a device's asset tag/building/room/user info so it's " +
                    "applied automatically at prestage enrollment — this is the correct way to set that data " +
                    "for a device that hasn't enrolled yet (jamf_update_computer only works on already-enrolled " +
                    "computers). If no preload record exists for the serial, one is created; if one exists, the " +
                    "given fields are merged into it (omitted fields keep their current value).",
                inputSchema: {
                    serialNumber: z.string().describe("Mac serial number (e.g. C02ABC123DEF)"),
                    assetTag: z.string().optional().describe("Asset tag"),
                    building: z.string().optional().describe("Building name — must match a JAMF building exactly"),
                    room: z.string().optional().describe("Room number or name"),
                    username: z.string().optional().describe("Assigned username"),
                    fullName: z.string().optional().describe("Full name of the assigned user"),
                    emailAddress: z.string().optional().describe("Email address of the assigned user"),
                    deviceType: z.string().optional().describe('Device type, e.g. "Computer" (default) or "Mobile Device"'),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ serialNumber, assetTag, building, room, username, fullName, emailAddress, deviceType, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertInventoryPreloadRecord({
                        serialNumber: serialNumber.trim().toUpperCase(),
                        assetTag, building, room, username, fullName, emailAddress, deviceType,
                    });
                    const text = toText(result, response_format, () =>
                        result.action === "created"
                            ? `Created inventory preload record for serial **${result.serialNumber}**.`
                            : `Updated inventory preload record (ID ${result.id}) for serial **${result.serialNumber}**.`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 16. jamf_list_policies ───────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_policies",
            {
                description:
                    "List policies configured in JAMF Pro. Optionally filter by name (case-insensitive substring) " +
                    "and/or by category (server-side filtered, cheap even on a large fleet). Returns policy ID and " +
                    "name. Use jamf_get_policy to see full details for a specific policy, or " +
                    "jamf_list_self_service_policies to narrow down to real Self Service catalog entries " +
                    "specifically — this tool's raw list includes legacy/imaging-era auto-generated policies too.",
                inputSchema: {
                    name: z.string().optional().describe("Optional name filter (case-insensitive substring)"),
                    categoryName: z.string().optional().describe("Optional category name filter (exact match, server-side) — see jamf_list_categories"),
                    excludeAutoGeneratedNames: z
                        .boolean()
                        .default(false)
                        .describe(
                            'Exclude legacy/imaging-era auto-generated policies named like "2014-05-27 at 1:47 PM | ' +
                            'akhazaee | 1 Computer" (timestamp | admin username | computer count) — these are not ' +
                            "real Self Service or automation policies, just old one-off imaging artifacts."
                        ),
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ name, categoryName, excludeAutoGeneratedNames = false, page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const data = await client.getPolicies(name, page, pageSize, { categoryName, excludeAutoGeneratedNames });
                    const policies: any[] = (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (policies.length === 0) return name ? `No policies found matching "${name}".` : "No policies found.";
                        const rows = policies
                            .map((p: any) => `- **${p.name}** (ID: ${p.id})`)
                            .join("\n");
                        const title = name ? `Policies matching "${name}"` : "All Policies";
                        return `## ${title} (${(data as any).totalCount} total, page ${page})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 16b. jamf_list_self_service_policies ─────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_self_service_policies",
            {
                description:
                    "Find policies with Self Service actually enabled (self_service.use_for_self_service), unlike " +
                    "jamf_list_policies which returns every policy including legacy/imaging-era auto-generated ones " +
                    "the Classic API's bulk list endpoint can't filter out server-side. Narrows first for free " +
                    "(optional category filter, auto-generated-name exclusion), then hydrates each remaining " +
                    "candidate individually to check its real Self Service status — capped at maxDetailChecks since " +
                    "hydrating the full policy fleet one-by-one isn't practical in a single call; check `droppedCount` " +
                    "in the result to see if candidates were left unchecked. Also reports whether each match has a " +
                    "Self Service icon set.",
                inputSchema: {
                    categoryName: z.string().optional().describe("Optional category name filter (exact match, server-side) — see jamf_list_categories"),
                    name: z.string().optional().describe("Optional name filter (case-insensitive substring)"),
                    maxDetailChecks: z
                        .number()
                        .int()
                        .min(1)
                        .max(1000)
                        .default(300)
                        .describe("Cap on how many narrowed-down candidates get individually checked for real Self Service status"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ categoryName, name, maxDetailChecks = 300, response_format = "markdown" }) => {
                try {
                    const result = await client.listSelfServicePolicies({ categoryName, name, maxDetailChecks });
                    const text = toText(result, response_format, () => {
                        const lines = [
                            `## Self Service policies (${result.matches.length} found, ${result.checked}/${result.totalCandidates} candidates checked)`,
                        ];
                        if (result.droppedCount > 0) {
                            lines.push(`⚠️ ${result.droppedCount} candidates were not checked (maxDetailChecks cap) — narrow with categoryName/name or raise the cap for a complete result.`);
                        }
                        if (result.matches.length === 0) {
                            lines.push("No Self Service policies found among the checked candidates.");
                        } else {
                            for (const m of result.matches) {
                                lines.push(
                                    `- **${m.displayName ?? m.name}** (ID: ${m.id})${m.categoryName ? ` | Category: ${m.categoryName}` : ""} | ` +
                                    `Icon: ${m.hasIcon ? `Yes (${m.iconFilename ?? "set"})` : "None"}`
                                );
                            }
                        }
                        return lines.join("\n");
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 17. jamf_get_policy ──────────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_policy",
            {
                description:
                    "Get full details for a single JAMF Pro policy by its ID. " +
                    "Returns scope, triggers, scripts, packages, self-service settings, and all configuration. " +
                    "Use jamf_list_policies first to find a policy ID.",
                inputSchema: {
                    policyId: z.string().describe("The JAMF Pro numeric ID of the policy"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ policyId, response_format = "markdown" }) => {
                try {
                    const policy: any = await client.getPolicyDetail(policyId);
                    if (!policy) return notFound(`policy ID ${policyId}`);

                    const text = toText(policy, response_format, () => {
                        const gen = policy.general ?? {};
                        const scope = policy.scope ?? {};
                        // Classic API's JSON representation uses flat arrays directly
                        // (scope.computer_groups, policy.scripts, package_configuration.packages) —
                        // not the XML-derived `{computer_group: [...]}`/`{script: [...]}` wrapper
                        // shapes, confirmed against a real policy with populated scope/scripts/packages.
                        const scripts: any[] = Array.isArray(policy.scripts) ? policy.scripts : [];
                        const packages: any[] = Array.isArray(policy.package_configuration?.packages)
                            ? policy.package_configuration.packages
                            : [];
                        const computers: any[] = Array.isArray(scope.computers) ? scope.computers : [];
                        const computerGroups: any[] = Array.isArray(scope.computer_groups) ? scope.computer_groups : [];
                        const lines = [
                            `## ${gen.name ?? `Policy ${policyId}`}`,
                            `- **ID:** ${gen.id ?? policyId}`,
                            `- **Enabled:** ${gen.enabled ? "Yes" : "No"}`,
                            `- **Trigger:** ${gen.trigger ?? "—"} (${gen.trigger_checkin ? "check-in" : ""} ${gen.trigger_enrollment_complete ? "enrollment" : ""} ${gen.trigger_startup ? "startup" : ""} ${gen.trigger_other ?? ""})`.trim(),
                            `- **Frequency:** ${gen.frequency ?? "—"}`,
                            `- **Category:** ${gen.category?.name ?? "None"}`,
                            `- **Site:** ${gen.site?.name ?? "None"}`,
                            `- **Scope — All Computers:** ${scope.all_computers ? "Yes" : "No"}`,
                            computers.length
                                ? `- **Scope — Computers:** ${computers.map((c: any) => c.name).join(", ")}`
                                : null,
                            computerGroups.length
                                ? `- **Scope — Groups:** ${computerGroups.map((g: any) => g.name).join(", ")}`
                                : null,
                            scripts.length
                                ? `- **Scripts:** ${scripts.map((s: any) => s.name).join(", ")}`
                                : null,
                            packages.length
                                ? `- **Packages:** ${packages.map((p: any) => p.name).join(", ")}`
                                : null,
                            policy.self_service?.use_for_self_service
                                ? `- **Self Service:** ${policy.self_service.self_service_display_name ?? gen.name} | Icon: ${
                                      policy.self_service.self_service_icon?.id
                                          ? `Yes (${policy.self_service.self_service_icon.filename ?? "set"})`
                                          : "None — use jamf_upload_policy_icon to add one"
                                  }`
                                : null,
                        ].filter(Boolean).join("\n");
                        return lines;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 18. jamf_list_configuration_profiles ────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_configuration_profiles",
            {
                description:
                    "List macOS configuration profiles deployed via JAMF Pro. " +
                    "Optionally filter by name (case-insensitive substring). " +
                    "Returns profile ID, name, category, and site.",
                inputSchema: {
                    name: z.string().optional().describe("Optional name filter (case-insensitive substring)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ name, response_format = "markdown" }) => {
                try {
                    const data = await client.getComputerConfigurationProfiles(name);
                    const profiles: any[] = (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (profiles.length === 0) return name ? `No profiles found matching "${name}".` : "No configuration profiles found.";
                        const rows = profiles
                            .map((p: any) => `- **${p.name}** (ID: ${p.id}) | Category: ${p.category?.name ?? "—"} | Site: ${p.site?.name ?? "None"}`)
                            .join("\n");
                        const title = name ? `Profiles matching "${name}"` : "macOS Configuration Profiles";
                        return `## ${title} (${profiles.length})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 18b. jamf_get_configuration_profile ──────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_configuration_profile",
            {
                description:
                    "Get a single macOS configuration profile's full detail — payload (the raw .mobileconfig plist " +
                    "XML), scope, and category — by name or numeric ID. jamf_list_configuration_profiles only " +
                    "returns id/name; use this to see what a profile actually sets and who it's scoped to. " +
                    "Use response_format=\"json\" to get the raw payload as a template for jamf_create_configuration_profile.",
                inputSchema: {
                    profile: z.string().describe("Profile name or numeric ID — use jamf_list_configuration_profiles to find one"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ profile, response_format = "markdown" }) => {
                try {
                    const data: any = await client.getConfigurationProfileDetail(profile);

                    const text = toText(data, response_format, () => {
                        const g = data.general ?? {};
                        const scope = data.scope ?? {};
                        const targetGroups: any[] = Array.isArray(scope.computer_groups) ? scope.computer_groups : [];
                        const exclusionGroups: any[] = Array.isArray(scope.exclusions?.computer_groups) ? scope.exclusions.computer_groups : [];
                        return [
                            `## ${g.name ?? `Profile ${profile}`}`,
                            `- **ID:** ${g.id ?? "—"}`,
                            `- **Category:** ${g.category?.name ?? "—"}`,
                            `- **Distribution Method:** ${g.distribution_method ?? "—"}`,
                            `- **User Removable:** ${g.user_removable ?? "—"}`,
                            g.description ? `- **Description:** ${g.description}` : "",
                            `- **All Computers:** ${scope.all_computers ? "Yes" : "No"}`,
                            `- **Target Groups:** ${targetGroups.length ? targetGroups.map((gr: any) => gr.name).join(", ") : "None"}`,
                            `- **Exclusion Groups:** ${exclusionGroups.length ? exclusionGroups.map((gr: any) => gr.name).join(", ") : "None"}`,
                            `\n### Payload size\n${g.payloads ? `${g.payloads.length} characters (use response_format="json" to see the full plist XML)` : "(empty)"}`,
                        ].filter(Boolean).join("\n");
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 18c. jamf_create_configuration_profile ───────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_configuration_profile",
            {
                description:
                    "Create or update a macOS configuration profile (upsert by name — re-running with the same " +
                    "name updates the existing profile in place rather than duplicating it, matching " +
                    "jamf_create_script/jamf_create_smart_group). `payload` is the raw .mobileconfig plist XML " +
                    "content (a full plist document starting `<?xml version=\"1.0\"...`) — construct it by reading " +
                    "an existing similar profile via jamf_get_configuration_profile (response_format=\"json\") and " +
                    "using its general.payloads as a copy-and-modify template, or hand-author a plist for settings " +
                    "not yet covered by any existing profile (Dock, Finder, Focus/notifications, desktop picture, " +
                    "etc.). Scoped to smart/static computer groups by name, like jamf_create_policy. " +
                    "NOT YET CONFIRMED LIVE for the write path — verify against a low-stakes profile before " +
                    "relying on it for anything scoped broadly.",
                inputSchema: {
                    name: z.string().describe("Display name for the configuration profile"),
                    payload: z.string().describe("Raw .mobileconfig plist XML content"),
                    description: z.string().optional(),
                    categoryName: z.string().optional(),
                    distributionMethod: z.enum(["Install Automatically", "Make Available in Self Service"]).optional(),
                    targetGroupNames: z.array(z.string()).default([]).describe("Smart/static computer group names to scope this profile to"),
                    exclusionGroupNames: z.array(z.string()).default([]).describe("Smart/static computer group names to exclude"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ name, payload, description, categoryName, distributionMethod, targetGroupNames, exclusionGroupNames, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertConfigurationProfile({
                        name, payload, description, categoryName, distributionMethod, targetGroupNames, exclusionGroupNames,
                    });

                    const text = toText(result, response_format, () =>
                        `## Configuration profile ${result.action} — "${result.name}"\n- ID: ${result.id}`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 18d. jamf_delete_configuration_profile ───────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_delete_configuration_profile",
            {
                description:
                    "Permanently delete a macOS configuration profile from JAMF Pro by name or numeric ID. " +
                    "IRREVERSIBLE — use jamf_get_configuration_profile first to confirm you have the right profile " +
                    "(check scope/payload) before deleting. Requires the Jamf Platform API Gateway credential " +
                    "(JAMF_PLATFORM_* env vars) — confirmed live that the direct client's Classic API DELETE for " +
                    "this object type rejects OAuth client-credentials auth entirely (401), same as computers; " +
                    "the Gateway's Classic API path is the confirmed-working route.",
                inputSchema: {
                    profile: z.string().describe("Profile name or numeric ID — use jamf_list_configuration_profiles to find one"),
                },
                annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: true },
            },
            async ({ profile }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.deleteConfigurationProfile(profile);
                    const text = `Successfully deleted configuration profile **${result.name}** (ID: ${result.id}). This cannot be undone.`;
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 18e. jamf_get_sso_settings ────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_sso_settings",
            {
                description:
                    "Get JAMF Pro's Global SSO/SAML configuration (Settings > System > Single Sign-On) — whether " +
                    "SSO is enabled, for enrollment, and for macOS Self Service; the configured IdP type and SAML/" +
                    "OIDC settings; and the SSO signing certificate's status/expiration. Useful for diagnosing Self " +
                    "Service/enrollment SSO login failures (e.g. an expired signing certificate is a common cause). " +
                    "Distinct from jamf_test_directory_lookup, which covers the separate Cloud Identity Provider " +
                    "(LDAP-style directory search) feature, not SSO login itself.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data: any = await client.getSsoSettings();

                    const text = toText(data, response_format, () => {
                        const cert = data.certificate?.keystoreDetails;
                        const saml = data.samlSettings ?? {};
                        return [
                            `## SSO Settings`,
                            `- **Configuration Type:** ${data.configurationType ?? "—"}`,
                            `- **SSO Enabled:** ${data.ssoEnabled ? "Yes" : "No"}`,
                            `- **SSO for Enrollment:** ${data.ssoForEnrollmentEnabled ? "Yes" : "No"}`,
                            `- **SSO for macOS Self Service:** ${data.ssoForMacOsSelfServiceEnabled ? "Yes" : "No"}`,
                            `- **SSO Bypass Allowed:** ${data.ssoBypassAllowed ? "Yes" : "No"}`,
                            data.configurationType !== "OIDC" ? `- **IdP Provider Type:** ${saml.idpProviderType ?? "—"}` : "",
                            data.configurationType !== "OIDC" ? `- **Token Expiration Disabled:** ${saml.tokenExpirationDisabled ? "Yes" : "No"}` : "",
                            `\n### Signing Certificate`,
                            cert
                                ? `- **Subject:** ${cert.subject ?? "—"}\n- **Issuer:** ${cert.issuer ?? "—"}\n- **Expiration:** ${cert.expiration ?? "—"}`
                                : "- No certificate detail available (not configured, or not applicable for this IdP type).",
                        ].filter(Boolean).join("\n");
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 18f. jamf_get_self_service_branding ───────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_self_service_branding",
            {
                description:
                    "Get JAMF Pro's Self Service macOS branding configuration (Settings > Self Service > Branding) " +
                    "— application name, header image, and home screen heading/subheading. Most tenants have exactly " +
                    "one macOS branding configuration.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getSelfServiceBranding();
                    const configs: any[] = (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (configs.length === 0) return "No Self Service macOS branding configuration found.";
                        const rows = configs
                            .map((c: any) =>
                                `## ${c.brandingName ?? "Unnamed"} (ID: ${c.id})\n` +
                                `- **Application Name:** ${c.applicationName ?? "—"}\n` +
                                `- **Secondary Branding Name:** ${c.brandingNameSecondary ?? "—"}\n` +
                                `- **Home Heading:** ${c.homeHeading ?? "—"}\n` +
                                `- **Home Subheading:** ${c.homeSubheading ?? "—"}\n` +
                                `- **Icon ID:** ${c.iconId ?? "—"} | **Header Image ID:** ${c.brandingHeaderImageId ?? "—"}`
                            )
                            .join("\n\n");
                        return rows;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 18g. jamf_create_extension_attribute ──────────────────────────────────
    // Closes gap #28 from MCP_TOOL_GAPS.md — this tenant's own API client has Read/Update
    // Computer Extension Attributes but not Create; requires the Platform Gateway
    // (JAMF_PLATFORM_*), which is confirmed live to have the Create privilege this tenant's
    // own client lacks. Always creates a NEW extension attribute (no upsert — Jamf's create
    // endpoint has no name-based update path this file's other upsert tools rely on).
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_extension_attribute",
            {
                description:
                    "Create a new Computer Extension Attribute definition in JAMF Pro (Settings > Computer " +
                    "Management > Extension Attributes). Always creates a NEW attribute — there is no upsert-by-name " +
                    "path for this object type. Requires the Platform Gateway credential (JAMF_PLATFORM_* env vars) " +
                    "— this tenant's own API client has Read/Update Computer Extension Attribute privileges but not " +
                    "Create.",
                inputSchema: {
                    name: z.string().describe("Display name for the extension attribute"),
                    inputType: z
                        .enum(["SCRIPT", "TEXT", "POPUP", "DIRECTORY_SERVICE_ATTRIBUTE_MAPPING"])
                        .describe("How the attribute's value is populated"),
                    description: z.string().optional().describe("Description shown in JAMF Pro"),
                    dataType: z.enum(["STRING", "INTEGER", "DATE"]).optional().describe('Defaults to "STRING"'),
                    inventoryDisplayType: z
                        .enum(["GENERAL", "HARDWARE", "OPERATING_SYSTEM", "USER_AND_LOCATION", "PURCHASING", "EXTENSION_ATTRIBUTES"])
                        .optional()
                        .describe('Category to display this attribute under in JAMF Pro. Defaults to "EXTENSION_ATTRIBUTES"'),
                    scriptContents: z.string().optional().describe('The script body. Required when inputType is "SCRIPT".'),
                    popupMenuChoices: z.array(z.string()).optional().describe('Choices shown in the pop-up menu. Required when inputType is "POPUP".'),
                    ldapAttributeMapping: z.string().optional().describe('Directory Service attribute to map. Required when inputType is "DIRECTORY_SERVICE_ATTRIBUTE_MAPPING".'),
                    enabled: z.boolean().optional().describe("Defaults to true"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({
                name,
                inputType,
                description,
                dataType,
                inventoryDisplayType,
                scriptContents,
                popupMenuChoices,
                ldapAttributeMapping,
                enabled,
                response_format = "markdown",
            }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.createComputerExtensionAttribute({
                        name,
                        inputType,
                        description,
                        dataType,
                        inventoryDisplayType,
                        scriptContents,
                        popupMenuChoices,
                        ldapAttributeMapping,
                        enabled,
                    });
                    const text = toText(result, response_format, () =>
                        `Created extension attribute **${name}** (ID: ${(result as any).id}).`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 19. jamf_list_patch_policies ────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_patch_policies",
            {
                description:
                    "List patch policies configured in JAMF Pro for software patching. " +
                    "Returns patch policy ID, name, enabled status, and target software title.",
                inputSchema: {
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const data = await client.getPatchPolicies(page, pageSize);
                    const policies: any[] = (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (policies.length === 0) return "No patch policies found.";
                        const rows = policies
                            .map((p: any) =>
                                `- **${p.name ?? p.displayName ?? "Unnamed"}** (ID: ${p.id}) | Enabled: ${p.enabled ? "Yes" : "No"} | Software Title: ${p.softwareTitleConfigurationId ?? "—"}`
                            )
                            .join("\n");
                        return `## Patch Policies (${(data as any).totalCount ?? policies.length} total, page ${page})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 20. jamf_list_departments ────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_departments",
            {
                description:
                    "List all departments configured in JAMF Pro. " +
                    "Use this to find valid department names when updating computer records.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getDepartments();
                    const departments: any[] = (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (departments.length === 0) return "No departments found.";
                        const rows = departments.map((d: any) => `- **${d.name}** (ID: ${d.id})`).join("\n");
                        return `## Departments (${departments.length})\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 21. jamf_list_categories ─────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_categories",
            {
                description:
                    "List all categories configured in JAMF Pro. " +
                    "Categories are used to organize policies, scripts, packages, and profiles.",
                inputSchema: {
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed)"),
                    pageSize: z.number().int().min(1).max(200).default(200).describe("Results per page (default: 200)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ page = 0, pageSize = 200, response_format = "markdown" }) => {
                try {
                    const data = await client.getCategories(page, pageSize);
                    const categories: any[] = (data as any).results ?? [];

                    const text = toText(data, response_format, () => {
                        if (categories.length === 0) return "No categories found.";
                        const rows = categories.map((c: any) => `- **${c.name}** (ID: ${c.id}) | Priority: ${c.priority ?? "—"}`).join("\n");
                        return `## Categories (${(data as any).totalCount ?? categories.length} total)\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 22. jamf_flush_mdm_commands ──────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_flush_mdm_commands",
            {
                description:
                    "Flush pending or failed MDM commands from a Mac's command queue in JAMF Pro. " +
                    "Use this when a device has stuck MDM commands that are blocking other management tasks. " +
                    "Accepts computer name or serial number.",
                inputSchema: {
                    computerNameOrSerial: z.string().describe("Computer display name or serial number"),
                    status: z
                        .enum(["Pending", "Failed", "Pending+Failed"])
                        .default("Pending+Failed")
                        .describe('Which commands to flush: "Pending", "Failed", or "Pending+Failed" (default)'),
                },
                annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: false },
            },
            async ({ computerNameOrSerial, status = "Pending+Failed" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.flushComputerMdmCommands(computerNameOrSerial, status);
                    const text = `Successfully flushed **${status}** MDM commands for computer ID ${result.computerId}.`;
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 22b. jamf_flush_policy_logs ───────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_flush_policy_logs",
            {
                description:
                    "Flush a policy's execution history in JAMF Pro, making it eligible to run again on every " +
                    "computer in its scope — needed for a 'once per computer' frequency policy that already ran " +
                    "(successfully or not) and needs to retry, e.g. after fixing a broken package. " +
                    "WARNING: this deletes history for ALL computers in the policy's scope, not just one, and " +
                    "cannot be undone — there's no reliable way to scope a flush to a single policy + single " +
                    "computer combination via JAMF's Classic API. Double-check the policy before calling this. " +
                    "Confirmed live with interval=\"Zero Day\" (verified via before/after computer policy log " +
                    "checks); the other interval values are accepted by the same endpoint per JAMF's Classic API " +
                    "but have not themselves been exercised live. Accepts a policy name or numeric ID.",
                inputSchema: {
                    policyNameOrId: z.string().describe("Policy name or numeric ID — use jamf_list_policies to find one"),
                    interval: z
                        .enum(["Zero Day", "One Day Away", "One Week Away", "One Month Away", "Three Months Away", "Six Months Away", "One Year Away"])
                        .default("Zero Day")
                        .describe('How far back to flush. "Zero Day" (default, confirmed live) flushes all history immediately. Other values not yet confirmed live.'),
                },
                annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: true },
            },
            async ({ policyNameOrId, interval = "Zero Day" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.flushPolicyLogs(policyNameOrId, interval);
                    const text = `Successfully flushed logs for policy **${result.policyName}** (ID: ${result.policyId}), interval "${interval}". ` +
                        `It's now eligible to run again on every computer in its scope.`;
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 22c. jamf_delete_computer ─────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_delete_computer",
            {
                description:
                    "Permanently delete a computer record from JAMF Pro — for decommissioned/replaced machines. " +
                    "IRREVERSIBLE. Requires the Jamf Platform API Gateway credential (JAMF_PLATFORM_* env vars) — " +
                    "this tenant's own API client cannot delete computer records via either the Classic API " +
                    "(rejects OAuth client-credentials auth entirely) or the modern API (403 INVALID_PRIVILEGE); " +
                    "the Gateway credential is the only confirmed-working path (204 on 35 records tested live). " +
                    "Accepts computer name or serial number.",
                inputSchema: {
                    computerNameOrSerial: z.string().describe("Computer display name or serial number"),
                },
                annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: true },
            },
            async ({ computerNameOrSerial }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.deleteComputer(computerNameOrSerial);
                    const text = `Successfully deleted computer record for **${computerNameOrSerial}** (ID: ${result.computerId}). This cannot be undone.`;
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 22d. jamf_erase_computer ──────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_erase_computer",
            {
                description:
                    "Send the MDM Erase Device (remote wipe) command to one Mac. IRREVERSIBLE once the Mac " +
                    "receives it. Identified by serial number only (not name) so a stale or duplicate name can't " +
                    "hit the wrong machine, and requires confirm: true. The command queues until the Mac next " +
                    "checks in. With an escrowed bootstrap token, Apple silicon/T2 Macs do Erase All Content and " +
                    "Settings; otherwise it's a full erase. Before wiping a Mac for a new user, update its " +
                    "inventory preload record, or the old user is re-applied at re-enrollment.",
                inputSchema: {
                    serialNumber: z.string().describe("Serial number of the Mac to erase"),
                    confirm: z.literal(true).describe("Must be true. Confirms the caller intends to wipe this Mac"),
                    pin: z.string().regex(/^\d{6}$/).optional().describe("6-digit lock PIN. Only used by Intel Macs without a T2 chip"),
                },
                annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: true },
            },
            async ({ serialNumber, pin }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const serial = serialNumber.trim().toUpperCase();
                    const lookup = await client.getComputerBySerial(serial);
                    if (!lookup || lookup.totalCount === 0) return notFound(`serial number "${serial}"`);
                    const computer: any = lookup.results[0];
                    const result = await client.eraseComputer(serial, pin);
                    const text =
                        `Erase Device command queued for **${computer.general?.name ?? serial}** (serial ${serial}, ` +
                        `JAMF ID ${result.computerId}). Command UUID: ${result.commandUuid ?? "unknown"}. ` +
                        `It runs when the Mac next checks in; confirm in the computer's Management History.`;
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 23. jamf_get_filevault_status ────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_filevault_status",
            {
                description:
                    "Get FileVault encryption status for a Mac managed by JAMF Pro. " +
                    "Returns encryption state, individual disk partition status, and whether the recovery key is escrowed. " +
                    "Accepts computer name or serial number.",
                inputSchema: {
                    computerNameOrSerial: z.string().describe("Computer display name or serial number"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ computerNameOrSerial, response_format = "markdown" }) => {
                try {
                    const data = await client.getFilevaultStatus(computerNameOrSerial);
                    if (!data) return notFound(`computer "${computerNameOrSerial}"`);

                    const text = toText(data, response_format, () => {
                        const fv = (data as any).diskEncryption ?? {};
                        const partitions: any[] = fv.individualDiskEncryptionCapabilities ?? fv.partitions ?? [];
                        const lines = [
                            `## FileVault Status — ${(data as any).name ?? computerNameOrSerial}`,
                            `- **Serial:** ${(data as any).serialNumber ?? "—"}`,
                            `- **Overall State:** ${fv.bootPartitionEncryptionDetails?.partitionFileVault2State ?? fv.overallEncryptionStatus ?? "—"}`,
                            // individualRecoveryKeyPresent doesn't exist on this object — the real
                            // field (confirmed against jamf_list_filevault_status, which reads the
                            // identical bulk shape correctly, and against Jamf's own
                            // ComputerInventoryFileVault schema) is individualRecoveryKeyValidityStatus,
                            // one of VALID/INVALID/UNKNOWN/NOT_APPLICABLE. Only NOT_APPLICABLE means no
                            // individual key exists at all — UNKNOWN means Jamf can't currently verify
                            // one that likely still exists, not that there is none.
                            `- **Recovery Key Escrowed:** ${fv.institutionalRecoveryKeyPresent ? "Yes" : fv.individualRecoveryKeyValidityStatus && fv.individualRecoveryKeyValidityStatus !== "NOT_APPLICABLE" ? `Yes (personal, ${fv.individualRecoveryKeyValidityStatus})` : "No"}`,
                        ];
                        if (partitions.length > 0) {
                            lines.push("", "**Partitions:**");
                            partitions.forEach((p: any) => {
                                lines.push(`  - ${p.name ?? p.partitionName ?? "—"}: ${p.fileVault2State ?? p.encryptionState ?? "—"} (${p.fileVault2Percent ?? p.percentage ?? "?"}%)`);
                            });
                        }
                        return lines.join("\n");
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 23b. jamf_list_filevault_status ──────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_filevault_status",
            {
                description:
                    "Bulk FileVault escrow/status read across the whole JAMF Pro fleet, one page per call " +
                    "(GET .../computers-inventory/filevault) — the bulk equivalent of jamf_get_filevault_status " +
                    "for auditing escrow validity fleet-wide without one API call per machine. Routed through the " +
                    "Jamf Platform API Gateway (JAMF_PLATFORM_* env vars), which was granted the 'View Disk " +
                    "Encryption Recovery Key' privilege this tenant's own direct API client lacks — confirmed " +
                    "live 2026-07-29.",
                inputSchema: {
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed, default: 0)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100, max: 200)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const data = await client.getFilevaultStatusBulk(page, pageSize);
                    const results: any[] = data.results ?? [];

                    const text = toText(data, response_format, () => {
                        if (results.length === 0) return `No FileVault status records found (page ${page}).`;
                        // Deliberately omits personalRecoveryKey from the markdown view — the actual
                        // escrowed recovery key is sensitive and shouldn't be bulk-rendered into a chat
                        // transcript; json response_format still returns it (full API fidelity), matching
                        // jamf_get_filevault_status's existing markdown output, which also omits it.
                        const rows = results
                            .map((r: any) => {
                                const boot = r.bootPartitionEncryptionDetails ?? {};
                                return `- **${r.name ?? "Unknown"}** (ID ${r.computerId ?? "—"}) | State: ${boot.partitionFileVault2State ?? "—"} (${boot.partitionFileVault2Percent ?? "?"}%) | Individual Key: ${r.individualRecoveryKeyValidityStatus ?? "—"} | Institutional Key: ${r.institutionalRecoveryKeyPresent ? "Yes" : "No"} | Config: ${r.diskEncryptionConfigurationName ?? "—"}`;
                            })
                            .join("\n");
                        return `## FileVault Status — page ${page} (${results.length} of ${data.totalCount} total)\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 23c. jamf_get_laps_accounts ──────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_get_laps_accounts",
            {
                description:
                    "List LAPS-managed local admin accounts on a computer (username, account GUID, source), by " +
                    "name or serial. Uses the narrow-scope JAMF_LAPS_CLIENT_* tenant client, falling back to the " +
                    "Jamf Platform API Gateway (JAMF_PLATFORM_*) — the main tenant client lacks 'View Local Admin Password'. Use " +
                    "jamf_get_laps_password to read a specific account's current password. Requires Jamf.Write.",
                inputSchema: {
                    computer: z.string().describe("Computer name or serial number"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ computer, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const data: any = await client.getLapsAccounts(computer);
                    const accounts: any[] = data.results ?? [];

                    const text = toText(data, response_format, () => {
                        if (accounts.length === 0) return `No LAPS accounts found for "${computer}".`;
                        const rows = accounts
                            .map((a: any) => `- **${a.username}** | Source: ${a.userSource ?? "—"} | GUID: ${a.guid}`)
                            .join("\n");
                        return `## LAPS Accounts — "${computer}"\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 23d. jamf_get_laps_password ──────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_get_laps_password",
            {
                description:
                    "Read a LAPS-managed local admin account's CURRENT password on a computer, by name/serial and " +
                    "username. Returns a real, live credential — use deliberately for a specific troubleshooting " +
                    "need, not in a loop across many machines. Uses JAMF_LAPS_CLIENT_*, falling back to the Jamf " +
                    "Platform API Gateway (JAMF_PLATFORM_*). Use jamf_get_laps_accounts first to find the account username. " +
                    "Requires Jamf.Write; every call is audit-logged with the caller.",
                inputSchema: {
                    computer: z.string().describe("Computer name or serial number"),
                    username: z.string().describe("LAPS account username — use jamf_get_laps_accounts to find one"),
                    response_format: ResponseFormatSchema,
                },
                // Not readOnlyHint: returns a live admin credential, so clients should not auto-approve it.
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ computer, username, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    auditLogger.info("LAPS password read", { caller, computer, username });
                    const data = await client.getLapsPassword(computer, username);

                    const text = toText(data, response_format, () =>
                        `## LAPS Password — "${computer}" / ${data.username}\n\n\`${(data as any).password}\``
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 24. jamf_list_mobile_devices ─────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_mobile_devices",
            {
                description:
                    "List mobile devices (iOS/iPadOS/tvOS) across the whole JAMF fleet, optionally filtered by " +
                    "device type, managed state, or supervised state. Pages through the full result set for an " +
                    "accurate fleet-wide count and breakdown by type, managed/supervised state, and model. " +
                    "Use this for fleet counts rather than repeated single-device lookups.",
                inputSchema: {
                    type: z.string().optional().describe('Filter by device type, e.g. "ios", "tvos"'),
                    managed: z.boolean().optional().describe("Filter to only managed (true) or unmanaged (false) devices"),
                    supervised: z.boolean().optional().describe("Filter to only supervised (true) or unsupervised (false) devices"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ type, managed, supervised, response_format = "markdown" }) => {
                try {
                    const data = await client.listMobileDevices({ type, managed, supervised });

                    const text = toText(data, response_format, () => {
                        const devices: any[] = data.devices ?? [];
                        const filterNote = [
                            type && `type="${type}"`,
                            managed !== undefined && `managed=${managed}`,
                            supervised !== undefined && `supervised=${supervised}`,
                        ]
                            .filter(Boolean)
                            .join(", ");

                        if (devices.length === 0) {
                            return `No mobile devices found${filterNote ? ` matching ${filterNote}` : ""}.`;
                        }

                        const byType = new Map<string, number>();
                        const byManaged = new Map<string, number>();
                        const byModel = new Map<string, number>();
                        for (const d of devices) {
                            const t = d.type ?? "unknown";
                            const m = d.managed === null ? "unknown" : d.managed ? "managed" : "unmanaged";
                            const model = d.model ?? "Unknown";
                            byType.set(t, (byType.get(t) ?? 0) + 1);
                            byManaged.set(m, (byManaged.get(m) ?? 0) + 1);
                            byModel.set(model, (byModel.get(model) ?? 0) + 1);
                        }

                        const sortedEntries = (m: Map<string, number>) =>
                            [...m.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `- **${k}:** ${v}`).join("\n");

                        const rows = devices
                            .slice(0, 50)
                            .map(
                                (d: any) =>
                                    `- **${d.name ?? "Unknown"}** | ${d.model ?? "—"} | Managed: ${d.managed === null ? "—" : d.managed ? "Yes" : "No"} | Supervised: ${d.supervised === null ? "—" : d.supervised ? "Yes" : "No"} | Serial: ${d.serialNumber ?? "—"}`
                            )
                            .join("\n");

                        const truncationNote = data.truncated
                            ? `\n\n_⚠️ Hit the pagination safety cap — counts above reflect only the first ${devices.length} devices fetched, not necessarily the entire tenant._`
                            : "";

                        return (
                            [
                                `## Mobile Devices${filterNote ? ` (${filterNote})` : ""} — ${devices.length} total`,
                                `### By Type\n${sortedEntries(byType)}`,
                                `### By Managed State\n${sortedEntries(byManaged)}`,
                                `### By Model\n${sortedEntries(byModel)}`,
                                `### Devices (showing ${Math.min(50, devices.length)} of ${devices.length})\n${rows}${devices.length > 50 ? `\n_…and ${devices.length - 50} more_` : ""}`,
                            ].join("\n\n") + truncationNote
                        );
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 25. jamf_create_script ────────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_script",
            {
                description:
                    "Create or update a JAMF Pro script, identified by name (upsert — re-running with the same " +
                    "name OVERWRITES that script's contents and parameters, it does not create a duplicate). " +
                    "Parameters 4-11 are available for custom use (JAMF reserves 1-3 for mount point, computer " +
                    "name, and username at runtime).",
                inputSchema: {
                    name: z.string().describe("Script name — used as the upsert key"),
                    scriptContents: z.string().describe("The full script body (e.g. bash or zsh source)"),
                    categoryName: z.string().optional().describe("Category name — must match an existing JAMF category (see jamf_list_categories)"),
                    info: z.string().optional().describe("Longer description shown in JAMF Pro"),
                    notes: z.string().optional(),
                    priority: z.enum(["BEFORE", "AFTER"]).optional().describe("Execution priority relative to package installs"),
                    osRequirements: z.string().optional().describe('e.g. "13.0.x" or a comma-separated list'),
                    parameter4: z.string().optional(),
                    parameter5: z.string().optional(),
                    parameter6: z.string().optional(),
                    parameter7: z.string().optional(),
                    parameter8: z.string().optional(),
                    parameter9: z.string().optional(),
                    parameter10: z.string().optional(),
                    parameter11: z.string().optional(),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({
                name, scriptContents, categoryName, info, notes, priority, osRequirements,
                parameter4, parameter5, parameter6, parameter7, parameter8, parameter9, parameter10, parameter11,
                response_format = "markdown",
            }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertScript({
                        name, scriptContents, categoryName, info, notes, priority, osRequirements,
                        parameter4, parameter5, parameter6, parameter7, parameter8, parameter9, parameter10, parameter11,
                    });
                    const text = toText(result, response_format, () =>
                        result.action === "created"
                            ? `Created script **${result.name}** (ID ${result.id}).`
                            : `Updated script **${result.name}** (ID ${result.id}).`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 26. jamf_upload_package ──────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_upload_package",
            {
                description:
                    "Upload a .pkg/.dmg installer to JAMF Pro and create (or update, if a package with the " +
                    "same packageName already exists) its package object. Re-running with the same packageName " +
                    "updates that package's metadata and replaces its uploaded bytes — it does not create a " +
                    "duplicate (the yearly re-publish case, e.g. Office or MATLAB version bumps). " +
                    "Pass exactly ONE of localFilePath or fileContentBase64. " +
                    "WORKFLOW FOR REAL INSTALLERS: tool-call arguments are capped at ~100KB by the HTTP layer, so " +
                    "for anything larger than ~70KB, first PUT the file to https://<this server>/uploads/<fileName> " +
                    "with the same Bearer token (see scripts/stage-upload.sh — `scripts/stage-upload.sh jamf <file>`), " +
                    "then pass the returned `path` as localFilePath. The file is streamed from disk (no buffering) " +
                    "and the staged copy is deleted after a successful upload. localFilePath must be a path on THIS " +
                    "MCP SERVER'S OWN FILESYSTEM (not the client's machine): either that staged path or, if " +
                    "configured, inside JAMF_PACKAGE_UPLOAD_DIR. fileContentBase64 (with fileName) is only practical " +
                    "for tiny packages — the whole decoded file is buffered in memory.",
                inputSchema: {
                    localFilePath: z.string().optional().describe(
                        "Absolute path on the MCP server's local filesystem: the `path` returned by PUT https://<this server>/uploads/<fileName> " +
                        "(required for anything larger than ~70KB — see scripts/stage-upload.sh), or a file inside JAMF_PACKAGE_UPLOAD_DIR if configured. " +
                        "Pass this OR fileContentBase64, not both."
                    ),
                    fileContentBase64: z.string().optional().describe(
                        "Base64-encoded file bytes, for uploading from the MCP client's machine instead of the server's filesystem. " +
                        "Pass this OR localFilePath, not both. Requires fileName."
                    ),
                    fileName: z.string().optional().describe("File name (with extension) — required when using fileContentBase64"),
                    packageName: z.string().describe("The package's display name in JAMF Pro (used as the upsert key)"),
                    categoryName: z.string().optional().describe("Category name — must match an existing JAMF category (see jamf_list_categories)"),
                    priority: z.number().int().min(1).max(20).optional().describe("Install priority (default: 10)"),
                    fillUserTemplate: z.boolean().optional(),
                    rebootRequired: z.boolean().optional(),
                    osInstall: z.boolean().optional().describe("True if this package is a full OS installer"),
                    suppressUpdates: z.boolean().optional(),
                    suppressFromDock: z.boolean().optional(),
                    suppressEula: z.boolean().optional(),
                    suppressRegistration: z.boolean().optional(),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({
                localFilePath, fileContentBase64, fileName, packageName, categoryName, priority, fillUserTemplate, rebootRequired,
                osInstall, suppressUpdates, suppressFromDock, suppressEula, suppressRegistration,
                response_format = "markdown",
            }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertPackage({
                        localFilePath, fileContentBase64, fileName, packageName, categoryName, priority,
                        fillUserTemplate, rebootRequired, osInstall,
                        suppressUpdates, suppressFromDock, suppressEula, suppressRegistration,
                    });
                    const text = toText(result, response_format, () =>
                        `${result.action === "created" ? "Created" : "Updated"} package **${result.packageName}** (ID ${result.id}, file "${result.fileName}") and uploaded its bytes successfully.`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 27. jamf_create_smart_group ──────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_smart_group",
            {
                description:
                    "Create or update an 'Application - detection' smart computer group in JAMF Pro, matching " +
                    "on exact Application Title + Application Version (upsert by name — rerunning for a version " +
                    "bump, e.g. re-publishing after MATLAB 2025b becomes 2026a, updates the existing group's " +
                    "criteria in place rather than creating a duplicate). NOTE: if you immediately reference a " +
                    "just-created group by name in jamf_create_policy or jamf_update_policy, JAMF's internal " +
                    "indexing can lag a few seconds and return a transient 409 — retry once if that happens.",
                inputSchema: {
                    name: z.string().describe("Smart group name — used as the upsert key"),
                    applicationTitle: z.string().describe('Exact application bundle name as JAMF inventories it, e.g. "MATLAB.app"'),
                    applicationVersion: z.string().describe('Exact version string to match, e.g. "25.2"'),
                    siteId: z.string().optional(),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ name, applicationTitle, applicationVersion, siteId, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertApplicationSmartGroup({ name, applicationTitle, applicationVersion, siteId });
                    const text = toText(result, response_format, () =>
                        result.action === "created"
                            ? `Created smart group **${result.name}** (ID ${result.id}) matching ${applicationTitle} == ${applicationVersion}.`
                            : `Updated smart group **${result.name}** (ID ${result.id}) to match ${applicationTitle} == ${applicationVersion}.`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 27b. jamf_create_smart_group_v2 ──────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_smart_group_v2",
            {
                description:
                    "Create or update a smart computer group in JAMF Pro with an arbitrary criteria list " +
                    "(upsert by name, like jamf_create_smart_group). Unlike jamf_create_smart_group — which only " +
                    "supports the 'Application Title + Version' detection pattern — this accepts any criteria " +
                    "Jamf's Classic API supports: extension attributes, 'Directory Service Group', 'Department', " +
                    "'Last Check-in', hardware fields, etc. Criteria are ANDed/ORed in the order given, matching " +
                    "how they'd be built in the Jamf Pro UI's smart group criteria table. NOTE: if you immediately " +
                    "reference a just-created group by name in jamf_create_policy or jamf_update_policy, JAMF's " +
                    "internal indexing can lag a few seconds and return a transient 409 — retry once if that happens.",
                inputSchema: {
                    name: z.string().describe("Smart group name — used as the upsert key"),
                    criteria: z
                        .array(z.object({
                            name: z.string().describe('Criterion field name, e.g. "Application Title", "Department", "Directory Service Group", or an extension attribute name'),
                            priority: z.number().optional().describe("Row order (defaults to array index)"),
                            and_or: z.enum(["and", "or"]).default("and"),
                            search_type: z.string().describe('Operator, e.g. "is", "is not", "like", "has", "greater than"'),
                            value: z.string(),
                            opening_paren: z.boolean().optional(),
                            closing_paren: z.boolean().optional(),
                        }))
                        .min(1)
                        .describe("Ordered list of criteria defining group membership"),
                    siteId: z.string().optional(),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ name, criteria, siteId, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertSmartGroup({ name, criteria, siteId });
                    const text = toText(result, response_format, () =>
                        result.action === "created"
                            ? `Created smart group **${result.name}** (ID ${result.id}) with ${criteria.length} criteria.`
                            : `Updated smart group **${result.name}** (ID ${result.id}) with ${criteria.length} criteria.`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 28. jamf_create_policy ────────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_policy",
            {
                description:
                    "Create or update a JAMF Pro policy scoped to one or more smart/static computer groups by name " +
                    "(upsert by name — rerunning with the same policy name updates the existing policy in place " +
                    "rather than creating a duplicate, matching jamf_create_script/jamf_upload_package). The update " +
                    "path replaces general/scope/self_service/packages/scripts/maintenance/disk_encryption/" +
                    "user_interaction with what's passed here — any of those left unset revert to this call's " +
                    "defaults, so pass the full desired policy config each time rather than assuming prior values " +
                    "persist. Scripts and packages are both optional and independent — a script-only policy (e.g. a " +
                    "maintenance/remediation policy with no package) is fully supported. diskEncryption's `apply` " +
                    "and `remediate` actions represent distinct intents (enable FileVault on an unencrypted Mac, " +
                    "vs. re-issue/escrow a key on an already-encrypted one) — confirmed live that combining fields " +
                    "from both in one policy silently no-ops the whole section, so use two separate policies if you " +
                    "need both behaviors. Does NOT support individual-computer, building, or department " +
                    "scoping/limitations, or configuration profiles — use smart/static computer groups for targeting.",
                inputSchema: {
                    name: z.string().describe("Policy display name"),
                    enabled: z.boolean().default(true),
                    triggerCheckin: z.boolean().optional(),
                    triggerEnrollmentComplete: z.boolean().optional(),
                    triggerLogin: z.boolean().optional(),
                    triggerStartup: z.boolean().optional(),
                    triggerOther: z.string().optional().describe('Custom event trigger name (for `jamf policy -trigger <name>`)'),
                    // Confirmed live (Jamf Pro 11.29.1) against an existing policy's own
                    // GET response — the real enum strings are "Once every day/week/month",
                    // not "Once per day/week/month" (a pre-existing mismatch in this schema
                    // found while investigating why frequency changes weren't sticking).
                    frequency: z
                        .enum(["Once per computer", "Once per user per computer", "Once per user", "Once every day", "Once every week", "Once every month", "Ongoing"])
                        .default("Once per computer"),
                    categoryName: z.string().optional(),
                    targetGroupNames: z.array(z.string()).default([]).describe("Smart/static computer group names to scope this policy to"),
                    exclusionGroupNames: z.array(z.string()).default([]).describe("Smart/static computer group names to exclude from scope"),
                    scripts: z
                        .array(z.object({
                            name: z.string(),
                            priority: z.enum(["Before", "After"]).default("After"),
                            parameter4: z.string().optional(),
                        }))
                        .default([])
                        .describe("Scripts to run, by name — must already exist (see jamf_create_script)"),
                    packages: z
                        .array(z.object({
                            name: z.string(),
                            action: z.enum(["Install", "Cache", "Install Cached"]).default("Install"),
                        }))
                        .default([])
                        .describe("Packages to deploy, by name — must already exist (see jamf_upload_package)"),
                    selfService: z
                        .object({
                            useForSelfService: z.boolean(),
                            displayName: z.string().optional(),
                            installButtonText: z.string().optional(),
                            description: z.string().optional(),
                        })
                        .optional(),
                    maintenanceRecon: z.boolean().default(false).describe("Update computer inventory (recon) when this policy runs"),
                    diskEncryption: z
                        .discriminatedUnion("action", [
                            z.object({
                                action: z.literal("apply"),
                                configurationName: z.string().describe("Disk Encryption Configuration name — see jamf_list_disk_encryption_configurations"),
                                authRestart: z.boolean().optional().describe("Require an authenticated restart to complete encryption (default: false)"),
                            }),
                            z.object({
                                action: z.literal("remediate"),
                                remediateKeyType: z.enum(["Individual", "Institutional"]).describe("Which recovery key type to re-issue/escrow"),
                                configurationName: z.string().optional().describe("Disk Encryption Configuration name — only relevant when remediateKeyType is Institutional"),
                            }),
                        ])
                        .optional()
                        .describe(
                            "FileVault behavior for this policy. `apply` enables FileVault on an unencrypted Mac; " +
                            "`remediate` re-issues/escrows a recovery key on an already-encrypted one — these are " +
                            "mutually exclusive intents, use separate policies if you need both."
                        ),
                    userInteraction: z
                        .object({
                            messageStart: z.string().optional().describe("Message shown to the user before the policy runs"),
                            allowUserToDefer: z.boolean().optional().describe("Allow the user to postpone running this policy"),
                            allowDeferralUntilUtc: z.string().optional().describe("ISO 8601 UTC deadline after which deferral is no longer allowed"),
                            allowDeferralMinutes: z.number().int().min(0).optional().describe("Minutes the user may defer by, each time they defer"),
                            messageFinish: z.string().optional().describe("Message shown to the user after the policy completes"),
                        })
                        .optional()
                        .describe("End-user notification/deferral settings for this policy"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({
                name, enabled, triggerCheckin, triggerEnrollmentComplete, triggerLogin, triggerStartup, triggerOther,
                frequency, categoryName, targetGroupNames, exclusionGroupNames, scripts, packages, selfService,
                maintenanceRecon, diskEncryption, userInteraction, response_format = "markdown",
            }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertPolicy({
                        name, enabled, triggerCheckin, triggerEnrollmentComplete, triggerLogin, triggerStartup, triggerOther,
                        frequency, categoryName, targetGroupNames, exclusionGroupNames, scripts, packages, selfService,
                        maintenanceRecon, diskEncryption, userInteraction,
                    });
                    const text = toText(result, response_format, () =>
                        result.action === "created"
                            ? `Created policy **${result.name}** (ID ${result.id}).`
                            : `Updated policy **${result.name}** (ID ${result.id}) in place.`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 29. jamf_update_policy ────────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_update_policy",
            {
                description:
                    "Enable/disable an existing JAMF Pro policy, change its execution frequency, and/or widen or " +
                    "narrow its scope by adding/removing target or exclusion computer groups (smart or static, by " +
                    "name). Safely merges with the policy's existing scope — reads the full current policy, merges " +
                    "only the requested changes, and writes the whole thing back. Does not touch triggers, scripts, " +
                    "packages, or Self Service settings — use this only for the enable/disable + frequency + " +
                    "scope-widening workflow (e.g. staged rollout). Because this can meaningfully widen deployment " +
                    "or disable an active fix, double-check the group names before calling.",
                inputSchema: {
                    policy: z.string().describe("Policy name or numeric ID — use jamf_list_policies to find one"),
                    enabled: z.boolean().optional().describe(
                        "Set to enable/disable the policy. WARNING: confirmed live (Jamf Pro 11.29.1) — reads of a " +
                        "just-changed `enabled` value can be genuinely non-monotonic (a read can show the new " +
                        "value, then revert to the old one, before finally settling) for up to a minute or more. " +
                        "This tool waits and re-checks before responding, but for anything operationally important " +
                        "(disabling an active fix, or re-enabling one), independently re-verify with jamf_get_policy " +
                        "after a minute rather than trusting this call's response alone — check `enabledChangeFailed`."
                    ),
                    frequency: z
                        .enum(["Once per computer", "Once per user per computer", "Once per user", "Once every day", "Once every week", "Once every month", "Ongoing"])
                        .optional()
                        .describe(
                            "Change the policy's execution frequency. WARNING: confirmed live (Jamf Pro 11.29.1) — " +
                            "this has the same non-monotonic read-lag behavior as `enabled` above (can take up to a " +
                            "minute or more to settle). The response's `frequencyChangeFailed` field and markdown " +
                            "output reflect the actual post-write value after this tool's own wait/re-check, not " +
                            "just what you asked for — check it rather than assuming success."
                        ),
                    addTargetGroupNames: z.array(z.string()).default([]),
                    removeTargetGroupNames: z.array(z.string()).default([]),
                    addExclusionGroupNames: z.array(z.string()).default([]),
                    removeExclusionGroupNames: z.array(z.string()).default([]),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({
                policy, enabled, frequency, addTargetGroupNames, removeTargetGroupNames, addExclusionGroupNames, removeExclusionGroupNames,
                response_format = "markdown",
            }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.updatePolicyScope(policy, {
                        enabled, frequency, addTargetGroupNames, removeTargetGroupNames, addExclusionGroupNames, removeExclusionGroupNames,
                    });
                    const text = toText(result, response_format, () => [
                        `## Policy **${result.name}** updated`,
                        `- **Enabled:** ${result.enabled ? "Yes" : "No"}${result.enabledChangeFailed ? " ⚠️ (requested change to " + enabled + " did NOT apply after waiting — re-verify with jamf_get_policy before trusting this)" : ""}`,
                        `- **Frequency:** ${result.frequency ?? "—"}${result.frequencyChangeFailed ? " ⚠️ (requested change to \"" + frequency + "\" did NOT apply after waiting — re-verify with jamf_get_policy before trusting this)" : ""}`,
                        `- **Target groups:** ${result.targetGroups.join(", ") || "none"}`,
                        `- **Exclusion groups:** ${result.exclusionGroups.join(", ") || "none"}`,
                    ].join("\n"));
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 29a2. jamf_update_policy_scripts ─────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_update_policy_scripts",
            {
                description:
                    "Add or remove scripts on an existing JAMF Pro policy without touching anything else about " +
                    "it (scope, triggers, frequency, packages, Self Service). Unlike jamf_update_policy (which " +
                    "deliberately never touches scripts) or a naive re-upsert (which resets every other field to " +
                    "a default unless re-specified), this reads the policy's current script list, merges in just " +
                    "the requested add/remove, and writes back only the scripts section. Useful for e.g. attaching " +
                    "a pre-install cleanup script ahead of a package install (priority \"Before\"). " +
                    "CAVEAT (confirmed live): for multiple scripts sharing the same priority, Jamf's actual " +
                    "execution order does not reliably follow the order they're sent/displayed in — a real run " +
                    "was observed to swap two same-priority scripts despite both this tool's response and a " +
                    "follow-up jamf_get_policy read showing the intended order. If exact ordering among same-" +
                    "priority scripts matters, verify the real run order via jamf_get_computer_policy_logs after " +
                    "a live execution rather than trusting the displayed order.",
                inputSchema: {
                    policy: z.string().describe("Policy name or numeric ID — use jamf_list_policies to find one"),
                    addScripts: z
                        .array(z.object({
                            name: z.string().describe("Script name — use jamf_list_scripts to find one"),
                            priority: z.enum(["Before", "After"]).default("After").describe("Run before or after package installs"),
                            parameter4: z.string().optional().describe("Value for the script's parameter 4 (Jamf reserves 1-3), if it takes one"),
                        }))
                        .default([])
                        .describe("Scripts to add. If a script with the same name is already on the policy, it's replaced (not duplicated)."),
                    removeScriptNames: z.array(z.string()).default([]).describe("Script names to remove from the policy"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ policy, addScripts = [], removeScriptNames = [], response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.updatePolicyScripts(policy, { addScripts, removeScriptNames });
                    const text = toText(result, response_format, () =>
                        `## Policy **${result.name}** scripts updated\n\n` +
                        (result.scripts.length
                            ? result.scripts.map((s: any) => `- **${s.name}** (${s.priority})`).join("\n")
                            : "_No scripts attached._")
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 29b. jamf_upload_policy_icon ──────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_upload_policy_icon",
            {
                description:
                    "Upload a Self Service icon image for an existing JAMF Pro policy (name or numeric ID). " +
                    "Confirmed working via POST /JSSResource/fileuploads/policies/id/{id}. Verifies the icon " +
                    "actually stuck with a follow-up read (Classic API writes here can return a 201 but silently " +
                    "no-op) and retries once automatically before reporting failure — check `success` and " +
                    "`retried` in the result rather than assuming the call worked just because it didn't throw.",
                inputSchema: {
                    policy: z.string().describe("Policy name or numeric ID — use jamf_list_policies to find one"),
                    fileContentBase64: z.string().describe("Icon image bytes, base64-encoded (PNG/JPG, small file)"),
                    fileName: z.string().describe("File name for the upload, e.g. \"icon.png\" (extension matters — Jamf infers content type from it)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ policy, fileContentBase64, fileName, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.uploadPolicyIcon(policy, fileContentBase64, fileName);
                    const text = toText(result, response_format, () =>
                        result.success
                            ? `## Icon uploaded for **${result.policyName}** (ID: ${result.policyId})\n- Icon: ${result.iconFilename ?? "set"} (ID ${result.iconId})${result.retried ? "\n- Note: first upload attempt silently didn't stick; a retry succeeded." : ""}`
                            : `## ⚠️ Icon upload for **${result.policyName}** (ID: ${result.policyId}) did not stick\nBoth the initial attempt and one retry returned success but a follow-up read shows no icon set. Re-check with jamf_get_policy, and consider retrying this call again.`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 29b. jamf_list_printers ──────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_printers",
            {
                description:
                    "List printer objects defined in JAMF Pro (Settings > Computer Management > Printers) — the " +
                    "queues a policy's Printers payload maps on Macs. Optionally filter by name (case-insensitive " +
                    "substring). Use jamf_get_printer for a printer's URI, model and PPD.",
                inputSchema: {
                    name: z.string().optional().describe("Optional name filter (case-insensitive substring match)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ name, response_format = "markdown" }) => {
                try {
                    const data = await client.getPrinters(name);
                    const printers: any[] = data.results ?? [];
                    const text = toText(data, response_format, () => {
                        if (printers.length === 0) return name ? `No printers found matching "${name}".` : "No printers found.";
                        const rows = printers.map((p: any) => `- **${p.name}** (ID: ${p.id})`).join("\n");
                        return `## Printers (${printers.length})\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 29c. jamf_get_printer ────────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_printer",
            {
                description:
                    "Get a JAMF Pro printer object by name or numeric ID: CUPS name, device URI, model, the PPD " +
                    "path it installs to, and a summary of the PPD it pushes (driver version, model, the vendor " +
                    "filter/icon/utility paths the PPD expects to already be on the Mac). A Jamf printer object " +
                    "installs only the PPD, never the driver, so those paths must come from a separate driver " +
                    "package. Set includePpd to get the full PPD text (can be several MB).",
                inputSchema: {
                    printer: z.string().describe("Printer name or numeric ID — use jamf_list_printers to find one"),
                    includePpd: z.boolean().default(false).describe("Include the full PPD text (ppd_contents). Default false."),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ printer, includePpd = false, response_format = "markdown" }) => {
                try {
                    const data: any = await client.getPrinter(printer);
                    const ppd: string = data.ppd_contents ?? "";
                    const ppdSummary = summarizePpd(ppd);
                    const { ppd_contents, ...rest } = data;
                    const out = includePpd ? { ...data, ppdSummary } : { ...rest, ppdSummary };
                    const text = toText(out, response_format, () => {
                        const lines = [
                            `## ${data.name ?? `Printer ${printer}`}`,
                            `- **ID:** ${data.id ?? "—"}`,
                            `- **CUPS name:** ${data.CUPS_name || "—"}`,
                            `- **URI:** ${data.uri || "—"}`,
                            `- **Model:** ${data.model || "—"}`,
                            `- **Category:** ${data.category || "—"}`,
                            `- **Location:** ${data.location || "—"}`,
                            `- **Use generic PPD:** ${data.use_generic ? "Yes" : "No"}`,
                            `- **Make default:** ${data.make_default ? "Yes" : "No"}`,
                            `- **PPD path:** ${data.ppd_path || "—"}`,
                            `\n### PPD (${ppdSummary.bytes.toLocaleString()} bytes)`,
                            ...Object.entries(ppdSummary.keywords).map(([k, v]) => `- **${k}:** ${(v as string[]).join("; ")}`),
                            includePpd ? `\n### PPD contents\n\`\`\`\n${ppd}\n\`\`\`` : "",
                        ];
                        return lines.filter(Boolean).join("\n");
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 30. jamf_list_ldap_servers ───────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_ldap_servers",
            {
                description:
                    "List LDAP servers configured in JAMF Pro (Settings > System > LDAP Servers). Use the " +
                    "returned ID with jamf_search_directory_user/jamf_search_directory_group, or omit serverId " +
                    "on those tools to search all configured servers.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getLdapServers();
                    const servers: any[] = data.results ?? [];
                    const text = toText(data, response_format, () => {
                        if (servers.length === 0) return "No LDAP servers configured.";
                        const rows = servers.map((s: any) => `- **${s.name}** (ID: ${s.id})`).join("\n");
                        return `## LDAP Servers (${servers.length})\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 31. jamf_search_directory_user ───────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_search_directory_user",
            {
                description:
                    "Search a configured LDAP server for a directory user by username. Returns the raw match — " +
                    "field names (e.g. username/realname/email_address) depend on how that server's attribute " +
                    "mappings are configured in Jamf Pro, so treat the raw result as authoritative. This searches " +
                    "the directory service directly, NOT existing Jamf Pro User objects (use jamf_list_computers " +
                    "or a Jamf User lookup for that) — use jamf_import_directory_user to create a Jamf Pro User " +
                    "from a directory match.",
                inputSchema: {
                    username: z.string().describe("Directory username to search for"),
                    serverId: z.string().describe("LDAP server ID — use jamf_list_ldap_servers to find one"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ username, serverId, response_format = "markdown" }) => {
                try {
                    const data = await client.searchLdapUsers(serverId, username);
                    const text = toText(data, response_format, () => {
                        if (data.results.length === 0) return `No directory match for "${username}" on LDAP server ${serverId}.`;
                        return `## Directory match for "${username}"\n\n\`\`\`json\n${JSON.stringify(data.results, null, 2)}\n\`\`\``;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 32. jamf_search_directory_group ──────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_search_directory_group",
            {
                description:
                    "Search a configured LDAP server for a directory group by name, or (with username) check " +
                    "whether a specific user is a member of that group. Returns the raw match — field names " +
                    "depend on that server's attribute mappings in Jamf Pro.",
                inputSchema: {
                    groupName: z.string().describe("Directory group name to search for"),
                    username: z.string().optional().describe("If given, checks this user's membership in the group instead of just searching for the group"),
                    serverId: z.string().describe("LDAP server ID — use jamf_list_ldap_servers to find one"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ groupName, username, serverId, response_format = "markdown" }) => {
                try {
                    const data = username
                        ? await client.checkLdapGroupMembership(serverId, groupName, username)
                        : await client.searchLdapGroups(serverId, groupName);
                    const text = toText(data, response_format, () => {
                        if (data.results.length === 0) {
                            return username
                                ? `"${username}" is not a member of "${groupName}" on LDAP server ${serverId} (or the group doesn't exist).`
                                : `No directory match for group "${groupName}" on LDAP server ${serverId}.`;
                        }
                        const header = username ? `## Membership check: "${username}" in "${groupName}"` : `## Directory match for group "${groupName}"`;
                        return `${header}\n\n\`\`\`json\n${JSON.stringify(data.results, null, 2)}\n\`\`\``;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 33. jamf_import_directory_user ───────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_import_directory_user",
            {
                description:
                    "Import a directory account as a Jamf Pro User object — the actual fix for a 'Directory " +
                    "Service Group shows 0 members' issue (smart user groups match against Jamf Pro User objects, " +
                    "not raw directory accounts). Idempotent: if a Jamf User with this username already exists, " +
                    "returns it rather than creating a duplicate. Searches all configured LDAP servers for a " +
                    "match unless serverId is given. fullName/email/position always override whatever the " +
                    "directory match parsed to — pass them explicitly if the LDAP attribute mapping doesn't " +
                    "produce the right values, or to import a user with no directory match at all (fullName " +
                    "required in that case). The response always includes the raw ldapMatch so you can verify " +
                    "what was imported.",
                inputSchema: {
                    username: z.string().describe("Directory/Jamf username"),
                    serverId: z.string().optional().describe("LDAP server ID to search — omit to search all configured servers"),
                    fullName: z.string().optional().describe("Override display name (required if no directory match exists)"),
                    email: z.string().optional().describe("Override email address"),
                    position: z.string().optional().describe("Override job title/position"),
                    siteId: z.string().optional(),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ username, serverId, fullName, email, position, siteId, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.importDirectoryUser({ username, serverId, fullName, email, position, siteId });
                    const text = toText(result, response_format, () =>
                        result.action === "exists"
                            ? `Jamf User **${result.name}** (ID ${result.id}) already exists — no import needed.`
                            : `Imported **${result.name}** (ID ${result.id}) as a Jamf Pro User${result.matchedServerId ? ` from LDAP server ${result.matchedServerId}` : " (no directory match — created from overrides)"}.`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 34. jamf_test_directory_lookup ───────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_test_directory_lookup",
            {
                description:
                    "Passthrough for the Settings > Global > Cloud Identity Providers > Search test screen — " +
                    "confirms whether a group (and optionally a specific user's membership in it) resolves " +
                    "correctly against a Cloud Identity Provider (e.g. Entra ID/Azure AD sync), returning the " +
                    "same match-by-name/match-by-UUID result shown in the UI. This is the Cloud Identity Provider " +
                    "equivalent of jamf_search_directory_group, which is for classic LDAP servers instead. If " +
                    "idpId is omitted and exactly one Cloud Identity Provider is configured, it's used " +
                    "automatically; otherwise pass idpId to disambiguate.",
                inputSchema: {
                    groupName: z.string().describe("Directory group name to test"),
                    username: z.string().optional().describe("If given, tests this user's membership in the group instead of just resolving the group"),
                    idpId: z.string().optional().describe("Cloud Identity Provider ID — required only if more than one is configured"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ groupName, username, idpId, response_format = "markdown" }) => {
                try {
                    const data = await client.testCloudIdpLookup({ idpId, username, groupName });
                    const text = toText(data, response_format, () =>
                        `## Cloud Identity Provider test lookup (IdP ${data.idpId})\n\n\`\`\`json\n${JSON.stringify(data, null, 2)}\n\`\`\``
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 35. jamf_whoami ───────────────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_whoami",
            {
                description:
                    "Report the current JAMF API client's identity and privilege list (wraps GET /api/v1/auth). " +
                    "Use this to diagnose a bare 401/403 from another tool — it distinguishes 'client authenticated " +
                    "fine but its role lacks this one privilege' from 'bad token', without having to hand-construct " +
                    "the /api/v1/auth call yourself.",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data: any = await client.getAuthDetails();
                    const text = toText(data, response_format, () => {
                        // Confirmed live (Jamf Pro 11.29.1): the response nests
                        // everything under `account`, with privileges grouped by
                        // site ID under `account.privilegesBySite` (not a flat
                        // `privileges` array) — e.g. {"-1": ["Read Computers", ...]}.
                        const account = data.account ?? {};
                        const privilegesBySite: Record<string, string[]> = account.privilegesBySite ?? {};
                        const lines = [
                            `## JAMF API Client Identity`,
                            `- **Account:** ${account.username ?? "—"}`,
                            `- **Access Level:** ${account.accessLevel ?? "—"}`,
                            `- **Privilege Set:** ${account.privilegeSet ?? "—"}`,
                            `- **Current Site:** ${account.currentSiteId ?? "—"}`,
                        ];
                        for (const [siteId, privileges] of Object.entries(privilegesBySite)) {
                            lines.push(`- **Privileges (site ${siteId}, ${privileges.length}):**`);
                            privileges.forEach((p) => lines.push(`  - ${p}`));
                        }
                        return lines.join("\n");
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 36. jamf_list_disk_encryption_configurations ─────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_disk_encryption_configurations",
            {
                description:
                    "List Disk Encryption Configuration objects in JAMF Pro (Settings > Computer Management > " +
                    "Disk Encryption). These define the recovery-key type (Individual/Institutional) and escrow " +
                    "behavior that a policy's disk_encryption section references by ID — a distinct object type " +
                    "from a computer's own FileVault status (see jamf_get_filevault_status).",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getDiskEncryptionConfigurations();
                    const configs: any[] = data.results ?? [];
                    const text = toText(data, response_format, () => {
                        if (configs.length === 0) return "No Disk Encryption Configurations found.";
                        const rows = configs.map((c: any) => `- **${c.name}** (ID: ${c.id})`).join("\n");
                        return `## Disk Encryption Configurations (${configs.length})\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 36b. jamf_create_disk_encryption_configuration ───────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_disk_encryption_configuration",
            {
                description:
                    "Create or update a JAMF Pro Disk Encryption Configuration, identified by name (upsert — " +
                    "re-running with the same name updates the existing configuration in place, matching " +
                    "jamf_create_script/jamf_create_smart_group). Scoped to key_type=Individual only — an " +
                    "Institutional configuration additionally needs an uploaded recovery-key certificate, which " +
                    "this tool does not support; create those manually in the JAMF Pro UI instead. Reference the " +
                    "result by name in jamf_create_policy's diskEncryption parameter.",
                inputSchema: {
                    name: z.string().describe("Configuration name — used as the upsert key"),
                    fileVaultEnabledUsers: z
                        .enum(["Management Account", "Current or Next User", "Management Account And Current or Next User"])
                        .optional()
                        .describe('Which account(s) can unlock the encrypted disk (default: "Current or Next User")'),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({ name, fileVaultEnabledUsers, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertDiskEncryptionConfiguration({ name, fileVaultEnabledUsers });
                    const text = toText(result, response_format, () =>
                        result.action === "created"
                            ? `Created Disk Encryption Configuration **${result.name}** (ID ${result.id}).`
                            : `Updated Disk Encryption Configuration **${result.name}** (ID ${result.id}).`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 37. jamf_list_app_installer_titles ───────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_app_installer_titles",
            {
                description:
                    "List titles available in the JAMF App Catalog (Settings > App Installers) — the curated " +
                    "installer packages (e.g. Chrome, Zoom, Slack) deployable via jamf_create_app_installer_deployment. " +
                    "Distinct from jamf_list_packages, which lists manually-uploaded packages instead.",
                inputSchema: {
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed)"),
                    pageSize: z.number().int().min(1).max(999).default(200).describe("Results per page (default: 200)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ page = 0, pageSize = 200, response_format = "markdown" }) => {
                try {
                    const data = await client.getAppInstallerTitles(page, pageSize);
                    const titles: any[] = (data as any).results ?? [];
                    const text = toText(data, response_format, () => {
                        if (titles.length === 0) return "No app installer titles found.";
                        const rows = titles
                            .map((t: any) => `- **${t.titleName}** (ID: ${t.id}) | Publisher: ${t.publisher ?? "—"} | Version: ${t.version ?? "—"}`)
                            .join("\n");
                        return `## App Installer Titles (${(data as any).totalCount ?? titles.length} total)\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 38. jamf_get_app_installer_deployment ────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_app_installer_deployment",
            {
                description:
                    "Get a single App Installer deployment by name or numeric ID, or omit both to list all " +
                    "configured deployments. Use jamf_list_app_installer_titles first to find an appTitleId for " +
                    "jamf_create_app_installer_deployment.",
                inputSchema: {
                    deployment: z.string().optional().describe("Deployment name or numeric ID — omit to list all deployments"),
                    page: z.number().int().min(0).default(0).describe("Page number when listing all (0-indexed)"),
                    pageSize: z.number().int().min(1).max(999).default(200).describe("Results per page when listing all (default: 200)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ deployment, page = 0, pageSize = 200, response_format = "markdown" }) => {
                try {
                    if (!deployment) {
                        const data = await client.listAppInstallerDeployments(page, pageSize);
                        const deployments: any[] = (data as any).results ?? [];
                        const text = toText(data, response_format, () => {
                            if (deployments.length === 0) return "No app installer deployments found.";
                            // Confirmed live: the list endpoint's shape differs from the
                            // single-deployment detail endpoint — smartGroup/category/app
                            // are expanded nested objects here (not flat *Id fields), and
                            // it additionally includes a computerStatuses breakdown.
                            const rows = deployments
                                .map((d: any) => {
                                    const cs = d.computerStatuses ?? {};
                                    return `- **${d.name}** (ID: ${d.id}) | Enabled: ${d.enabled ? "Yes" : "No"} | Group: ${d.smartGroup?.name ?? "—"} | Installed: ${cs.installed ?? 0}, In Progress: ${cs.inProgress ?? 0}, Failed: ${cs.failed ?? 0}`;
                                })
                                .join("\n");
                            return `## App Installer Deployments (${(data as any).totalCount ?? deployments.length} total)\n\n${rows}`;
                        });
                        return { content: [{ type: "text", text }] };
                    }

                    const id = /^\d+$/.test(deployment)
                        ? deployment
                        : String(((await client.listAppInstallerDeployments(0, 999)) as any).results?.find(
                              (d: any) => d.name?.toLowerCase() === deployment.toLowerCase()
                          )?.id ?? "");
                    if (!id) return notFound(`app installer deployment "${deployment}"`);

                    const data: any = await client.getAppInstallerDeploymentDetail(id);
                    const text = toText(data, response_format, () => [
                        `## App Installer Deployment — ${data.name}`,
                        `- **ID:** ${data.id}`,
                        `- **Enabled:** ${data.enabled ? "Yes" : "No"}`,
                        `- **App Title ID:** ${data.appTitleId ?? "—"}`,
                        `- **Smart Group ID:** ${data.smartGroupId ?? "—"}`,
                        `- **Category ID:** ${data.categoryId ?? "—"}`,
                        `- **Site ID:** ${data.siteId ?? "—"}`,
                        `- **Deployment Type:** ${data.deploymentType ?? "—"}`,
                        `- **Update Behavior:** ${data.updateBehavior ?? "—"}`,
                        `- **Notification Interval (hrs):** ${data.notificationSettings?.notificationInterval ?? "—"}`,
                        `- **Deadline (days):** ${data.notificationSettings?.deadline ?? "—"}`,
                        `- **Latest Available Version:** ${data.latestAvailableVersion ?? "—"}`,
                        `- **Selected Version:** ${data.selectedVersion || "(auto-update to latest)"}`,
                    ].join("\n"));
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 39. jamf_create_app_installer_deployment ─────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_create_app_installer_deployment",
            {
                description:
                    "Create a new App Installer deployment — an ongoing Jamf-managed install/update subscription " +
                    "for a catalog title (see jamf_list_app_installer_titles), scoped to a smart computer group. " +
                    "NOT an upsert: deployment names aren't unique keys in Jamf, so re-running this always creates " +
                    "another deployment — use jamf_update_app_installer_deployment to change an existing one instead.",
                inputSchema: {
                    name: z.string().describe("Deployment display name"),
                    appTitleName: z.string().describe('Catalog title name, e.g. "Google Chrome" — see jamf_list_app_installer_titles'),
                    smartGroupName: z.string().describe("Smart computer group name to scope this deployment to"),
                    enabled: z.boolean().optional().describe("Default: true"),
                    categoryName: z.string().optional().describe("Category name — must match an existing JAMF category"),
                    siteId: z.string().optional().describe('Site ID, or "-1" for all sites (default)'),
                    deploymentType: z.enum(["INSTALL_AUTOMATICALLY", "SELF_SERVICE"]).optional().describe("Default: INSTALL_AUTOMATICALLY"),
                    updateBehavior: z.enum(["AUTOMATIC", "MANUAL"]).optional().describe("Default: AUTOMATIC"),
                    notificationInterval: z.number().int().min(1).optional().describe("Hours between end-user update notifications (default: 24)"),
                    deadline: z.number().int().min(0).optional().describe("Days before update is enforced (default: 7)"),
                    installPredefinedConfigProfiles: z.boolean().optional().describe("Default: false"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({
                name, appTitleName, smartGroupName, enabled, categoryName, siteId, deploymentType, updateBehavior,
                notificationInterval, deadline, installPredefinedConfigProfiles, response_format = "markdown",
            }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.createAppInstallerDeployment({
                        name, appTitleName, smartGroupName, enabled, categoryName, siteId, deploymentType,
                        updateBehavior, notificationInterval, deadline, installPredefinedConfigProfiles,
                    });
                    const text = toText(result, response_format, () =>
                        `Created app installer deployment **${result.name}** (ID ${result.id}).`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 40. jamf_update_app_installer_deployment ─────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_update_app_installer_deployment",
            {
                description:
                    "Update an existing App Installer deployment by name or numeric ID — enable/disable, " +
                    "re-scope to a different smart group, or change category/deployment-type/update-behavior/" +
                    "notification settings. Only the fields you pass are changed; everything else is left as-is.",
                inputSchema: {
                    deployment: z.string().describe("Deployment name or numeric ID — use jamf_get_app_installer_deployment to find one"),
                    enabled: z.boolean().optional(),
                    smartGroupName: z.string().optional().describe("New smart computer group name to scope this deployment to"),
                    categoryName: z.string().optional(),
                    deploymentType: z.enum(["INSTALL_AUTOMATICALLY", "SELF_SERVICE"]).optional(),
                    updateBehavior: z.enum(["AUTOMATIC", "MANUAL"]).optional(),
                    notificationInterval: z.number().int().min(1).optional(),
                    deadline: z.number().int().min(0).optional(),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true },
            },
            async ({
                deployment, enabled, smartGroupName, categoryName, deploymentType, updateBehavior,
                notificationInterval, deadline, response_format = "markdown",
            }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.updateAppInstallerDeployment(deployment, {
                        enabled, smartGroupName, categoryName, deploymentType, updateBehavior, notificationInterval, deadline,
                    });
                    const text = toText(result, response_format, () =>
                        `Updated app installer deployment **${result.name}** (ID ${result.id}).`
                    );
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 41. jamf_get_computer_policy_logs ────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_computer_policy_logs",
            {
                description:
                    "Get policy execution history for a single computer — JAMF Pro's computer History > Policy Logs " +
                    "view. Shows every policy that's run on this machine: policy name/ID, status (Completed/Failed/" +
                    "Pending), the user it ran as (if any), and completion time. Sorted most-recent-first. " +
                    "Useful for troubleshooting \"did policy X actually run on this machine, and did it succeed?\"",
                inputSchema: {
                    computer: z.string().describe("Computer name or serial number"),
                    policyName: z.string().optional().describe("Optional filter: policy name (case-insensitive substring match)"),
                    status: z.string().optional().describe('Optional filter: exact status match, e.g. "Completed", "Failed", "Pending"'),
                    limit: z.number().int().min(1).max(1000).optional().describe("Max log entries to return (default 100, most recent first)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ computer, policyName, status, limit, response_format = "markdown" }) => {
                try {
                    const data = await client.getComputerPolicyLogs(computer, { policyName, status, limit });

                    const text = toText(data, response_format, () => {
                        const logs: any[] = data.logs ?? [];
                        if (logs.length === 0) {
                            const filters = [policyName && `policy: "${policyName}"`, status && `status: "${status}"`].filter(Boolean).join(", ");
                            return `No policy log entries found for "${computer}"${filters ? ` matching ${filters}` : ""}.`;
                        }
                        const rows = logs
                            .map((l: any) =>
                                `- **${l.policy_name}** (ID: ${l.policy_id}) | ${l.status} | ${l.date_completed ?? "—"}${l.username ? ` | as ${l.username}` : ""}`
                            )
                            .join("\n");
                        const truncNote = data.summary.truncated
                            ? `\n\n_Showing ${data.summary.returnedLogs} of ${data.summary.filteredLogs} matching entries — increase \`limit\` to see more._`
                            : "";
                        return `## Policy Logs — "${computer}" (${data.summary.filteredLogs} of ${data.summary.totalLogs} total)\n\n${rows}${truncNote}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 42. jamf_get_policy_fleet_status ─────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_policy_fleet_status",
            {
                description:
                    "Get fleet-wide rollout status for a single policy: resolves its scope (direct computers plus " +
                    "computer groups, minus exclusions), then checks each scoped computer's most recent run of this " +
                    "specific policy. Answers \"is this policy actually rolling out / failing broadly?\" — heavier " +
                    "than jamf_get_computer_policy_logs (single computer) since it has to check every scoped " +
                    "computer's history individually. Refuses policies scoped to All Computers (too broad to check " +
                    "one-by-one) — narrow the scope first, or use jamf_get_computer_policy_logs for specific " +
                    "machines. Does NOT account for scope limitations (network segments, LDAP users/groups) — only " +
                    "direct computers and computer groups (smart or static), minus exclusions.",
                inputSchema: {
                    policy: z.string().describe("Policy name or numeric ID — use jamf_list_policies to find one"),
                    maxComputers: z.number().int().min(1).max(1000).optional().describe(
                        "Max scoped computers to check (default 100) — each check is its own API call, so large " +
                        "scopes are capped rather than checked exhaustively. See droppedCount in the result."
                    ),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ policy, maxComputers, response_format = "markdown" }) => {
                try {
                    const data = await client.getPolicyFleetStatus(policy, { maxComputers });

                    const text = toText(data, response_format, () => {
                        if (data.allComputers) {
                            return `## Policy Fleet Status — "${data.policyName}"\n\n${(data as any).note}`;
                        }
                        const computers: any[] = data.computers ?? [];
                        if (computers.length === 0) {
                            return `## Policy Fleet Status — "${data.policyName}"\n\nThis policy has no computers or computer groups directly in scope (${data.summary.totalTargeted} targeted).`;
                        }
                        const statusRows = Object.entries(data.summary.byStatus)
                            .map(([status, count]) => `- **${status}:** ${count}`)
                            .join("\n");
                        const computerRows = computers
                            .map((c: any) => `- **${c.name}** (${c.serial ?? "no serial"}) | ${c.status}${c.lastRun ? ` | ${c.lastRun}` : ""}${c.error ? ` | ${c.error}` : ""}`)
                            .join("\n");
                        const droppedNote = data.summary.droppedCount > 0
                            ? `\n\n_${data.summary.droppedCount} scoped computers not checked — increase \`maxComputers\` to see more (${data.summary.totalTargeted} total targeted)._`
                            : "";
                        return [
                            `## Policy Fleet Status — "${data.policyName}"`,
                            `Checked ${data.summary.checked} of ${data.summary.totalTargeted} scoped computers.`,
                            `\n### By Status\n${statusRows}`,
                            `\n### Computers\n${computerRows}`,
                            droppedNote,
                        ].filter(Boolean).join("\n");
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 43. jamf_list_compliance_baselines ───────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_compliance_baselines",
            {
                description:
                    "List the mSCP (macOS Security Compliance Project) baselines available for Jamf Pro's " +
                    "Compliance Benchmarks feature — CIS Level 1/2, NIST, etc. This is Jamf's baseline catalog, " +
                    "not this tenant's own configured benchmarks (see jamf_list_compliance_benchmarks for those); " +
                    "it should return results even for a tenant with zero benchmarks configured yet. Read-only — " +
                    "this codebase does not expose creating or deleting a benchmark, since that's a fleet-wide " +
                    "security-posture change requiring an explicit human decision in the JAMF Pro console. " +
                    "Requires the environment-scoped Platform API credential (JAMF_PLATFORM_ENV_* + " +
                    "JAMF_PLATFORM_ENVIRONMENT_ID) with the compliance-benchmarks:read permission (see src/jamf/jamf-api.ts).",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getComplianceBaselines();
                    const baselines: any[] = data.results ?? [];
                    const text = toText(data, response_format, () => {
                        if (baselines.length === 0) return "No mSCP baselines returned.";
                        const rows = baselines
                            .map((b: any) => `- **${b.title}** (\`${b.baselineId}\`) — ${b.ruleCount} rules. ${b.description ?? ""}`)
                            .join("\n");
                        return `## mSCP Baselines (${baselines.length})\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 44. jamf_list_compliance_benchmarks ──────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_compliance_benchmarks",
            {
                description:
                    "List this tenant's own configured Compliance Benchmarks (baselines actually built/deployed " +
                    "here, as opposed to jamf_list_compliance_baselines' catalog of what's available to build). " +
                    "An empty result may simply mean this tenant hasn't configured any Compliance Benchmarks yet, " +
                    "not that something is broken. Use jamf_get_compliance_benchmark for one benchmark's full " +
                    "detail (rules, scope, enforcement mode, compliance percentage).",
                inputSchema: {
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ response_format = "markdown" }) => {
                try {
                    const data = await client.getComplianceBenchmarks();
                    const benchmarks: any[] = data.results ?? [];
                    const text = toText(data, response_format, () => {
                        if (benchmarks.length === 0) return "No Compliance Benchmarks configured for this tenant.";
                        const rows = benchmarks
                            .map((b: any) => `- **${b.title}** (ID \`${b.id}\`) — sync: ${b.syncState ?? "—"}${b.updateAvailable ? " (update available)" : ""}${b.modified ? " (locally modified)" : ""}`)
                            .join("\n");
                        return `## Compliance Benchmarks (${benchmarks.length})\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 45. jamf_get_compliance_benchmark ────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_compliance_benchmark",
            {
                description:
                    "Get full detail for a single Compliance Benchmark: its target device groups, enforcement " +
                    "mode (monitor-only vs. monitor-and-enforce), every rule (embedded inline — no separate call " +
                    "needed), and overall compliance percentage (best-effort — null if the benchmark has no " +
                    "reportable rules yet, which is a valid state, not an error). Use jamf_list_compliance_benchmarks " +
                    "to find a benchmark ID. For per-rule device pass/fail drill-down, see " +
                    "jamf_get_compliance_benchmark_devices.",
                inputSchema: {
                    benchmarkId: z.string().describe("Benchmark ID — see jamf_list_compliance_benchmarks"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ benchmarkId, response_format = "markdown" }) => {
                try {
                    const data = await client.getComplianceBenchmarkDetail(benchmarkId);
                    if (!data) return notFound(`Compliance Benchmark "${benchmarkId}"`);

                    const text = toText(data, response_format, () => {
                        const d: any = data;
                        const rules: any[] = d.rules ?? [];
                        const ruleRows = rules
                            .map((r: any) => `  - \`${r.id}\` ${r.title}${r.enabled === false ? " (disabled)" : ""} — ${r.sectionName ?? "—"}`)
                            .join("\n");
                        return [
                            `## Compliance Benchmark — ${d.title ?? benchmarkId}`,
                            `- **ID:** ${d.benchmarkId ?? benchmarkId}`,
                            `- **Baseline:** ${d.baselineId ?? "—"}`,
                            `- **Enforcement Mode:** ${d.enforcementMode ?? "—"}`,
                            `- **Target Device Groups:** ${(d.target?.deviceGroups ?? []).join(", ") || "—"}`,
                            `- **Compliance:** ${d.compliancePercentage != null ? `${d.compliancePercentage}%` : "— (no reportable rules yet)"}`,
                            `- **Update Available:** ${d.updateAvailable ? "Yes" : "No"}`,
                            `- **Last Updated:** ${d.lastUpdatedAt ?? "—"}`,
                            `\n### Rules (${rules.length})\n${ruleRows || "—"}`,
                        ].join("\n");
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 46. jamf_get_compliance_benchmark_devices ────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_compliance_benchmark_devices",
            {
                description:
                    "Per-rule device drill-down for one Compliance Benchmark: which devices passed, failed, or " +
                    "are unknown for a single rule. Use jamf_get_compliance_benchmark first to find the benchmark's " +
                    "rule IDs (in its rules array), then pass one here as ruleId. Paginated.",
                inputSchema: {
                    benchmarkId: z.string().describe("Benchmark ID — see jamf_list_compliance_benchmarks"),
                    ruleId: z.string().describe("Rule ID within the benchmark — see jamf_get_compliance_benchmark's rules array"),
                    deviceSearch: z.string().optional().describe("Filter by matching device name or device ID"),
                    ruleResult: z.enum(["PASSED", "FAILED", "UNKNOWN"]).optional().describe("Filter to devices with this rule result"),
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed, default: 0)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100, max: 200)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ benchmarkId, ruleId, deviceSearch, ruleResult, page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const data = await client.getComplianceBenchmarkDevices(benchmarkId, ruleId, {
                        page, pageSize, deviceSearch, ruleResult,
                    });
                    const results: any[] = data.results ?? [];

                    const text = toText(data, response_format, () => {
                        if (results.length === 0) return `No devices found for rule "${ruleId}" (page ${page}).`;
                        const rows = results
                            .map((d: any) => `- **${d.deviceName ?? d.deviceId}** — ${d.state}`)
                            .join("\n");
                        return `## Devices for rule \`${ruleId}\` — page ${page} (${results.length} of ${data.totalCount} total)\n\n${rows}`;
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 47. jamf_list_blueprints ─────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_blueprints",
            {
                description:
                    "List Blueprints — Jamf Pro's declarative-device-management workflows (name, deployment " +
                    "state, last deployment result). Optional `search` matches against name/description " +
                    "server-side. Change blueprints with jamf_upsert_blueprint / jamf_deploy_blueprint / " +
                    "jamf_undeploy_blueprint / jamf_delete_blueprint. Confirmed live 2026-12-17 (7 real blueprints returned). Requires the environment-scoped " +
                    "Platform API credential (JAMF_PLATFORM_ENV_* + JAMF_PLATFORM_ENVIRONMENT_ID; see src/jamf/jamf-api.ts).",
                inputSchema: {
                    search: z.string().optional().describe("Search against blueprint name/description"),
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed, default: 0)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100, max: 200)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ search, page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const data = await client.getBlueprints({ search, page, pageSize });
                    const blueprints: any[] = data.results ?? [];
                    const text = toText(data, response_format, () => {
                        if (blueprints.length === 0) return "No blueprints found.";
                        const rows = blueprints
                            .map((b: any) => {
                                const state = b.deploymentState?.state ?? "—";
                                const last = b.deploymentState?.lastDeployment;
                                const lastNote = last ? ` | Last deployment: ${last.state} (${last.started})` : "";
                                return `- **${b.name ?? "(unnamed)"}** (\`${b.id}\`) — ${state}${lastNote}`;
                            })
                            .join("\n");
                        return `## Blueprints (${blueprints.length} of ${data.totalCount})\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 48. jamf_get_blueprint ───────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_blueprint",
            {
                description:
                    "Get full detail for a single Blueprint: scope (target device groups), steps and their " +
                    "component configuration, deployment state, and a status report (succeeded/failed/pending " +
                    "device counts for its last deployment). Use jamf_list_blueprints to find a blueprint ID. " +
                    "The report is null for a blueprint that has never been deployed (Jamf returns 404). Requires " +
                    "the environment-scoped Platform API credential (JAMF_PLATFORM_ENV_*; see src/jamf/jamf-api.ts).",
                inputSchema: {
                    blueprintId: z.string().describe("Blueprint ID (UUID) — see jamf_list_blueprints"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ blueprintId, response_format = "markdown" }) => {
                try {
                    const data = await client.getBlueprintDetail(blueprintId);
                    if (!data) return notFound(`Blueprint "${blueprintId}"`);

                    const text = toText(data, response_format, () => {
                        const d: any = data;
                        const deviceGroups: string[] = d.scope?.deviceGroups ?? [];
                        const steps: any[] = d.steps ?? [];
                        const stepRows = steps
                            .map((s: any) => {
                                const components: any[] = s.components ?? [];
                                const componentNames = components.map((c: any) => c.identifier).join(", ") || "—";
                                return `  - **${s.name ?? "Step"}**: ${componentNames}`;
                            })
                            .join("\n");
                        const report = d.report;
                        const reportLine = report
                            ? `- **Report:** ${report.succeeded ?? 0} succeeded, ${report.failed ?? 0} failed, ${report.pending ?? 0} pending`
                            : "- **Report:** unavailable";

                        return [
                            `## Blueprint — ${d.name ?? blueprintId}`,
                            `- **ID:** ${d.id ?? blueprintId}`,
                            `- **Deployment State:** ${d.deploymentState?.state ?? "—"}`,
                            `- **Target Device Groups:** ${deviceGroups.join(", ") || "—"}`,
                            reportLine,
                            `\n### Steps (${steps.length})\n${stepRows || "—"}`,
                        ].join("\n");
                    });

                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 49. jamf_list_blueprint_components ───────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_blueprint_components",
            {
                description:
                    "List the catalog of components (payload types) available to build blueprints from — " +
                    "Software Updates, Configuration Profile, Custom Declarations, etc. This is the catalog of " +
                    "what's available, not any particular blueprint's chosen components (see jamf_get_blueprint " +
                    "for those). Confirmed live 2026-12-17 (18 real components returned). Requires the " +
                    "environment-scoped Platform API credential (JAMF_PLATFORM_ENV_*; see src/jamf/jamf-api.ts).",
                inputSchema: {
                    page: z.number().int().min(0).default(0).describe("Page number (0-indexed, default: 0)"),
                    pageSize: z.number().int().min(1).max(200).default(100).describe("Results per page (default: 100, max: 200)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ page = 0, pageSize = 100, response_format = "markdown" }) => {
                try {
                    const data = await client.getBlueprintComponents({ page, pageSize });
                    const components: any[] = data.results ?? [];
                    const text = toText(data, response_format, () => {
                        if (components.length === 0) return "No blueprint components found.";
                        const rows = components
                            .map((c: any) => `- **${c.name ?? c.identifier}** (\`${c.identifier}\`) — ${c.description ?? ""}`)
                            .join("\n");
                        return `## Blueprint Components (${components.length} of ${data.totalCount})\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 50. jamf_request_computer_log ────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_request_computer_log",
            {
                description:
                    "Queue a collection of /var/log/jamf.log (last 300 lines) plus the Mac's running jamf processes. " +
                    "There's no API for pulling a file off a Mac, so this goes through inventory: it adds the Mac to " +
                    "the scope of policy \"UTIL - Collect jamf.log\" and flushes that policy's logs. At its next " +
                    "check-in (usually about 15 minutes) the Mac writes the snapshot and runs recon, and the EA " +
                    "\"Collected jamf.log\" reports it. Read it with jamf_get_computer_log. Also drops computers that " +
                    "already ran it from the policy's scope. If the Mac's jamf agent is hung, it won't run at all; " +
                    "jamf_get_computer_log will keep showing `pending` while lastContactTime stops moving.",
                inputSchema: {
                    computer: z.string().describe("Computer name or serial number"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: false },
            },
            async ({ computer, response_format = "markdown" }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const data = await client.requestComputerLog(computer);
                    const text = toText(data, response_format, () => {
                        const pruned = data.prunedComputers.length
                            ? `\n- Removed from scope (already collected): ${data.prunedComputers.join(", ")}`
                            : "";
                        return `## jamf.log requested: ${data.computerName}\n\n` +
                            `- Policy: **${data.policyName}** (ID ${data.policyId}), logs flushed\n` +
                            `- Requested: ${data.requestedAt}\n` +
                            `- Last check-in: ${data.lastContactTime ?? "unknown"}\n` +
                            `- Requests pending on the policy: ${data.pendingComputers}${pruned}\n\n` +
                            `Runs at the Mac's next check-in. Read it with jamf_get_computer_log.`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 51. jamf_get_computer_log ────────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_get_computer_log",
            {
                description:
                    "Read the jamf.log snapshot collected by jamf_request_computer_log from the Mac's inventory " +
                    "(EA \"Collected jamf.log\"). Status: `pending` (queued, hasn't run yet; compare lastContactTime), " +
                    "`failed` (the collection policy failed), `collected` (snapshot below; check collectedAt), or " +
                    "`none` (nothing collected in the last 24 hours). The snapshot starts with running jamf processes; " +
                    "a `jamf policy` that isn't marked [this run] and has a long elapsed time is a hung run, the usual " +
                    "reason Self Service spins without logging anything.",
                inputSchema: {
                    computer: z.string().describe("Computer name or serial number"),
                    maxLines: z.number().int().min(1).max(2000).optional().describe("Return only the last N lines of the snapshot (default: all)"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ computer, maxLines, response_format = "markdown" }) => {
                try {
                    const data = await client.getComputerLog(computer);
                    if (data.snapshot && maxLines) {
                        data.snapshot.text = data.snapshot.text.split("\n").slice(-maxLines).join("\n");
                    }
                    const text = toText(data, response_format, () => {
                        const head = `## jamf.log: ${data.computerName} (${data.status})\n\n` +
                            `- Last check-in: ${data.lastContactTime ?? "unknown"}; last inventory: ${data.reportDate ?? "unknown"}\n` +
                            `- Collection policy last run: ${data.lastRun ? `${data.lastRun.status} at ${data.lastRun.dateCompletedUtc}` : "never (or flushed)"}\n`;
                        if (!data.eaFound) {
                            return head + `\nEA "Collected jamf.log" isn't on this computer's record. Check that it exists and is enabled.`;
                        }
                        if (!data.snapshot) {
                            const hint = data.status === "pending"
                                ? "Waiting for the Mac's next check-in."
                                : data.status === "failed"
                                    ? "The collection policy failed on this Mac. Check jamf_get_computer_policy_logs, or request again."
                                    : "Nothing collected in the last 24 hours. Run jamf_request_computer_log first.";
                            return head + `\n${hint}`;
                        }
                        const note = data.status === "pending"
                            ? `\n_A newer request is still pending; this snapshot is from ${data.snapshot.collectedAt}._\n`
                            : "";
                        return head + `- Collected: ${data.snapshot.collectedAt ?? "unknown"}\n${note}\n\`\`\`\n${data.snapshot.text}\n\`\`\``;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }
    // ── 52. jamf_list_device_groups ──────────────────────────────────────────
    if (hasRole(roles, JAMF_READ)) {
        server.registerTool(
            "jamf_list_device_groups",
            {
                description:
                    "List Jamf Platform device groups — the IDs blueprints are scoped by (one per Jamf Pro " +
                    "smart/static group) — with member counts. `search` filters by name substring. " +
                    "Requires JAMF_PLATFORM_ENV_* env vars.",
                inputSchema: {
                    search: z.string().optional().describe("Case-insensitive name substring"),
                    response_format: ResponseFormatSchema,
                },
                annotations: { readOnlyHint: true, openWorldHint: true },
            },
            async ({ search, response_format = "markdown" }) => {
                try {
                    const groups = await client.getDeviceGroups(search);
                    const text = toText(groups, response_format, () => {
                        if (groups.length === 0) return "No device groups found.";
                        const rows = groups
                            .map((g: any) => `- **${g.name}** (\`${g.id}\`) — ${g.memberCount ?? "?"} members`)
                            .join("\n");
                        return `## Device Groups (${groups.length})\n\n${rows}`;
                    });
                    return { content: [{ type: "text", text }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 53. jamf_upsert_blueprint ────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_upsert_blueprint",
            {
                description:
                    "Create a Blueprint, or update the one with this exact name. On update only the fields you " +
                    "pass change; `steps` replaces all steps. Run with dryRun: true first — it returns the " +
                    "before/after of every field that would change and writes nothing. Never deploys: a change to " +
                    "a deployed blueprint leaves it OUT_OF_DATE until jamf_deploy_blueprint. Steps are " +
                    "[{name, components: [{identifier, configuration}]}], the same shape jamf_get_blueprint " +
                    "returns in JSON; for a legacy configuration-profile payload use identifier " +
                    "\"com.jamf.ddm-configuration-profile\" with configuration {payloadContent: [{payloadType, ...keys}]}. " +
                    "After a real write, save the jamf_get_blueprint JSON to the DesktopManagement repo " +
                    "(context/blueprints/) — that's the change history.",
                inputSchema: {
                    name: z.string().describe("Blueprint name — the upsert key"),
                    description: z.string().optional(),
                    deviceGroups: z.array(z.string()).optional()
                        .describe("Device group Platform IDs or exact names (jamf_list_device_groups). Required on create."),
                    steps: z.array(z.record(z.string(), z.any())).optional().describe("Full list of steps. Required on create."),
                    dryRun: z.boolean().default(false).describe("Show the changes without writing (default false)"),
                },
                annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: true },
            },
            async ({ name, description, deviceGroups, steps, dryRun = false }) => {
                try {
                    if (!dryRun) assertRole(roles, JAMF_WRITE);
                    const result = await client.upsertBlueprint({ name, description, deviceGroups, steps, dryRun });
                    return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    // ── 54–55. jamf_deploy_blueprint / jamf_undeploy_blueprint ──────────────
    if (hasRole(roles, JAMF_WRITE)) {
        for (const deploy of [true, false]) {
            server.registerTool(
                deploy ? "jamf_deploy_blueprint" : "jamf_undeploy_blueprint",
                {
                    description: deploy
                        ? "Deploy a Blueprint (or redeploy an OUT_OF_DATE one) to every Mac in its device groups. " +
                          "Changes real devices' settings — check scope and content with jamf_get_blueprint first. " +
                          "Returns the deployment state and succeeded/failed/pending report."
                        : "Undeploy a Blueprint: its settings are removed from every Mac in its device groups. " +
                          "The blueprint itself is kept and can be redeployed.",
                    inputSchema: {
                        blueprint: z.string().describe("Blueprint ID or exact name"),
                    },
                    annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: true },
                },
                async ({ blueprint }) => {
                    try {
                        assertRole(roles, JAMF_WRITE);
                        const result = await client.setBlueprintDeployed(blueprint, deploy);
                        return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
                    } catch (err) {
                        return errorResult(err);
                    }
                }
            );
        }
    }

    // ── 56. jamf_delete_blueprint ────────────────────────────────────────────
    if (hasRole(roles, JAMF_WRITE)) {
        server.registerTool(
            "jamf_delete_blueprint",
            {
                description:
                    "Permanently delete a Blueprint. Refuses unless it is NOT_DEPLOYED — run " +
                    "jamf_undeploy_blueprint first. Save its jamf_get_blueprint JSON beforehand if you may want it back.",
                inputSchema: {
                    blueprint: z.string().describe("Blueprint ID or exact name"),
                },
                annotations: { readOnlyHint: false, openWorldHint: true, destructiveHint: true },
            },
            async ({ blueprint }) => {
                try {
                    assertRole(roles, JAMF_WRITE);
                    const result = await client.deleteBlueprint(blueprint);
                    return { content: [{ type: "text", text: `Deleted blueprint **${result.name}** (\`${result.id}\`).` }] };
                } catch (err) {
                    return errorResult(err);
                }
            }
        );
    }

    return server;
}

// ─── HTTP Server ─────────────────────────────────────────────────────────────

async function main() {
    const app = express();
    // Mounted before routes so it wraps everything below, including /health and /metrics itself.
    app.use(metricsMiddleware);
    // NOTE: no global express.json() — its 100KB limit applies only to /mcp (mounted below), and
    // /uploads must see the raw request stream so installers can be piped straight to disk.

    const PORT = parseInt(process.env.PORT ?? "3001", 10);
    const publicUrl = process.env.JAMF_MCP_PUBLIC_URL;
    const entraOAuthEnabled = process.env.ENTRA_OAUTH_ENABLED === "true";
    const resourceMetadataUrl = publicUrl ? getOAuthProtectedResourceMetadataUrl(new URL(`${publicUrl}/mcp`)) : undefined;

    if (entraOAuthEnabled) {
        if (!publicUrl) {
            throw new Error("JAMF_MCP_PUBLIC_URL must be set when ENTRA_OAUTH_ENABLED=true");
        }
        const tenantId = process.env.ENTRA_TENANT_ID;
        if (!tenantId) {
            throw new Error("ENTRA_TENANT_ID must be set when ENTRA_OAUTH_ENABLED=true");
        }
        app.use(
            mcpAuthMetadataRouter({
                oauthMetadata: buildEntraOAuthMetadata(tenantId),
                resourceServerUrl: new URL(`${publicUrl}/mcp`),
                resourceName: "JAMF Pro MCP Server",
            })
        );
    }

    // Shared by /mcp and /uploads so both endpoints accept exactly the same credentials.
    const mcpAuthOptions = {
        staticTokenEnvVar: "JAMF_MCP_AUTH_TOKEN",
        allRoles: JAMF_ALL_ROLES,
        entraVerifier: createEntraVerifier({
            tenantId: process.env.ENTRA_TENANT_ID ?? "",
            audience: [process.env.ENTRA_RESOURCE_APP_ID_URI, process.env.ENTRA_RESOURCE_APP_ID].filter(
                (v): v is string => !!v
            ),
        }),
        entraEnabledEnvVar: "ENTRA_OAUTH_ENABLED",
        resourceMetadataUrl,
    };

    app.use("/mcp", requireMcpAuth(mcpAuthOptions));
    // Parsed after auth so unauthenticated callers can't make us buffer a JSON body.
    app.use("/mcp", express.json());

    // Staged-upload side door for installers too large for a JSON tool call (see utils/uploads.ts).
    app.use(
        createUploadRouter({
            auth: mcpAuthOptions,
            requiredRole: JAMF_WRITE,
            allowedExtensions: [".pkg", ".dmg"],
            label: "jamf-mcp",
        })
    );
    startUploadSweeper();

    // Bounds how many /mcp requests this process handles concurrently — see
    // limitConcurrentRequests()'s doc comment (closes MCP_TOOL_GAPS.md gap #15).
    // Mounted after requireMcpAuth so an unauthenticated request can't occupy a queue slot.
    app.use("/mcp", limitConcurrentRequests(parseInt(process.env.MCP_MAX_CONCURRENT_REQUESTS ?? "8", 10)));

    // Each request gets its own transport (stateless mode — required for APIM / multi-instance)
    app.post("/mcp", async (req: Request, res: Response) => {
        try {
            const roles = req.auth?.extra.roles ?? [];
            const caller = req.auth?.extra.upn ?? req.auth?.clientId ?? "unknown";
            const server = createJamfMcpServer(roles, caller);
            const transport = new StreamableHTTPServerTransport({
                sessionIdGenerator: undefined, // stateless
            });

            res.on("close", () => {
                transport.close();
                server.close();
            });

            await server.connect(transport);
            await transport.handleRequest(req, res, req.body);
        } catch (err) {
            console.error("[jamf-mcp] Error handling request:", err);
            if (!res.headersSent) {
                res.status(500).json({ error: "Internal server error" });
            }
        }
    });

    // MCP spec: GET and DELETE on /mcp return 405 for stateless servers
    app.get("/mcp", (_req: Request, res: Response) => {
        res.status(405).json({ error: "Method not allowed. This server uses stateless Streamable HTTP." });
    });

    app.delete("/mcp", (_req: Request, res: Response) => {
        res.status(405).json({ error: "Method not allowed. This server uses stateless Streamable HTTP." });
    });

    // Health check for APIM / load balancers
    app.get("/health", (_req: Request, res: Response) => {
        res.json({ status: "ok", server: "jamf-mcp-server", version: "1.0.0" });
    });

    // Scraped by Prometheus. Open like /health — not behind requireMcpAuth — since
    // both servers are loopback-bound in production, fronted by Caddy.
    app.get("/metrics", metricsHandler);

    app.listen(PORT, () => {
        console.log(`[jamf-mcp] JAMF Pro MCP server listening on port ${PORT}`);
        console.log(`[jamf-mcp] MCP endpoint: http://localhost:${PORT}/mcp`);
        console.log(`[jamf-mcp] JAMF URL: ${process.env.JAMF_URL ?? "(not set)"}`);
    });
}

main().catch((err) => {
    console.error("[jamf-mcp] Fatal error:", err);
    process.exit(1);
});
