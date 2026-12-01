import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, expect, it, vi } from "vitest";
import { AttackDataStore } from "../src/data/index.js";
import { createMcpServer } from "../src/index.js";
import type { MitreConfig, StixBundle, StixObject } from "../src/types.js";

const upstream = { url: "http://127.0.0.1:1", apiKey: "test-fixture" };
const config: MitreConfig = {
  dataDir: ".",
  matrices: ["enterprise"],
  updateInterval: 86400,
  soc: {
    wazuh: { url: upstream.url, username: "fixture", password: "fixture", verifySsl: true },
    thehive: upstream,
    cortex: upstream,
    misp: { ...upstream, verifySsl: true },
  },
};

async function withClient(store: AttackDataStore, run: (client: Client) => Promise<void>, clientConfig = config) {
  const server = createMcpServer(clientConfig, store);
  const client = new Client({ name: "executor-test", version: "1" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  try {
    await client.connect(clientTransport);
    await run(client);
  } finally {
    await client.close();
    await server.close();
  }
}

afterEach(() => vi.useRealTimers());

it("advertises approval-relevant annotations for every registered tool", async () => {
  const crossSystemWrites = new Set([
    "mitre_misp_create_event",
    "mitre_thehive_create_case",
    "mitre_thehive_enrich",
    "mitre_cortex_run_analyzers",
  ]);
  await withClient(new AttackDataStore(config), async (client) => {
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(42);
    expect(tools.map(({ name }) => name)).toEqual(expect.arrayContaining([
      ...crossSystemWrites, "mitre_update_data", "mitre_get_technique",
    ]));
    for (const { name, annotations } of tools) {
      const isCrossSystemWrite = crossSystemWrites.has(name);
      const isRefresh = name === "mitre_update_data";
      expect(annotations, name).toMatchObject({
        readOnlyHint: !isCrossSystemWrite && !isRefresh,
        destructiveHint: isCrossSystemWrite,
        idempotentHint: expect.any(Boolean),
        openWorldHint: expect.any(Boolean),
      });
      if (isCrossSystemWrite || isRefresh) expect(annotations?.openWorldHint, name).toBe(true);
    }
  });
});

it.each([
  ["mitre_search_techniques", "attack-pattern", "T", "techniques"],
  ["mitre_list_groups", "intrusion-set", "G", "groups"],
])("returns bounded, parseable results for %s", async (name, type, prefix, field) => {
  const objects: StixObject[] = Array.from({ length: 120 }, (_, index) => ({
    type,
    id: `${type}--${index}`,
    name: "界".repeat(1_200),
    created: "2026-01-01T00:00:00Z",
    modified: "2026-01-01T00:00:00Z",
    external_references: [{ source_name: "mitre-attack", external_id: `${prefix}${1000 + index}` }],
  }));
  const store = new AttackDataStore(config);
  store.loadFromBundles(new Map([["enterprise", { type: "bundle", id: "bundle--fixture", objects }]]));
  await withClient(store, async (client) => {
    const result = await client.callTool({ name, arguments: {} });
    expect(result.isError).not.toBe(true);
    expect(Buffer.byteLength(JSON.stringify(result), "utf8")).toBeLessThanOrEqual(90_000);
    const [block] = result.content as Array<{ type: string; text: string }>;
    const parsed = JSON.parse(block.text);
    expect(parsed._trust).toMatchObject({ trust: "untrusted", truncated: true });
    expect(parsed.count).toBe(120);
    expect(parsed[field].length).toBeGreaterThan(0);
  });
});

it("reports a late refresh failure after the 50-second reply and allows a successful retry", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "mitre-refresh-status-"));
  const refreshConfig = { ...config, dataDir };
  const oldTimestamp = "2026-01-01T00:00:00.000Z";
  const bundle = (...ids: string[]): StixBundle => ({
    type: "bundle",
    id: "bundle--fixture",
    objects: ids.map((id) => ({
      type: "attack-pattern",
      id: `attack-pattern--${id}`,
      name: id,
      external_references: [{ source_name: "mitre-attack", external_id: id }],
    })),
  });
  const store = new AttackDataStore(refreshConfig);
  store.loadFromBundles(new Map([["enterprise", bundle("T1001")]]));
  writeFileSync(join(dataDir, "metadata.json"), JSON.stringify({ lastUpdated: oldTimestamp }));
  const rawError = "synthetic private download failure";
  let rejectDownload!: (error: Error) => void;
  const pendingDownload = new Promise<Response>((_resolve, reject) => { rejectDownload = reject; });
  vi.stubGlobal("fetch", vi.fn()
    .mockReturnValueOnce(pendingDownload)
    .mockResolvedValueOnce(Response.json(bundle("T1002", "T1003"))));
  try {
    await withClient(store, async (client) => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date("2026-02-01T00:00:00.000Z"));
      async function readTool(name: string) {
        const result = await client.callTool({ name, arguments: {} }, undefined, { timeout: 70_000 });
        expect(result.isError).not.toBe(true);
        const [block] = result.content as Array<{ text: string }>;
        return block.text;
      }

      const idle = JSON.parse(await readTool("mitre_data_version"));
      let updateReply: string | undefined;
      const update = readTool("mitre_update_data").then((text) => { updateReply = text; });
      await vi.advanceTimersByTimeAsync(49_999);
      expect(updateReply).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(updateReply).toBeDefined();
      await update;
      expect(JSON.parse(updateReply!)).toMatchObject({ status: "started" });
      const running = JSON.parse(await readTool("mitre_data_version"));

      rejectDownload(new Error(rawError));
      await vi.advanceTimersByTimeAsync(1);
      const failedReply = await readTool("mitre_data_version");
      expect(failedReply).not.toContain(rawError);
      const failed = JSON.parse(failedReply);
      expect(failed).toMatchObject({ refreshStatus: "failed", lastUpdated: oldTimestamp, stats: idle.stats });
      expect(idle).toMatchObject({ refreshStatus: "idle", lastUpdated: oldTimestamp, stats: { techniques: 1 } });
      expect(running).toMatchObject({ refreshStatus: "running", lastUpdated: oldTimestamp, stats: idle.stats });
      expect(store.getTechnique("T1001")?.name).toBe("T1001");

      const newTimestamp = "2026-02-01T00:00:50.001Z";
      expect(JSON.parse(await readTool("mitre_update_data"))).toMatchObject({ status: "updated", lastUpdated: newTimestamp });
      expect(JSON.parse(await readTool("mitre_data_version"))).toMatchObject({
        refreshStatus: "completed", lastUpdated: newTimestamp, stats: { techniques: 2 },
      });
      expect(store.getTechnique("T1001")).toBeUndefined();
      expect(store.getTechnique("T1002")?.name).toBe("T1002");
    }, refreshConfig);
  } finally {
    vi.unstubAllGlobals();
    rmSync(dataDir, { recursive: true, force: true });
  }
});
