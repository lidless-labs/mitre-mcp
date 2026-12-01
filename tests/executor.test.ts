import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, expect, it, vi } from "vitest";
import { AttackDataStore } from "../src/data/index.js";
import { createMcpServer } from "../src/index.js";
import type { MitreConfig, StixObject } from "../src/types.js";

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

async function withClient(store: AttackDataStore, run: (client: Client) => Promise<void>) {
  const server = createMcpServer(config, store);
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
    expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThan(100_000);
    const [block] = result.content as Array<{ type: string; text: string }>;
    const parsed = JSON.parse(block.text);
    expect(parsed._trust).toMatchObject({ trust: "untrusted", truncated: true });
    expect(parsed.count).toBe(120);
    expect(parsed[field].length).toBeGreaterThan(0);
  });
});

it("reports a started refresh before the 60-second deadline", async () => {
  const store = new AttackDataStore(config);
  let finishRefresh!: () => void;
  const refresh = new Promise<void>((resolve) => { finishRefresh = resolve; });
  vi.spyOn(store, "refresh").mockReturnValue(refresh);
  await withClient(store, async (client) => {
    vi.useFakeTimers();
    let status: string | undefined;
    const call = client.callTool({ name: "mitre_update_data", arguments: {} }, undefined, { timeout: 70_000 })
      .then((result) => {
        const [block] = result.content as Array<{ text: string }>;
        status = JSON.parse(block.text).status;
      });
    try {
      await vi.advanceTimersByTimeAsync(59_000);
      expect(status).toBe("started");
    } finally {
      finishRefresh();
      await call;
    }
  });
});
