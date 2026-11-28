import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AttackDataStore } from "../src/data/index.js";
import { downloadAllMatrices } from "../src/data/loader.js";
import { loadConfig } from "../src/config.js";
import type { MitreConfig, StixBundle } from "../src/types.js";

function bundle(id: string): StixBundle {
  return { type: "bundle", id: `bundle--${id}`, objects: [{
    type: "attack-pattern", id: `attack-pattern--${id}`, name: id,
    created: "2026-01-01T00:00:00Z", modified: "2026-01-01T00:00:00Z",
    external_references: [{ source_name: "mitre-attack", external_id: id }],
  }] };
}
const dirs: string[] = [];
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function config(): MitreConfig {
  const dataDir = mkdtempSync(join(tmpdir(), "mitre-update-"));
  dirs.push(dataDir);
  return { dataDir, matrices: ["enterprise"], updateInterval: 86400, soc: {} };
}

describe("shared dataset updates", () => {
  it("replaces removed records and retains the prior snapshot if parsing fails", () => {
    const store = new AttackDataStore(config());
    store.loadFromBundles(new Map([["enterprise", bundle("T1001")]]));
    expect(() => store.loadFromBundles(new Map([["enterprise", bundle("T1002")], ["mobile", { ...bundle("T1003"), objects: null! }]]))).toThrow();
    expect(store.getTechnique("T1001")).toBeDefined();
    store.loadFromBundles(new Map([["enterprise", bundle("T1002")]]));
    expect(store.getTechnique("T1001")).toBeUndefined();
    expect(store.getAllTechniques().map((t) => t.id)).toEqual(["T1002"]);
  });

  it("shares in-flight updates and serves the old snapshot until replacement", async () => {
    const cfg = config();
    const store = new AttackDataStore(cfg);
    store.loadFromBundles(new Map([["enterprise", bundle("T1001")]]));
    let release!: (response: Response) => void;
    const fetcher = vi.fn(() => new Promise<Response>((resolve) => { release = resolve; }));
    vi.stubGlobal("fetch", fetcher);
    const a = store.refresh();
    const b = store.refresh();
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(store.getTechnique("T1001")).toBeDefined();
    release(Response.json(bundle("T1002")));
    await Promise.all([a, b]);
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(store.getTechnique("T1001")).toBeUndefined();
    expect(store.getTechnique("T1002")).toBeDefined();
    expect(JSON.parse(readFileSync(join(cfg.dataDir, "enterprise-attack.json"), "utf8"))).toEqual(bundle("T1002"));
  });

  it("leaves all cached matrices intact when a later download fails", async () => {
    const cfg = config();
    const old = JSON.stringify(bundle("T1001"));
    writeFileSync(join(cfg.dataDir, "enterprise-attack.json"), old);
    writeFileSync(join(cfg.dataDir, "metadata.json"), "{}");
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(bundle("T1002"))).mockResolvedValueOnce(new Response("unavailable", { status: 503 })));
    await expect(downloadAllMatrices(cfg.dataDir, ["enterprise", "mobile"])).rejects.toThrow(/503/);
    expect(readFileSync(join(cfg.dataDir, "enterprise-attack.json"), "utf8")).toBe(old);
    expect(readFileSync(join(cfg.dataDir, "metadata.json"), "utf8")).toBe("{}");
  });

  it("times out a stalled STIX download without changing cached files", async () => {
    const cfg = config();
    const oldBundle = JSON.stringify(bundle("T1001"));
    const oldMetadata = JSON.stringify({ lastUpdated: "2026-01-01T00:00:00.000Z", matrices: ["enterprise"] });
    writeFileSync(join(cfg.dataDir, "enterprise-attack.json"), oldBundle);
    writeFileSync(join(cfg.dataDir, "metadata.json"), oldMetadata);
    vi.stubGlobal("fetch", vi.fn((_url: string, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
    })));

    const started = Date.now();
    await expect(downloadAllMatrices(cfg.dataDir, ["enterprise"], 40)).rejects.toThrow("STIX enterprise download timed out after 40 ms.");
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(readFileSync(join(cfg.dataDir, "enterprise-attack.json"), "utf8")).toBe(oldBundle);
    expect(readFileSync(join(cfg.dataDir, "metadata.json"), "utf8")).toBe(oldMetadata);
  });

  it("times out a stalled STIX response body after receiving headers", async () => {
    const cfg = config();
    const oldBundle = JSON.stringify(bundle("T1001"));
    const oldMetadata = JSON.stringify({ lastUpdated: "2026-01-01T00:00:00.000Z", matrices: ["enterprise"] });
    writeFileSync(join(cfg.dataDir, "enterprise-attack.json"), oldBundle);
    writeFileSync(join(cfg.dataDir, "metadata.json"), oldMetadata);
    vi.stubGlobal("fetch", vi.fn((_url: string, init?: RequestInit) => {
      const signal = init?.signal;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"type":"bundle","objects":['));
          signal?.addEventListener("abort", () => controller.error(signal.reason), { once: true });
        },
      });
      return Promise.resolve(new Response(body, { status: 200 }));
    }));

    await expect(downloadAllMatrices(cfg.dataDir, ["enterprise"], 40)).rejects.toThrow("STIX enterprise download timed out after 40 ms.");
    expect(readFileSync(join(cfg.dataDir, "enterprise-attack.json"), "utf8")).toBe(oldBundle);
    expect(readFileSync(join(cfg.dataDir, "metadata.json"), "utf8")).toBe(oldMetadata);
  });

  it("falls back with a warning when timeout env values are invalid", () => {
    const warning = vi.spyOn(console, "warn").mockImplementation(() => {});
    for (const invalid of ["slow", "0", "1.5", "2147483648", "4294967296"]) {
      vi.stubEnv("MITRE_HTTP_TIMEOUT_MS", invalid);
      vi.stubEnv("MITRE_DOWNLOAD_TIMEOUT_MS", invalid);
      const loaded = loadConfig();
      expect(loaded.httpTimeoutMs).toBe(30_000);
      expect(loaded.downloadTimeoutMs).toBe(900_000);
    }
    expect(warning).toHaveBeenCalledWith(expect.stringContaining("MITRE_HTTP_TIMEOUT_MS must be an integer from 1 to 2147483647"));
    expect(warning).toHaveBeenCalledWith(expect.stringContaining("MITRE_DOWNLOAD_TIMEOUT_MS must be an integer from 1 to 2147483647"));
  });

  it("accepts the maximum timeout value", () => {
    vi.stubEnv("MITRE_HTTP_TIMEOUT_MS", "2147483647");
    vi.stubEnv("MITRE_DOWNLOAD_TIMEOUT_MS", "2147483647");
    const loaded = loadConfig();
    expect(loaded.httpTimeoutMs).toBe(2_147_483_647);
    expect(loaded.downloadTimeoutMs).toBe(2_147_483_647);
  });
});
