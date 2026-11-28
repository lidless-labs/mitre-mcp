import { describe, it, expect, beforeAll } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer } from "../src/index.js";
import { resolveAvailableComponentIds } from "../src/tools/datasources.js";
import { AttackDataStore } from "../src/data/index.js";
import type { MatrixType, MitreConfig, StixBundle } from "../src/types.js";

const mockBundle: StixBundle = {
  type: "bundle",
  id: "bundle--test",
  objects: [
    // Techniques
    {
      id: "attack-pattern--t1059",
      type: "attack-pattern",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Command and Scripting Interpreter",
      description: "Adversaries may abuse command and script interpreters to execute commands.",
      external_references: [
        { source_name: "mitre-attack", external_id: "T1059" },
      ],
      kill_chain_phases: [
        { kill_chain_name: "mitre-attack", phase_name: "execution" },
      ],
      x_mitre_platforms: ["Windows", "Linux", "macOS"],
      x_mitre_data_sources: ["Command: Command Execution", "Process: Process Creation"],
      x_mitre_detection: "Monitor for execution of commands and scripts.",
      x_mitre_is_subtechnique: false,
    },
    {
      id: "attack-pattern--t1059001",
      type: "attack-pattern",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "PowerShell",
      description: "Adversaries may abuse PowerShell commands and scripts for execution.",
      external_references: [
        { source_name: "mitre-attack", external_id: "T1059.001" },
      ],
      kill_chain_phases: [
        { kill_chain_name: "mitre-attack", phase_name: "execution" },
      ],
      x_mitre_platforms: ["Windows"],
      x_mitre_data_sources: ["Command: Command Execution"],
      x_mitre_detection: "Monitor PowerShell activity.",
      x_mitre_is_subtechnique: true,
    },
    {
      id: "attack-pattern--t1566",
      type: "attack-pattern",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Phishing",
      description: "Adversaries may send phishing messages to gain access.",
      external_references: [
        { source_name: "mitre-attack", external_id: "T1566" },
      ],
      kill_chain_phases: [
        { kill_chain_name: "mitre-attack", phase_name: "initial-access" },
      ],
      x_mitre_platforms: ["Windows", "Linux", "macOS"],
      x_mitre_data_sources: ["Network Traffic: Network Traffic Content"],
      x_mitre_detection: "Monitor for suspicious email attachments.",
      x_mitre_is_subtechnique: false,
    },
    {
      id: "attack-pattern--t1078",
      type: "attack-pattern",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Valid Accounts",
      description: "Adversaries may obtain and abuse valid accounts.",
      external_references: [
        { source_name: "mitre-attack", external_id: "T1078" },
      ],
      kill_chain_phases: [
        { kill_chain_name: "mitre-attack", phase_name: "initial-access" },
        { kill_chain_name: "mitre-attack", phase_name: "persistence" },
        { kill_chain_name: "mitre-attack", phase_name: "privilege-escalation" },
        { kill_chain_name: "mitre-attack", phase_name: "defense-evasion" },
      ],
      x_mitre_platforms: ["Windows", "Linux", "macOS", "Cloud"],
      x_mitre_data_sources: ["Logon Session: Logon Session Creation"],
      x_mitre_detection: "Monitor for unusual account activity.",
      x_mitre_is_subtechnique: false,
    },
    // Tactics
    {
      id: "x-mitre-tactic--exec",
      type: "x-mitre-tactic",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Execution",
      description: "The adversary is trying to run malicious code.",
      x_mitre_shortname: "execution",
      external_references: [
        { source_name: "mitre-attack", external_id: "TA0002" },
      ],
    },
    {
      id: "x-mitre-tactic--ia",
      type: "x-mitre-tactic",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Initial Access",
      description: "The adversary is trying to get into your network.",
      x_mitre_shortname: "initial-access",
      external_references: [
        { source_name: "mitre-attack", external_id: "TA0001" },
      ],
    },
    {
      id: "x-mitre-tactic--persist",
      type: "x-mitre-tactic",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Persistence",
      description: "The adversary is trying to maintain their foothold.",
      x_mitre_shortname: "persistence",
      external_references: [
        { source_name: "mitre-attack", external_id: "TA0003" },
      ],
    },
    // Groups
    {
      id: "intrusion-set--apt28",
      type: "intrusion-set",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "APT28",
      description: "APT28 is a threat group attributed to Russia's GRU.",
      aliases: ["APT28", "Fancy Bear", "Sofacy"],
      external_references: [
        { source_name: "mitre-attack", external_id: "G0007" },
      ],
    },
    {
      id: "intrusion-set--apt29",
      type: "intrusion-set",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "APT29",
      description: "APT29 is a threat group attributed to Russia's SVR.",
      aliases: ["APT29", "Cozy Bear", "The Dukes"],
      external_references: [
        { source_name: "mitre-attack", external_id: "G0016" },
      ],
    },
    // Software
    {
      id: "malware--mimikatz",
      type: "malware",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Mimikatz",
      description: "Mimikatz is a credential dumper.",
      aliases: ["Mimikatz"],
      x_mitre_platforms: ["Windows"],
      external_references: [
        { source_name: "mitre-attack", external_id: "S0002" },
      ],
    },
    {
      id: "tool--cobalt",
      type: "tool",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Cobalt Strike",
      description: "Cobalt Strike is a commercial penetration testing tool.",
      aliases: ["Cobalt Strike"],
      x_mitre_platforms: ["Windows", "Linux"],
      external_references: [
        { source_name: "mitre-attack", external_id: "S0154" },
      ],
    },
    // Mitigations
    {
      id: "course-of-action--m1038",
      type: "course-of-action",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Execution Prevention",
      description: "Block execution of code on a system through application control policies.",
      external_references: [
        { source_name: "mitre-attack", external_id: "M1038" },
      ],
    },
    {
      id: "course-of-action--m1017",
      type: "course-of-action",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "User Training",
      description: "Train users to be aware of social engineering techniques.",
      external_references: [
        { source_name: "mitre-attack", external_id: "M1017" },
      ],
    },
    // Data sources
    {
      id: "x-mitre-data-source--process",
      type: "x-mitre-data-source",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Process",
      description: "Information about instances of computer programs.",
      x_mitre_platforms: ["Windows", "Linux", "macOS"],
      external_references: [
        { source_name: "mitre-attack", external_id: "DS0009" },
      ],
    },
    // Data components
    {
      id: "x-mitre-data-component--proc-creation",
      type: "x-mitre-data-component",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      name: "Process Creation",
      description: "Birth of a new running process.",
      x_mitre_data_source_ref: "x-mitre-data-source--process",
    },
    // Relationships
    {
      id: "rel--1",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "uses",
      source_ref: "intrusion-set--apt28",
      target_ref: "attack-pattern--t1059",
      description: "APT28 uses command interpreters.",
    },
    {
      id: "rel--2",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "uses",
      source_ref: "intrusion-set--apt28",
      target_ref: "attack-pattern--t1566",
      description: "APT28 uses phishing.",
    },
    {
      id: "rel--3",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "uses",
      source_ref: "intrusion-set--apt29",
      target_ref: "attack-pattern--t1566",
      description: "APT29 uses phishing.",
    },
    {
      id: "rel--4",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "uses",
      source_ref: "intrusion-set--apt29",
      target_ref: "attack-pattern--t1078",
      description: "APT29 uses valid accounts.",
    },
    {
      id: "rel--5",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "uses",
      source_ref: "intrusion-set--apt28",
      target_ref: "malware--mimikatz",
      description: "APT28 uses Mimikatz.",
    },
    {
      id: "rel--6",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "mitigates",
      source_ref: "course-of-action--m1038",
      target_ref: "attack-pattern--t1059",
      description: "Execution prevention blocks command interpreters.",
    },
    {
      id: "rel--7",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "mitigates",
      source_ref: "course-of-action--m1017",
      target_ref: "attack-pattern--t1566",
      description: "User training reduces phishing success.",
    },
    {
      id: "rel--8",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "detects",
      source_ref: "x-mitre-data-component--proc-creation",
      target_ref: "attack-pattern--t1059",
      description: "Process creation events detect command execution.",
    },
    {
      id: "rel--9",
      type: "relationship",
      created: "2020-01-01T00:00:00Z",
      modified: "2023-01-01T00:00:00Z",
      relationship_type: "uses",
      source_ref: "malware--mimikatz",
      target_ref: "attack-pattern--t1078",
      description: "Mimikatz can dump valid credentials.",
    },
  ] as any[],
};

function createTestStore(): AttackDataStore {
  const config: MitreConfig = {
    dataDir: "/tmp/test-mitre",
    matrices: ["enterprise"],
    updateInterval: 86400,
  };
  const store = new AttackDataStore(config);
  const bundles = new Map<MatrixType, StixBundle>();
  bundles.set("enterprise", mockBundle);
  store.loadFromBundles(bundles);
  return store;
}

describe("AttackDataStore - Technique queries", () => {
  let store: AttackDataStore;

  beforeAll(() => {
    store = createTestStore();
  });

  it("should get technique by ID", () => {
    const t = store.getTechnique("T1059");
    expect(t).toBeDefined();
    expect(t!.name).toBe("Command and Scripting Interpreter");
  });

  it("should be case-insensitive for technique lookup", () => {
    const t = store.getTechnique("t1059");
    expect(t).toBeDefined();
  });

  it("should return undefined for missing technique", () => {
    const t = store.getTechnique("T9999");
    expect(t).toBeUndefined();
  });

  it("should list all non-deprecated techniques", () => {
    const all = store.getAllTechniques();
    expect(all.length).toBe(4);
  });

  it("should search techniques by keyword", () => {
    const results = store.searchTechniques({ query: "powershell" });
    expect(results.length).toBe(1);
    expect(results[0].id).toBe("T1059.001");
  });

  it("should search techniques by tactic", () => {
    const results = store.searchTechniques({ tactic: "execution" });
    expect(results.length).toBe(2); // T1059 and T1059.001
  });

  it("should search techniques by platform", () => {
    const results = store.searchTechniques({ platform: "Cloud" });
    expect(results.length).toBe(1);
    expect(results[0].id).toBe("T1078");
  });

  it("should filter sub-techniques", () => {
    const subs = store.searchTechniques({ isSubtechnique: true });
    expect(subs.length).toBe(1);
    expect(subs[0].id).toBe("T1059.001");
  });

  it("should get sub-techniques for a parent", () => {
    const subs = store.getSubtechniques("T1059");
    expect(subs.length).toBe(1);
    expect(subs[0].id).toBe("T1059.001");
  });
});

describe("AttackDataStore - Matrix tactic ordering", () => {
  it("selects the active matrix for the requested domain when older matrices appear first", () => {
    const mobileBundle: StixBundle = {
      type: "bundle",
      id: "bundle--mobile-multiple-matrices",
      objects: [
        {
          id: "x-mitre-tactic--mobile-execution",
          type: "x-mitre-tactic",
          created: "2025-01-01T00:00:00Z",
          modified: "2025-01-01T00:00:00Z",
          name: "Execution",
          x_mitre_shortname: "execution",
          external_references: [{ source_name: "mitre-attack", external_id: "TA0002" }],
        },
        {
          id: "x-mitre-tactic--mobile-initial-access",
          type: "x-mitre-tactic",
          created: "2025-01-01T00:00:00Z",
          modified: "2025-01-01T00:00:00Z",
          name: "Initial Access",
          x_mitre_shortname: "initial-access",
          external_references: [{ source_name: "mitre-attack", external_id: "TA0001" }],
        },
        {
          id: "x-mitre-tactic--mobile-legacy",
          type: "x-mitre-tactic",
          created: "2025-01-01T00:00:00Z",
          modified: "2025-01-01T00:00:00Z",
          name: "Legacy Tactic",
          x_mitre_shortname: "legacy-tactic",
          x_mitre_deprecated: true,
          external_references: [{ source_name: "mitre-attack", external_id: "TA0099" }],
        },
        {
          id: "x-mitre-matrix--network-effects",
          type: "x-mitre-matrix",
          created: "2025-01-01T00:00:00Z",
          modified: "2025-01-01T00:00:00Z",
          name: "Network-Based Effects",
          x_mitre_domains: ["mobile-attack"],
          tactic_refs: ["x-mitre-tactic--mobile-execution", "x-mitre-tactic--mobile-initial-access"],
          x_mitre_deprecated: true,
        },
        {
          id: "x-mitre-matrix--mobile",
          type: "x-mitre-matrix",
          created: "2025-01-01T00:00:00Z",
          modified: "2025-01-01T00:00:00Z",
          name: "Mobile ATT&CK",
          x_mitre_domains: ["mobile-attack"],
          tactic_refs: ["x-mitre-tactic--mobile-legacy", "x-mitre-tactic--mobile-initial-access", "x-mitre-tactic--mobile-execution"],
        },
      ],
    };
    const store = new AttackDataStore({ dataDir: "/tmp/test-mitre", matrices: ["mobile"], updateInterval: 86400, soc: {} });
    store.loadFromBundles(new Map([["mobile", mobileBundle]]));

    expect(store.getAllTactics().map((item) => item.shortName)).toEqual(["initial-access", "execution", "legacy-tactic"]);
  });

  it("keeps matrix order stable with enterprise first and prevents later matrices overwriting tactics", () => {
    const tactic = (id: string, shortName: string, name: string) => ({
      id: `x-mitre-tactic--${id}`,
      type: "x-mitre-tactic",
      created: "2025-01-01T00:00:00Z",
      modified: "2025-01-01T00:00:00Z",
      name,
      x_mitre_shortname: shortName,
      external_references: [{ source_name: "mitre-attack", external_id: `TA${id}` }],
    });
    const enterprise: StixBundle = {
      type: "bundle",
      id: "bundle--enterprise",
      objects: [
        tactic("0006", "stealth", "Enterprise Stealth"),
        tactic("0002", "execution", "Enterprise Execution"),
        tactic("0001", "initial-access", "Initial Access"),
        { id: "x-mitre-matrix--enterprise", type: "x-mitre-matrix", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Enterprise ATT&CK", x_mitre_domains: ["enterprise-attack"], tactic_refs: ["x-mitre-tactic--0006", "x-mitre-tactic--0002", "x-mitre-tactic--0001"] },
      ],
    };
    const mobile: StixBundle = {
      type: "bundle",
      id: "bundle--mobile",
      objects: [
        tactic("1002", "execution", "Mobile Execution"),
        tactic("1001", "mobile-only", "Mobile Only"),
        { id: "x-mitre-matrix--mobile", type: "x-mitre-matrix", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Mobile ATT&CK", x_mitre_domains: ["mobile-attack"], tactic_refs: ["x-mitre-tactic--1002", "x-mitre-tactic--1001"] },
      ],
    };
    const store = new AttackDataStore({ dataDir: "/tmp/test-mitre", matrices: ["mobile", "enterprise"], updateInterval: 86400, soc: {} });
    store.loadFromBundles(new Map([["mobile", mobile], ["enterprise", enterprise]]));

    expect(store.getAllTactics().map((item) => item.name)).toEqual([
      "Enterprise Stealth", "Enterprise Execution", "Initial Access", "Mobile Execution", "Mobile Only",
    ]);
    expect(store.getTactic("execution")?.name).toBe("Enterprise Execution");
  });
});

describe("AttackDataStore - Tactic queries", () => {
  let store: AttackDataStore;

  beforeAll(() => {
    store = createTestStore();
  });

  it("should get tactic by ID", () => {
    const t = store.getTactic("TA0002");
    expect(t).toBeDefined();
    expect(t!.name).toBe("Execution");
  });

  it("should get tactic by short name", () => {
    const t = store.getTactic("execution");
    expect(t).toBeDefined();
    expect(t!.id).toBe("TA0002");
  });

  it("should list tactics in kill-chain order", () => {
    const tactics = store.getAllTactics();
    expect(tactics.length).toBe(3);
    expect(tactics[0].shortName).toBe("initial-access");
    expect(tactics[1].shortName).toBe("execution");
  });

  it("should get techniques for a tactic", () => {
    const techs = store.getTechniquesForTactic("execution");
    expect(techs.length).toBe(2);
  });
});

describe("AttackDataStore - Group queries", () => {
  let store: AttackDataStore;

  beforeAll(() => {
    store = createTestStore();
  });

  it("should get group by ID", () => {
    const g = store.getGroup("G0007");
    expect(g).toBeDefined();
    expect(g!.name).toBe("APT28");
  });

  it("should get group by name", () => {
    const g = store.getGroup("APT28");
    expect(g).toBeDefined();
    expect(g!.id).toBe("G0007");
  });

  it("should get group by alias", () => {
    const g = store.getGroup("Fancy Bear");
    expect(g).toBeDefined();
    expect(g!.name).toBe("APT28");
  });

  it("should search groups by keyword", () => {
    const results = store.searchGroups({ query: "Russia" });
    expect(results.length).toBe(2);
  });

  it("should search groups by technique", () => {
    const results = store.searchGroups({ technique: "T1059" });
    expect(results.length).toBe(1);
    expect(results[0].name).toBe("APT28");
  });

  it("should get group techniques", () => {
    const group = store.getGroup("G0007")!;
    const techs = store.getGroupTechniques(group.stixId);
    expect(techs.length).toBe(2); // T1059 and T1566
  });

  it("should get group software", () => {
    const group = store.getGroup("G0007")!;
    const sw = store.getGroupSoftware(group.stixId);
    expect(sw.length).toBe(1);
    expect(sw[0].software.name).toBe("Mimikatz");
  });
});

describe("AttackDataStore - Software queries", () => {
  let store: AttackDataStore;

  beforeAll(() => {
    store = createTestStore();
  });

  it("should get software by ID", () => {
    const s = store.getSoftware("S0154");
    expect(s).toBeDefined();
    expect(s!.name).toBe("Cobalt Strike");
  });

  it("should get software by name", () => {
    const s = store.getSoftware("Mimikatz");
    expect(s).toBeDefined();
    expect(s!.type).toBe("malware");
  });

  it("should search software by type", () => {
    const tools = store.searchSoftware({ type: "tool" });
    expect(tools.length).toBe(1);
    expect(tools[0].name).toBe("Cobalt Strike");
  });

  it("should get software techniques", () => {
    const s = store.getSoftware("Mimikatz")!;
    const techs = store.getSoftwareTechniques(s.stixId);
    expect(techs.length).toBe(1);
    expect(techs[0].technique.id).toBe("T1078");
  });

  it("should get software groups", () => {
    const s = store.getSoftware("Mimikatz")!;
    const groups = store.getSoftwareGroups(s.stixId);
    expect(groups.length).toBe(1);
    expect(groups[0].group.name).toBe("APT28");
  });
});

describe("AttackDataStore - Mitigation queries", () => {
  let store: AttackDataStore;

  beforeAll(() => {
    store = createTestStore();
  });

  it("should get mitigation by ID", () => {
    const m = store.getMitigation("M1038");
    expect(m).toBeDefined();
    expect(m!.name).toBe("Execution Prevention");
  });

  it("should get mitigations for a technique", () => {
    const mits = store.getMitigationsForTechnique("T1059");
    expect(mits.length).toBe(1);
    expect(mits[0].mitigation.name).toBe("Execution Prevention");
  });

  it("should get techniques for a mitigation", () => {
    const techs = store.getTechniquesForMitigation("M1038");
    expect(techs.length).toBe(1);
    expect(techs[0].technique.id).toBe("T1059");
  });

  it("should search mitigations by keyword", () => {
    const results = store.searchMitigations("training");
    expect(results.length).toBe(1);
    expect(results[0].name).toBe("User Training");
  });
});

describe("AttackDataStore - Data source queries", () => {
  let store: AttackDataStore;

  beforeAll(() => {
    store = createTestStore();
  });

  it("should get data source by ID", () => {
    const ds = store.getDataSource("DS0009");
    expect(ds).toBeDefined();
    expect(ds!.name).toBe("Process");
  });

  it("should get data source by name", () => {
    const ds = store.getDataSource("Process");
    expect(ds).toBeDefined();
  });

  it("should get components for a data source", () => {
    const ds = store.getDataSource("DS0009")!;
    const components = store.getComponentsForDataSource(ds.stixId);
    expect(components.length).toBe(1);
    expect(components[0].name).toBe("Process Creation");
  });

  it("should get techniques detected by a component", () => {
    const components = store.getDataComponents();
    const procCreation = components.find((c) => c.name === "Process Creation")!;
    const techs = store.getTechniquesDetectedByComponent(procCreation.stixId);
    expect(techs.length).toBe(1);
    expect(techs[0].id).toBe("T1059");
  });
});

describe("AttackDataStore - Stats", () => {
  it("should return correct statistics", () => {
    const store = createTestStore();
    const stats = store.getStats();
    expect(stats.techniques).toBe(4);
    expect(stats.tactics).toBe(3);
    expect(stats.groups).toBe(2);
    expect(stats.software).toBe(2);
    expect(stats.mitigations).toBe(2);
    expect(stats.dataSources).toBe(1);
    expect(stats.relationships).toBeGreaterThan(0);
  });
});

describe("revoked object replacements", () => {
  it("returns the replacement for a revoked technique", async () => {
    const config: MitreConfig = { dataDir: "/unused", matrices: ["enterprise"], updateInterval: 86400, soc: {} };
    const store = new AttackDataStore(config);
    const bundle: StixBundle = { type: "bundle", id: "bundle--revoked", objects: [
      { id: "attack-pattern--old", type: "attack-pattern", created: "2020-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Old Technique", revoked: true, external_references: [{ source_name: "mitre-attack", external_id: "T1143" }] },
      { id: "attack-pattern--middle", type: "attack-pattern", created: "2021-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Intermediate Technique", revoked: true, external_references: [{ source_name: "mitre-attack", external_id: "T1564.002" }] },
      { id: "attack-pattern--new", type: "attack-pattern", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Replacement Technique", external_references: [{ source_name: "mitre-attack", external_id: "T1564.003" }] },
      { id: "attack-pattern--revoked-no-link", type: "attack-pattern", created: "2020-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Revoked Without Replacement", revoked: true, external_references: [{ source_name: "mitre-attack", external_id: "T1144" }] },
      { id: "relationship--old-middle", type: "relationship", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", relationship_type: "revoked-by", source_ref: "attack-pattern--old", target_ref: "attack-pattern--middle" },
      { id: "relationship--middle-new", type: "relationship", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", relationship_type: "revoked-by", source_ref: "attack-pattern--middle", target_ref: "attack-pattern--new" },
      { id: "intrusion-set--old", type: "intrusion-set", created: "2020-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Old Group", revoked: true, external_references: [{ source_name: "mitre-attack", external_id: "G0991" }] },
      { id: "intrusion-set--new", type: "intrusion-set", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Replacement Group", external_references: [{ source_name: "mitre-attack", external_id: "G0992" }] },
      { id: "relationship--group-replacement", type: "relationship", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", relationship_type: "revoked-by", source_ref: "intrusion-set--old", target_ref: "intrusion-set--new" },
      { id: "malware--old", type: "malware", created: "2020-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Old Software", revoked: true, external_references: [{ source_name: "mitre-attack", external_id: "S0991" }] },
      { id: "malware--new", type: "malware", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Replacement Software", external_references: [{ source_name: "mitre-attack", external_id: "S0992" }] },
      { id: "relationship--software-replacement", type: "relationship", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", relationship_type: "revoked-by", source_ref: "malware--old", target_ref: "malware--new" },
    ] };
    store.loadFromBundles(new Map([["enterprise", bundle]]));
    const server = createMcpServer(config, store);
    const client = new Client({ name: "revoked-technique-test", version: "1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const response = await client.callTool({ name: "mitre_get_technique", arguments: { techniqueId: "T1143" } });
      const result = JSON.parse((response.content as { text: string }[])[0].text);
      expect(result.revokedBy).toEqual({ id: "T1564.003", name: "Replacement Technique" });
      expect(result.note).toBe("T1143 was revoked, see T1564.003");
      expect(store.getReplacement("attack-pattern--old")).toEqual({ id: "T1564.003", name: "Replacement Technique" });

      const noReplacementResponse = await client.callTool({ name: "mitre_get_technique", arguments: { techniqueId: "T1144" } });
      const noReplacement = JSON.parse((noReplacementResponse.content as { text: string }[])[0].text);
      expect(noReplacement.revoked).toBe(true);
      expect(noReplacement).not.toHaveProperty("revokedBy");
      expect(noReplacement).not.toHaveProperty("note");

      const activeResponse = await client.callTool({ name: "mitre_get_technique", arguments: { techniqueId: "T1564.003" } });
      const active = JSON.parse((activeResponse.content as { text: string }[])[0].text);
      expect(active.revoked).toBe(false);
      expect(active).not.toHaveProperty("revokedBy");

      const groupResponse = await client.callTool({ name: "mitre_get_group", arguments: { groupId: "G0991" } });
      const group = JSON.parse((groupResponse.content as { text: string }[])[0].text);
      expect(group).toMatchObject({ revoked: true, revokedBy: { id: "G0992", name: "Replacement Group" } });

      const softwareResponse = await client.callTool({ name: "mitre_get_software", arguments: { softwareId: "S0991" } });
      const software = JSON.parse((softwareResponse.content as { text: string }[])[0].text);
      expect(software).toMatchObject({ revoked: true, revokedBy: { id: "S0992", name: "Replacement Software" } });
    } finally {
      await client.close();
      await server.close();
    }
  });

});

describe("v18 detection tools", () => {
  const makeComponent = (stixId: string, name: string, dataSourceId = "") => ({
    id: stixId, stixId, attackId: "", name, description: "", dataSourceId,
  });

  it("matches source names only on word boundaries and validates legacy pairs", () => {
    const linked = makeComponent("component--process", "Process Creation", "datasource--process");
    const unlinked = makeComponent("component--v18", "Process Creation");
    const source = { id: "DS0001", stixId: "datasource--process", name: "Process", description: "", platforms: [], references: [] };
    const components = [
      makeComponent("component--file", "File Creation"),
      makeComponent("component--filename", "Filename"),
      makeComponent("component--fileless", "Fileless"),
      makeComponent("component--logon", "Logon Session Creation"),
      makeComponent("component--process-create", "Process Creation"),
      makeComponent("component--process-access", "Process Access"),
    ];
    expect([...resolveAvailableComponentIds(["File"], components, [])]).toEqual(["component--file"]);
    expect(resolveAvailableComponentIds(["Log"], [components[3]], [])).toEqual(new Set());
    expect([...resolveAvailableComponentIds(["Process"], components.slice(4), [])]).toEqual([
      "component--process-create", "component--process-access",
    ]);
    expect([...resolveAvailableComponentIds(["Process: Process Creation"], [linked], [source])]).toEqual([linked.stixId]);
    expect(resolveAvailableComponentIds([": Process Creation"], [linked], [source])).toEqual(new Set());
    expect(resolveAvailableComponentIds(["Unrelated: Process Creation"], [linked], [source])).toEqual(new Set());
    expect([...resolveAvailableComponentIds(["Process: Process Creation"], [unlinked], [source])]).toEqual([unlinked.stixId]);
    expect(resolveAvailableComponentIds(["Unrelated: Process Creation"], [unlinked], [source])).toEqual(new Set());
    expect(resolveAvailableComponentIds(["Process: Process"], [unlinked], [source])).toEqual(new Set());
  });

  it("returns strategy coverage and technique detection details from local STIX fixtures", async () => {
    const config: MitreConfig = { dataDir: "/unused", matrices: ["enterprise"], updateInterval: 86400, soc: {} };
    const store = new AttackDataStore(config);
    const v18Bundle: StixBundle = {
      ...mockBundle,
      id: "bundle--v18-tools-fixture",
      objects: [
        ...mockBundle.objects
          .filter((object) => !(object.type === "relationship" && (object as any).relationship_type === "detects"))
          .map((object) => {
            const copy = { ...object } as Record<string, unknown>;
            if (copy.type === "attack-pattern") {
              delete copy.x_mitre_data_sources;
              delete copy.x_mitre_detection;
            }
            if (copy.type === "x-mitre-data-component") {
              delete copy.x_mitre_data_source_ref;
              if (copy.id === "x-mitre-data-component--proc-creation") {
                copy.external_references = [{ source_name: "mitre-attack", external_id: "DC0001" }];
              }
            }
            if (copy.type === "x-mitre-data-source") copy.x_mitre_deprecated = true;
            return copy;
          }),
        { id: "x-mitre-data-component--proc-access", type: "x-mitre-data-component", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Process Access" },
        { id: "x-mitre-data-component--network-flow", type: "x-mitre-data-component", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "Network Traffic Flow" },
        { id: "x-mitre-data-component--file-access", type: "x-mitre-data-component", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "File Access" },
        { id: "x-mitre-data-component--filename", type: "x-mitre-data-component", name: "Filename" },
        { id: "x-mitre-data-component--fileless", type: "x-mitre-data-component", name: "Fileless" },
        { id: "x-mitre-detection-strategy--process", type: "x-mitre-detection-strategy", name: "Process strategy", description: "Review process telemetry.", external_references: [{ source_name: "mitre-attack", external_id: "DET0001" }], x_mitre_analytic_refs: ["x-mitre-analytic--process", "x-mitre-analytic--deprecated", "x-mitre-analytic--revoked"] },
        { id: "x-mitre-analytic--process", type: "x-mitre-analytic", name: "Process analytic", description: "Distinctive v18 beacon sequence." + "x".repeat(5000), external_references: [{ source_name: "mitre-attack", external_id: "AN0001" }], x_mitre_platforms: ["Windows"], x_mitre_log_source_references: ["x-mitre-data-component--proc-creation", "x-mitre-data-component--proc-access"].map((ref) => ({ x_mitre_data_component_ref: ref, name: "WinEventLog:Sysmon", channel: "Security" })), x_mitre_mutable_elements: [{ field: "process name", description: "May vary." }] },
        { id: "x-mitre-analytic--network", type: "x-mitre-analytic", name: "Network analytic", description: "Distinctive network beacon sequence.", external_references: [{ source_name: "mitre-attack", external_id: "AN0002" }], x_mitre_platforms: ["Windows"], x_mitre_log_source_references: [{ x_mitre_data_component_ref: "x-mitre-data-component--network-flow", name: "WinEventLog:Sysmon", channel: "Security" }] },
        { id: "x-mitre-analytic--file", type: "x-mitre-analytic", name: "File analytic", description: "Distinctive file beacon sequence.", external_references: [{ source_name: "mitre-attack", external_id: "AN0003" }], x_mitre_platforms: ["Windows"], x_mitre_log_source_references: [{ x_mitre_data_component_ref: "x-mitre-data-component--file-access", name: "WinEventLog:Sysmon", channel: "Security" }] },
        { id: "x-mitre-analytic--deprecated", type: "x-mitre-analytic", name: "Deprecated analytic", description: "retired-marker-signal", external_references: [{ source_name: "mitre-attack", external_id: "AN0004" }], x_mitre_deprecated: true, x_mitre_log_source_references: [{ x_mitre_data_component_ref: "x-mitre-data-component--filename", name: "RetiredLog", channel: "Security" }] },
        { id: "x-mitre-analytic--revoked", type: "x-mitre-analytic", name: "Revoked analytic", description: "revoked-marker-signal", external_references: [{ source_name: "mitre-attack", external_id: "AN0005" }], revoked: true, x_mitre_log_source_references: [{ x_mitre_data_component_ref: "x-mitre-data-component--fileless", name: "RevokedLog", channel: "Security" }] },
        { id: "x-mitre-analytic--without-external-id", type: "x-mitre-analytic", name: "Analytic without ATT&CK ID", description: "No MITRE external reference." },
        { id: "x-mitre-detection-strategy--network", type: "x-mitre-detection-strategy", name: "Network strategy", description: "Network strategy details.", external_references: [{ source_name: "mitre-attack", external_id: "DET0002" }], x_mitre_analytic_refs: ["x-mitre-analytic--network"] },
        { id: "x-mitre-detection-strategy--file", type: "x-mitre-detection-strategy", name: "File strategy", description: "File strategy details.", external_references: [{ source_name: "mitre-attack", external_id: "DET0003" }], x_mitre_analytic_refs: ["x-mitre-analytic--file"] },
        { id: "x-mitre-detection-strategy--deprecated", type: "x-mitre-detection-strategy", name: "Deprecated strategy", description: "deprecated strategy marker", external_references: [{ source_name: "mitre-attack", external_id: "DET0004" }], x_mitre_deprecated: true, x_mitre_analytic_refs: ["x-mitre-analytic--process"] },
        { id: "x-mitre-detection-strategy--revoked", type: "x-mitre-detection-strategy", name: "Revoked strategy", description: "revoked strategy marker", external_references: [{ source_name: "mitre-attack", external_id: "DET0005" }], revoked: true, x_mitre_analytic_refs: ["x-mitre-analytic--network"] },
        { id: "x-mitre-detection-strategy--no-active-analytics", type: "x-mitre-detection-strategy", name: "Retired analytics strategy", description: "retired strategy marker", x_mitre_analytic_refs: ["x-mitre-analytic--deprecated", "x-mitre-analytic--revoked"] },
        { id: "relationship--process-detects", type: "relationship", relationship_type: "detects", source_ref: "x-mitre-detection-strategy--process", target_ref: "attack-pattern--t1059" },
        { id: "relationship--network-detects", type: "relationship", relationship_type: "detects", source_ref: "x-mitre-detection-strategy--network", target_ref: "attack-pattern--t1566" },
        { id: "relationship--file-detects", type: "relationship", relationship_type: "detects", source_ref: "x-mitre-detection-strategy--file", target_ref: "attack-pattern--t1078" },
        { id: "relationship--deprecated-detects", type: "relationship", relationship_type: "detects", source_ref: "x-mitre-detection-strategy--deprecated", target_ref: "attack-pattern--t1059001" },
        { id: "relationship--revoked-detects", type: "relationship", relationship_type: "detects", source_ref: "x-mitre-detection-strategy--revoked", target_ref: "attack-pattern--t1059001" },
        { id: "relationship--retired-analytics-detects", type: "relationship", relationship_type: "detects", source_ref: "x-mitre-detection-strategy--no-active-analytics", target_ref: "attack-pattern--t1059001" },
      ] as any[],
    };
    store.loadFromBundles(new Map([["enterprise", v18Bundle]]));
    const server = createMcpServer(config, store);
    const client = new Client({ name: "v18-tools-test", version: "1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const coverage = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["Process", "Network Traffic", "File"] } });
      const coverageResult = JSON.parse((coverage.content as { text: string }[])[0].text);
      expect(coverageResult.detectableTechniques).toBe(3);
      expect(coverageResult.recommendations).toEqual([]);
      const process = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["Process"] } });
      expect(JSON.parse((process.content as { text: string }[])[0].text).detectableTechniques).toBe(1);
      const network = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["Network Traffic"] } });
      expect(JSON.parse((network.content as { text: string }[])[0].text).detectableTechniques).toBe(1);
      const file = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["File"] } });
      expect(JSON.parse((file.content as { text: string }[])[0].text).detectableTechniques).toBe(1);
      const componentId = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["DC0001"] } });
      expect(JSON.parse((componentId.content as { text: string }[])[0].text).detectableTechniques).toBe(1);
      const legacyPair = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["Process: Process Creation"] } });
      expect(JSON.parse((legacyPair.content as { text: string }[])[0].text).detectableTechniques).toBe(1);
      for (const rejected of ["Filename", "Fileless"]) {
        const result = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: [rejected] } });
        expect(JSON.parse((result.content as { text: string }[])[0].text).detectableTechniques).toBe(0);
      }
      const missing = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["Process", "Unmatched source"] } });
      const missingResult = JSON.parse((missing.content as { text: string }[])[0].text);
      expect(missingResult.detectableTechniques).toBe(1);
      expect(missingResult.recommendations).toEqual(['No ATT&CK data component matches "Unmatched source"']);
      const technique = await client.callTool({ name: "mitre_get_technique", arguments: { techniqueId: "T1059" } });
      const techniqueResult = JSON.parse((technique.content as { text: string }[])[0].text);
      expect(techniqueResult.detectionStrategies).toEqual([{ id: "DET0001", name: "Process strategy", analyticIds: ["AN0001"] }]);
      expect(techniqueResult.dataSources).toContain("Process Creation");
      expect(techniqueResult.dataSources).not.toContain("WinEventLog:Sysmon: Process Creation");
      const deprecatedTechnique = await client.callTool({ name: "mitre_get_technique", arguments: { techniqueId: "T1059.001" } });
      expect(JSON.parse((deprecatedTechnique.content as { text: string }[])[0].text).detectionStrategies).toEqual([]);
      expect(store.getDetectionTextForTechnique("T1059")).not.toMatch(/retired-marker-signal|revoked-marker-signal/);
      const strategy = await client.callTool({ name: "mitre_get_detection_strategy", arguments: { id: "DET0001" } });
      const strategyResult = JSON.parse((strategy.content as { text: string }[])[0].text);
      expect(strategyResult.analyticIds).toEqual(["AN0001", "AN0004", "AN0005"]);
      expect(strategyResult).not.toHaveProperty("stixId");
      expect(strategyResult.analytics[0]).not.toHaveProperty("stixId");
      expect(strategyResult.techniques).toContainEqual({ id: "T1059", name: "Command and Scripting Interpreter", deprecated: false, revoked: false });
      expect(strategyResult.analytics[0]).toMatchObject({ id: "AN0001", name: "Process analytic" });
      expect(strategyResult.revoked).toBe(false);
      const unknownStrategy = await client.callTool({ name: "mitre_get_detection_strategy", arguments: { id: "DET9999" } });
      expect(unknownStrategy.isError).toBe(true);
      expect((unknownStrategy.content as { text: string }[])[0].text).toContain("DET9999");
      for (const emptyId of ["", " ", "\t  "]) {
        const emptyStrategy = await client.callTool({ name: "mitre_get_detection_strategy", arguments: { id: emptyId } });
        expect(emptyStrategy.isError).toBe(true);
        const emptyAnalytic = await client.callTool({ name: "mitre_get_analytic", arguments: { id: emptyId } });
        expect(emptyAnalytic.isError).toBe(true);
      }
      const analytic = await client.callTool({ name: "mitre_get_analytic", arguments: { id: "AN0001" } });
      const analyticResult = JSON.parse((analytic.content as { text: string }[])[0].text);
      expect(analyticResult.logSources[0]).toMatchObject({ dataComponent: "Process Creation", logSourceName: "WinEventLog:Sysmon", channel: "Security" });
      expect(analyticResult.mutableElements).toEqual([{ field: "process name", description: "May vary." }]);
      expect(analyticResult).not.toHaveProperty("stixId");
      expect(analyticResult.description).toHaveLength(4000);
      expect(analyticResult._trust.truncated).toBe(true);
      const unknownAnalytic = await client.callTool({ name: "mitre_get_analytic", arguments: { id: "AN9999" } });
      expect(unknownAnalytic.isError).toBe(true);
      expect((unknownAnalytic.content as { text: string }[])[0].text).toContain("AN9999");
      const retiredStrategy = await client.callTool({ name: "mitre_get_detection_strategy", arguments: { id: "DET0004" } });
      expect(JSON.parse((retiredStrategy.content as { text: string }[])[0].text).deprecated).toBe(true);
      const retiredAnalytic = await client.callTool({ name: "mitre_get_analytic", arguments: { id: "AN0004" } });
      expect(JSON.parse((retiredAnalytic.content as { text: string }[])[0].text).deprecated).toBe(true);
      const revokedStrategy = await client.callTool({ name: "mitre_get_detection_strategy", arguments: { id: "DET0005" } });
      expect(JSON.parse((revokedStrategy.content as { text: string }[])[0].text).revoked).toBe(true);
      const revokedAnalytic = await client.callTool({ name: "mitre_get_analytic", arguments: { id: "AN0005" } });
      expect(JSON.parse((revokedAnalytic.content as { text: string }[])[0].text).revoked).toBe(true);
      const combined = await client.callTool({ name: "mitre_search_detection_strategies", arguments: {
        query: " DEPRECATED ", technique: " t1059.001 ", platform: " windows ", dataComponent: " PROCESS CREATION ",
      } });
      const combinedResult = JSON.parse((combined.content as { text: string }[])[0].text);
      expect(combinedResult.strategies).toHaveLength(1);
      expect(combinedResult.strategies[0]).toMatchObject({ id: "DET0004", deprecated: true, revoked: false });
      const mapped = await client.callTool({ name: "mitre_map_alert_to_technique", arguments: { alertType: "distinctive v18 beacon sequence" } });
      const mappedResult = JSON.parse((mapped.content as { text: string }[])[0].text);
      expect(mappedResult.matches.some((match: { id: string }) => match.id === "T1059")).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });

  it("keeps legacy fallback scoped to matrices when mixed with v18 data", async () => {
    const config: MitreConfig = { dataDir: "/unused", matrices: ["enterprise", "mobile"], updateInterval: 86400, soc: {} };
    const store = new AttackDataStore(config);
    const v18Bundle: StixBundle = { type: "bundle", id: "bundle--v18-matrix", objects: [
      { id: "attack-pattern--v18-only", type: "attack-pattern", created: "2025-01-01T00:00:00Z", modified: "2025-01-01T00:00:00Z", name: "v18 technique", external_references: [{ source_name: "mitre-attack", external_id: "T9001" }] },
      { id: "x-mitre-data-component--v18", type: "x-mitre-data-component", name: "V18 Sensor" },
      { id: "x-mitre-analytic--v18", type: "x-mitre-analytic", name: "v18 analytic", external_references: [{ source_name: "mitre-attack", external_id: "AN9001" }], x_mitre_log_source_references: [{ x_mitre_data_component_ref: "x-mitre-data-component--v18" }] },
      { id: "x-mitre-detection-strategy--v18", type: "x-mitre-detection-strategy", name: "v18 strategy", external_references: [{ source_name: "mitre-attack", external_id: "DET9001" }], x_mitre_analytic_refs: ["x-mitre-analytic--v18"] },
      { id: "relationship--v18", type: "relationship", relationship_type: "detects", source_ref: "x-mitre-detection-strategy--v18", target_ref: "attack-pattern--v18-only" },
    ] as any[] };
    const legacyBundle: StixBundle = { type: "bundle", id: "bundle--legacy-matrix", objects: [
      { id: "attack-pattern--legacy-only", type: "attack-pattern", created: "2020-01-01T00:00:00Z", modified: "2023-01-01T00:00:00Z", name: "Legacy-only technique", external_references: [{ source_name: "mitre-attack", external_id: "T9002" }] },
      { id: "x-mitre-data-component--legacy", type: "x-mitre-data-component", name: "Legacy Sensor" },
      { id: "relationship--legacy", type: "relationship", relationship_type: "detects", source_ref: "x-mitre-data-component--legacy", target_ref: "attack-pattern--legacy-only" },
    ] as any[] };
    store.loadFromBundles(new Map([["enterprise", v18Bundle], ["mobile", legacyBundle]]));
    const server = createMcpServer(config, store);
    const client = new Client({ name: "mixed-matrix-coverage-test", version: "1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const result = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["Legacy Sensor"] } });
      expect(JSON.parse((result.content as { text: string }[])[0].text).detectableTechniques).toBe(1);
    } finally {
      await client.close();
      await server.close();
    }
  });


  it("uses legacy component relationships on a pre-v18-only bundle", async () => {
    const config: MitreConfig = { dataDir: "/unused", matrices: ["enterprise"], updateInterval: 86400, soc: {} };
    const store = createTestStore();
    const server = createMcpServer(config, store);
    const client = new Client({ name: "legacy-coverage-test", version: "1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const result = await client.callTool({ name: "mitre_detection_coverage", arguments: { availableDataSources: ["Process"] } });
      expect(JSON.parse((result.content as { text: string }[])[0].text).detectableTechniques).toBe(1);
    } finally {
      await client.close();
      await server.close();
    }
  });
});

describe("detection strategy search", () => {
  const makeClient = async (strategyCount = 3) => {
    const config: MitreConfig = { dataDir: "/unused", matrices: ["enterprise"], updateInterval: 86400, soc: {} };
    const store = new AttackDataStore(config);
    const objects: any[] = [
      { id: "attack-pattern--t1059", type: "attack-pattern", name: "Command Interpreter", external_references: [{ source_name: "mitre-attack", external_id: "T1059" }] },
      { id: "attack-pattern--t1566", type: "attack-pattern", name: "Phishing", external_references: [{ source_name: "mitre-attack", external_id: "T1566" }] },
      { id: "attack-pattern--t1003", type: "attack-pattern", name: "Credential Dumping", external_references: [{ source_name: "mitre-attack", external_id: "T1003" }] },
      { id: "x-mitre-data-component--process", type: "x-mitre-data-component", name: "Process Creation" },
      { id: "x-mitre-data-component--network", type: "x-mitre-data-component", name: "Network Flow" },
      { id: "x-mitre-data-component--file", type: "x-mitre-data-component", name: "File Access" },
    ];
    const records = [
      { label: "Process", platform: "Windows", component: "process", technique: "t1059" },
      { label: "Network", platform: "Linux", component: "network", technique: "t1566" },
      { label: "File", platform: "macOS", component: "file", technique: "t1003" },
    ];
    for (let index = 0; index < strategyCount; index++) {
      const record = records[index % records.length];
      const suffix = String(index + 1).padStart(4, "0");
      const strategyStixId = `x-mitre-detection-strategy--search-${suffix}`;
      const analyticStixId = `x-mitre-analytic--search-${suffix}`;
      const techniqueStixId = `attack-pattern--${record.technique}`;
      objects.push(
        { id: analyticStixId, type: "x-mitre-analytic", name: `${record.label} analytic`, description: `${record.label} analytic detail`, external_references: [{ source_name: "mitre-attack", external_id: `AN${suffix}` }], x_mitre_platforms: [record.platform], x_mitre_log_source_references: [{ x_mitre_data_component_ref: `x-mitre-data-component--${record.component}`, name: "Example Log", channel: "Security" }] },
        { id: strategyStixId, type: "x-mitre-detection-strategy", name: `${record.label} strategy`, description: `${record.label} strategy detail${index === 0 ? "x".repeat(250) : ""}`, external_references: [{ source_name: "mitre-attack", external_id: `DET${suffix}` }], x_mitre_analytic_refs: [analyticStixId] },
        { id: `relationship--search-${suffix}`, type: "relationship", relationship_type: "detects", source_ref: strategyStixId, target_ref: techniqueStixId },
      );
    }
    store.loadFromBundles(new Map([["enterprise", { type: "bundle", id: "bundle--search-fixture", objects } as StixBundle]]));
    const server = createMcpServer(config, store);
    const client = new Client({ name: "detection-search-test", version: "1" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    return { client, close: async () => { await client.close(); await server.close(); } };
  };

  const search = async (client: Client, args: Record<string, unknown> = {}) => {
    const result = await client.callTool({ name: "mitre_search_detection_strategies", arguments: args });
    return JSON.parse((result.content as { text: string }[])[0].text);
  };

  it("each filter narrows the result set independently", async () => {
    const { client, close } = await makeClient();
    try {
      const all = await search(client);
      expect(all.count).toBe(3);
      for (const [filter, expectedId] of [
        [{ platform: "Windows" }, "DET0001"],
        [{ dataComponent: "Network Flow" }, "DET0002"],
        [{ technique: "T1566" }, "DET0002"],
        [{ query: "Network strategy" }, "DET0002"],
        [{ query: "AN0002" }, "DET0002"],
        [{ query: "DET0002" }, "DET0002"],
      ] as const) {
        const filtered = await search(client, filter);
        expect(filtered.count, JSON.stringify(filter)).toBe(1);
        expect(filtered.strategies.map((strategy: { id: string }) => strategy.id), JSON.stringify(filter)).toEqual([expectedId]);
        expect(filtered.count).toBeLessThan(all.count);
      }
    } finally {
      await close();
    }
  });

  it("returns count, bounded result metadata, strategy IDs and names", async () => {
    const { client, close } = await makeClient();
    try {
      const result = await search(client);
      expect(result).toMatchObject({ count: 3, returned: 3, truncated: false });
      expect(result.strategies.map(({ id, name }: { id: string; name: string }) => ({ id, name }))).toEqual([
        { id: "DET0001", name: "Process strategy" },
        { id: "DET0002", name: "Network strategy" },
        { id: "DET0003", name: "File strategy" },
      ]);
      expect(result.strategies[0].description).toHaveLength(200);
      expect(result.strategies[0].analyticIds).toEqual(["AN0001"]);
      expect(result._trust).toMatchObject({ trust: "untrusted", usage: "data-only", truncated: false });
    } finally {
      await close();
    }
  });

  it("returns an empty result for a query with no matches", async () => {
    const { client, close } = await makeClient();
    try {
      expect(await search(client, { query: "no-such-strategy" })).toMatchObject({
        count: 0, returned: 0, truncated: false, strategies: [],
      });
    } finally {
      await close();
    }
  });

  it("reports total matches and truncation when results exceed the limit", async () => {
    const { client, close } = await makeClient(55);
    try {
      expect(await search(client)).toMatchObject({ count: 55, returned: 50, truncated: true });
    } finally {
      await close();
    }
  });
});
