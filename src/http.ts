import { createStreamableHttpServer, secretsEqual } from "@lidless-labs/effect-operator-kit/streamable-http";
import { createMcpServer, initializeStore, stripToolSchemaDialect } from "./index.js";
import { loadConfig } from "./config.js";

export interface HttpServerHandle {
  host: string;
  port: number;
  close(): Promise<void>;
}

export async function createHttpServer(): Promise<HttpServerHandle> {
  const env = process.env;
  const token = (env.MITRE_MCP_HTTP_TOKEN ?? "").trim();
  if (!token) throw new Error("MITRE_MCP_HTTP_TOKEN is required and must not be blank");
  if (token.length < 32) throw new Error("MITRE_MCP_HTTP_TOKEN must be at least 32 characters (e.g. openssl rand -hex 32)");
  const cfg = loadConfig();
  // Reject configured upstream credentials, including URL userinfo and Wazuh
  // Basic authentication values. There is no process-wide redaction helper.
  const credentials = [env.WAZUH_USERNAME, env.WAZUH_PASSWORD, env.THEHIVE_API_KEY,
    env.CORTEX_API_KEY, env.MISP_API_KEY];
  if (cfg.soc.wazuh) {
    const basic = Buffer.from(`${cfg.soc.wazuh.username}:${cfg.soc.wazuh.password}`).toString("base64");
    credentials.push(cfg.soc.wazuh.username, basic, `Basic ${basic}`);
  }
  for (const upstream of Object.values(cfg.soc)) {
    const url = new URL(upstream.url);
    credentials.push(decodeURIComponent(url.username), decodeURIComponent(url.password));
  }
  if (credentials.some((credential) => credential && secretsEqual(token, credential))) {
    throw new Error("MITRE_MCP_HTTP_TOKEN must differ from all SOC credentials");
  }
  const host = env.MITRE_MCP_HTTP_HOST ?? "127.0.0.1";
  if (!host.trim() || host.includes("/") || host.includes("@")) {
    throw new Error("MITRE_MCP_HTTP_HOST must be a host name or address");
  }
  // Strict requests match the configured host or a loopback alias.
  if (["0.0.0.0", "::", "[::]"].includes(host.trim())) {
    throw new Error("MITRE_MCP_HTTP_HOST must be a specific address, not a wildcard; bind the interface clients will use");
  }
  // The shared listener normalizes these spellings. Keep the existing bind syntax.
  if (/\s/.test(host) || (host.startsWith("[") && host.endsWith("]"))) {
    throw new Error("MITRE_MCP_HTTP_HOST must be a host name or address");
  }
  const portValue = env.MITRE_MCP_HTTP_PORT ?? "3114";
  if (!/^\d+$/.test(portValue) || Number(portValue) > 65535) {
    throw new Error("MITRE_MCP_HTTP_PORT must be an integer from 0 to 65535");
  }
  const port = Number(portValue);
  // One index per listener, initialized before any client can connect.
  const store = await initializeStore(cfg);
  // Pass explicit settings without enabling the kit's environment allowlists.
  const listener = await createStreamableHttpServer({
    host,
    port,
    token,
    requestProfile: "strict",
    expireIdleSessionsWithOpenStreams: true,
    createServer() {
      const server = createMcpServer(cfg, store);
      return {
        connect(transport) {
          stripToolSchemaDialect(transport);
          return server.connect(transport);
        },
        close: () => server.close(),
      };
    },
  });
  return { host: listener.host, port: listener.port, close: listener.close };
}

export async function startHttpServer(): Promise<void> {
  const http = await createHttpServer();
  const host = http.host.includes(":") ? `[${http.host}]` : http.host;
  console.error(`mitre-mcp HTTP listening on http://${host}:${http.port}/mcp`);
  const shutdown = () => {
    void http.close().then(() => {
      process.off("SIGTERM", shutdown);
      process.off("SIGINT", shutdown);
    }).catch(() => { process.exitCode = 1; });
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}
