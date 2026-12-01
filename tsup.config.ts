import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts", "src/cli.ts", "src/mcp-bin.ts"],
  format: ["esm"],
  target: "node20",
  outDir: "dist",
  clean: true,
  splitting: false,
  sourcemap: true,
  dts: true,
  noExternal: ["@lidless-labs/effect-operator-kit"],
  banner: {
    js: "#!/usr/bin/env node",
  },
});
