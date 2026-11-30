#!/usr/bin/env node
import { loadConfigFile, resolveConfigPath } from "./config.js";
import { errorMessage } from "./errors.js";
import { buildGateway, serveStdio } from "./index.js";

// Everything on stdout belongs to the protocol; diagnostics go to stderr.
async function main(): Promise<void> {
  const config = await loadConfigFile(resolveConfigPath(process.argv.slice(2)));
  await serveStdio(buildGateway(config));
}

main().catch((err: unknown) => {
  process.stderr.write(`search-gateway: ${errorMessage(err)}\n`);
  process.exitCode = 1;
});
