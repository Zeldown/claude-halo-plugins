import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { secretKey, signText } from "./minisign.mjs";

const output = process.argv[2] || "_site";
const secret = process.env.REGISTRY_KEY;
if (!secret) {
	console.error("[Claude Halo plugins] REGISTRY_KEY is missing: the index cannot be signed");
	process.exit(1);
}
const plugins = readdirSync("index").filter((name) => name.endsWith(".json")).sort().map((name) => JSON.parse(readFileSync(join("index", name), "utf8")));
const text = JSON.stringify({ format: 1, plugins });
mkdirSync(output, { recursive: true });
writeFileSync(join(output, "index.json"), text);
writeFileSync(join(output, "index.json.minisig"), signText(secretKey(secret), text, "claude-halo-plugins index " + new Date().toISOString()));
writeFileSync(join(output, ".nojekyll"), "");
console.log("[Claude Halo plugins] index signed: " + plugins.length + " plugins");
