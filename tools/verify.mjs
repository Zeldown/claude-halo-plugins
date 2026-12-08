import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, join, relative } from "node:path";
import { publicKey, verifyText } from "./minisign.mjs";

const MAX_SIZE = 50 * 1024 * 1024;
const META = ["MANIFEST.sha256", "MANIFEST.sig", "publisher.key", "publisher.rotation"];
const SCRIPTS = [".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".wsf", ".scr", ".msi", ".lnk", ".hta"];
const URGENCY = ["blocking", "problem", "question", "working", "done", "idle"];
const RISK = ["read", "medium", "high"];
const ID = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const VERSION = /^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/;
const work = process.env.HALO_WORK || "work";
const problems = [];
const reviews = [];

const fail = (where, text) => problems.push(where + ": " + text);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const sorted = (value) => Array.isArray(value) ? value.map(sorted) : value && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sorted(value[key])])) : value;
const same = (left, right) => JSON.stringify(sorted(left)) === JSON.stringify(sorted(right));

function files(root, directory = root, found = []) {
	for (const name of readdirSync(directory)) {
		const path = join(directory, name);
		if (statSync(path).isDirectory()) {
			files(root, path, found);
		} else {
			found.push(relative(root, path).split("\\").join("/"));
		}
	}
	return found;
}

function newer(left, right) {
	const parse = (text) => text.split(/[-+]/)[0].split(".").map(Number);
	const [a, b] = [parse(left), parse(right)];
	for (let index = 0; index < 3; index++) {
		if (a[index] !== b[index]) {
			return a[index] > b[index];
		}
	}
	return false;
}

function shape(entry, file) {
	const where = file;
	if (!entry || typeof entry !== "object") {
		return fail(where, "not a JSON object");
	}
	if (!ID.test(entry.id || "") || entry.id.length > 64 || basename(file) !== entry.id + ".json") {
		fail(where, "id must be a valid plugin id and match the file name");
	}
	for (const key of ["name", "author"]) {
		if (typeof entry[key] !== "string" || !entry[key].trim() || entry[key].length > 80) {
			fail(where, key + " must be a short text");
		}
	}
	if (typeof entry.description !== "string" || entry.description.length > 300) {
		fail(where, "description must be a text of at most 300 characters");
	}
	if (entry.homepage !== undefined && !/^https:\/\//.test(entry.homepage)) {
		fail(where, "homepage must be an https address");
	}
	if (!Array.isArray(entry.versions) || !entry.versions.length) {
		return fail(where, "versions must list at least one version");
	}
	entry.versions.forEach((version, index) => {
		const at = where + " versions[" + index + "]";
		if (!VERSION.test(version.version || "")) {
			fail(at, "version must look like 1.2.3");
		}
		if (![1, 2].includes(version.api)) {
			fail(at, "api must be 1 or 2");
		}
		if (!/^https:\/\//.test(version.url || "")) {
			fail(at, "url must be an https address");
		}
		if (!/^[0-9a-f]{64}$/.test(version.sha256 || "")) {
			fail(at, "sha256 must be 64 lowercase hex characters");
		}
		if (!Number.isInteger(version.size) || version.size <= 0 || version.size > MAX_SIZE) {
			fail(at, "size must be the package size in bytes, at most 50 MB");
		}
		try {
			publicKey(version.key || "");
		} catch {
			fail(at, "key must be a minisign public key");
		}
		if (version.maxUrgency !== undefined && !URGENCY.includes(version.maxUrgency)) {
			fail(at, "maxUrgency is unknown");
		}
		if (version.haloMin !== undefined && !VERSION.test(version.haloMin)) {
			fail(at, "haloMin must look like 0.3.0");
		}
	});
	const numbers = entry.versions.map((version) => version.version);
	if (new Set(numbers).size !== numbers.length) {
		fail(where, "a version is listed twice");
	}
}

function widens(next, previous) {
	const permissions = next.permissions || {};
	const before = previous.permissions || {};
	const more = (now, then) => (now || []).some((value) => !(then || []).includes(value));
	const network = before.network === true ? false : permissions.network === true || more(Array.isArray(permissions.network) ? permissions.network : [], Array.isArray(before.network) ? before.network : []);
	const urgency = URGENCY.indexOf(next.maxUrgency || "working") < URGENCY.indexOf(previous.maxUrgency || "working");
	const contributes = next.contributes || {};
	const then = previous.contributes || {};
	const riskier = (list, old, key) => (list || []).some((item) => {
		const found = (old || []).find((entry) => entry[key] === item[key]);
		return !found || RISK.indexOf(item.risk || "medium") > RISK.indexOf(found.risk || "medium");
	});
	const added = (list, old) => (list || []).some((item) => !(old || []).some((entry) => entry.id === item.id));
	return network || more(permissions.read, before.read) || more(permissions.exec, before.exec) || permissions.sessions === "read" && before.sessions !== "read" || (permissions.memoryMb || 64) > (before.memoryMb || 64) || urgency || riskier(contributes.commands, then.commands, "id") || riskier(contributes.tools, then.tools, "name") || added(contributes.sources, then.sources) || added(contributes.views, then.views);
}

async function asset(version) {
	const local = process.env.HALO_ASSETS ? join(process.env.HALO_ASSETS, basename(new URL(version.url).pathname)) : null;
	if (local && existsSync(local)) {
		return readFileSync(local);
	}
	const response = await fetch(version.url, { redirect: "follow" });
	if (!response.ok) {
		throw new Error("download failed with HTTP " + response.status);
	}
	const bytes = Buffer.from(await response.arrayBuffer());
	if (bytes.length > MAX_SIZE) {
		throw new Error("package larger than 50 MB");
	}
	return bytes;
}

async function check(entry, version, previousKey, where) {
	let bytes;
	try {
		bytes = await asset(version);
	} catch (error) {
		return fail(where, error.message);
	}
	if (bytes.length !== version.size) {
		fail(where, "size is " + bytes.length + ", the index says " + version.size);
	}
	if (sha256(bytes) !== version.sha256) {
		return fail(where, "sha256 does not match the package");
	}
	const folder = join(work, entry.id + "-" + version.version);
	rmSync(folder, { recursive: true, force: true });
	mkdirSync(folder, { recursive: true });
	writeFileSync(folder + ".haloplugin", bytes);
	const unzip = spawnSync("unzip", ["-qq", "-o", folder + ".haloplugin", "-d", folder], { encoding: "utf8" });
	rmSync(folder + ".haloplugin", { force: true });
	if (unzip.status !== 0) {
		return fail(where, "the package is not a valid zip");
	}
	const read = (name) => existsSync(join(folder, name)) ? readFileSync(join(folder, name), "utf8") : null;
	const published = read("publisher.key");
	const listing = read("MANIFEST.sha256");
	const signature = read("MANIFEST.sig");
	if (!published || !listing || !signature) {
		return fail(where, "the package is not signed (MANIFEST.sha256, MANIFEST.sig and publisher.key are required)");
	}
	let key;
	try {
		key = publicKey(published);
	} catch {
		return fail(where, "publisher.key is unreadable");
	}
	if (key.encoded !== publicKey(version.key).encoded) {
		fail(where, "publisher.key is not the key listed in the index");
	}
	if (!verifyText(key, listing, signature)) {
		return fail(where, "MANIFEST.sig is not a valid signature of MANIFEST.sha256");
	}
	if (previousKey && publicKey(previousKey).encoded !== key.encoded) {
		const rotation = read("publisher.rotation");
		if (!rotation || !verifyText(publicKey(previousKey), key.encoded, rotation)) {
			fail(where, "the key changed without a rotation signed by the previous key");
		}
	}
	const actual = files(folder).filter((name) => !META.includes(name) && !name.endsWith(".haloplugin")).sort();
	const expected = actual.map((name) => sha256(readFileSync(join(folder, name))) + "  " + name + "\n").join("");
	if (expected !== listing) {
		fail(where, "MANIFEST.sha256 does not list exactly the files of the package");
	}
	for (const name of actual.filter((name) => SCRIPTS.some((extension) => name.toLowerCase().endsWith(extension)))) {
		fail(where, "script or installer files are not allowed: " + name);
	}
	let manifest;
	try {
		manifest = JSON.parse(read("halo-plugin.json") || "");
	} catch {
		return fail(where, "halo-plugin.json is missing or unreadable");
	}
	if (manifest.id !== entry.id || manifest.version !== version.version || manifest.api !== version.api) {
		fail(where, "id, version or api differ between halo-plugin.json and the index");
	}
	if (!same(manifest.permissions || {}, version.permissions || {}) || (manifest.maxUrgency || "working") !== (version.maxUrgency || "working") || !same(manifest.contributes || {}, version.contributes || {})) {
		fail(where, "permissions, maxUrgency or contributes differ between halo-plugin.json and the index");
	}
	if (!actual.includes(manifest.entry && manifest.entry.command)) {
		fail(where, "the entry command is missing from the package");
	}
}

function previousEntry(file, base) {
	const shown = spawnSync("git", ["show", base + ":" + file.split("\\").join("/")], { encoding: "utf8" });
	return shown.status === 0 ? JSON.parse(shown.stdout) : null;
}

const all = process.argv.includes("--all");
const base = (process.argv.find((argument) => argument.startsWith("--base=")) || "--base=origin/main").slice(7);
const targets = process.argv.slice(2).filter((argument) => !argument.startsWith("--"));
const list = all || !targets.length ? readdirSync("index").filter((name) => name.endsWith(".json")).map((name) => join("index", name)) : targets.filter((path) => existsSync(path));
mkdirSync(work, { recursive: true });
for (const file of list) {
	let entry;
	try {
		entry = JSON.parse(readFileSync(file, "utf8"));
	} catch {
		fail(file, "not valid JSON");
		continue;
	}
	const before = problems.length;
	shape(entry, file);
	if (problems.length > before) {
		continue;
	}
	const previous = all ? null : previousEntry(file, base);
	const known = new Set(previous ? previous.versions.map((version) => version.version) : []);
	const fresh = entry.versions.filter((version) => !known.has(version.version));
	const ordered = [...entry.versions].sort((left, right) => newer(left.version, right.version) ? 1 : -1);
	for (const version of fresh) {
		const older = ordered.filter((other) => newer(version.version, other.version)).pop();
		await check(entry, version, older ? older.key : null, file + " " + version.version);
		if (!previous) {
			reviews.push(entry.id + " " + version.version + ": first publication");
		} else if (older && widens(version, older)) {
			reviews.push(entry.id + " " + version.version + ": asks for more than " + older.version);
		}
	}
}
const report = ["## Index check", "", problems.length ? problems.map((problem) => "- ❌ " + problem).join("\n") : "- ✅ every changed entry is valid, downloaded, hashed and signed", "", "## Human review", "", reviews.length ? reviews.map((review) => "- 👀 " + review).join("\n") : "- not needed: same or fewer permissions"].join("\n");
console.log(report);
if (process.env.GITHUB_STEP_SUMMARY) {
	writeFileSync(process.env.GITHUB_STEP_SUMMARY, report + "\n", { flag: "a" });
}
writeFileSync(join(work, "review.txt"), reviews.join("\n"));
if (problems.length) {
	process.exitCode = 1;
}
