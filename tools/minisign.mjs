import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";

const ALGORITHM = Buffer.from("Ed");

function payload(text) {
	return text.split(/\r?\n/).map((line) => line.trim()).find((line) => line && !line.startsWith("untrusted comment:"));
}

function decode(line, size) {
	const bytes = Buffer.from(line || "", "base64");
	return bytes.length === size && bytes.subarray(0, 2).equals(ALGORITHM) ? bytes : null;
}

export function publicKey(text) {
	const bytes = decode(payload(text), 42);
	if (!bytes) {
		throw new Error("unreadable public key");
	}
	const key = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), bytes.subarray(10)]), format: "der", type: "spki" });
	return { id: bytes.subarray(2, 10), key, encoded: bytes.toString("base64") };
}

export function secretKey(text) {
	const bytes = decode(payload(text), 42);
	if (!bytes) {
		throw new Error("unreadable secret key");
	}
	const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), bytes.subarray(10)]), format: "der", type: "pkcs8" });
	return { id: bytes.subarray(2, 10), key };
}

export function signText(secret, message, trusted) {
	const raw = sign(null, Buffer.from(message), secret.key);
	const comment = trusted.replace(/[\r\n]/g, " ");
	const global = sign(null, Buffer.concat([raw, Buffer.from(comment)]), secret.key);
	return "untrusted comment: signature from Claude Halo secret key\n" + Buffer.concat([ALGORITHM, secret.id, raw]).toString("base64") + "\ntrusted comment: " + comment + "\n" + global.toString("base64") + "\n";
}

export function verifyText(key, message, signature) {
	const lines = signature.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("untrusted comment:"));
	const bytes = decode(lines[0], 74);
	const trusted = (lines[1] || "").startsWith("trusted comment: ") ? lines[1].slice(17) : null;
	if (!bytes || trusted === null || !lines[2]) {
		return false;
	}
	if (!bytes.subarray(2, 10).equals(key.id)) {
		return false;
	}
	const raw = bytes.subarray(10);
	return verify(null, Buffer.from(message), key.key, raw) && verify(null, Buffer.concat([raw, Buffer.from(trusted)]), key.key, Buffer.from(lines[2], "base64"));
}
