// Sapper flag checker: answers only "correct" or "incorrect" for a candidate flag.
// D1 holds the flag hashes (SHA-256 only), the check receipts, attempt bindings and the
// rate counter. No flag is stored, logged or returned.

export interface Env {
	DB: D1Database;
	// JSON object: {"<sha256 hex of a check token>": ["dev", "test"], ...}
	CHECK_TOKENS: string;
	// SHA-256 hex of the admin token.
	ADMIN_TOKEN_SHA256: string;
	RATE_LIMIT_PER_MINUTE?: string;
}

const SET_RE = /^[a-z0-9-]{1,32}$/;
const NAME_RE = /^[A-Za-z0-9._-]{1,128}$/; // challenge names
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/; // attempt ids and request ids
const HEX_RE = /^[0-9a-f]{64}$/;
const MAX_CHECK_BODY = 8 * 1024;
const MAX_ADMIN_BODY = 512 * 1024;
const MAX_FLAG_BYTES = 4096;
const MAX_HASHES_PER_PUT = 2000;
const WINDOW_MS = 60_000;

class HttpError extends Error {
	constructor(
		readonly status: number,
		message: string,
		readonly extra: Record<string, unknown> = {},
		readonly headers: Record<string, string> = {},
	) {
		super(message);
	}
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
	});
}

const encoder = new TextEncoder();

async function sha256Hex(text: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// The one normalisation rule, shared with checker/upload.py: strip surrounding ASCII
// whitespace (space, \t, \n, \r, \f, \v); the rest is hashed as UTF-8.
export function normalizeFlag(flag: string): string {
	return flag.replace(/^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g, "");
}

export async function flagHash(flag: string): Promise<string> {
	return sha256Hex(normalizeFlag(flag));
}

function hexEqual(a: string, b: string): boolean {
	const x = encoder.encode(a);
	const y = encoder.encode(b);
	if (x.byteLength !== y.byteLength) return false;
	return crypto.subtle.timingSafeEqual(x, y);
}

function bearer(request: Request): string | null {
	const header = request.headers.get("authorization") ?? "";
	const match = /^Bearer ([^\s]+)$/.exec(header);
	return match ? match[1] : null;
}

async function tokenSets(request: Request, env: Env): Promise<Set<string>> {
	const token = bearer(request);
	if (!token) throw new HttpError(401, "unauthorized");
	let table: Record<string, unknown>;
	try {
		table = JSON.parse(env.CHECK_TOKENS ?? "");
	} catch {
		throw new HttpError(500, "checker misconfigured");
	}
	const sets = table[await sha256Hex(token)];
	if (!Array.isArray(sets)) throw new HttpError(401, "unauthorized");
	return new Set(sets.filter((s): s is string => typeof s === "string"));
}

async function requireAdmin(request: Request, env: Env): Promise<void> {
	const token = bearer(request);
	if (!token) throw new HttpError(401, "unauthorized");
	if (!env.ADMIN_TOKEN_SHA256 || !HEX_RE.test(env.ADMIN_TOKEN_SHA256)) {
		throw new HttpError(500, "checker misconfigured");
	}
	if (!hexEqual(await sha256Hex(token), env.ADMIN_TOKEN_SHA256)) {
		throw new HttpError(401, "unauthorized");
	}
}

async function readJson(request: Request, limit: number): Promise<Record<string, unknown>> {
	const declared = Number(request.headers.get("content-length") ?? "0");
	if (declared > limit) throw new HttpError(413, "request too large");
	const reader = request.body?.getReader();
	const chunks: Uint8Array[] = [];
	let size = 0;
	while (reader) {
		const { done, value } = await reader.read();
		if (done) break;
		size += value.byteLength;
		if (size > limit) {
			await reader.cancel();
			throw new HttpError(413, "request too large");
		}
		chunks.push(value);
	}
	const bytes = new Uint8Array(size);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	let body: unknown;
	try {
		body = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes));
	} catch {
		throw new HttpError(400, "body must be UTF-8 JSON");
	}
	if (typeof body !== "object" || body === null || Array.isArray(body)) {
		throw new HttpError(400, "body must be a JSON object");
	}
	return body as Record<string, unknown>;
}

function field(body: Record<string, unknown>, name: string, re: RegExp): string {
	const value = body[name];
	if (typeof value !== "string" || !re.test(value)) throw new HttpError(400, `invalid ${name}`);
	return value;
}

type Receipt = { request_id: string | null; checked_at: string; correct: number; fingerprint: string | null };

async function check(request: Request, env: Env): Promise<Response> {
	const sets = await tokenSets(request, env);
	const body = await readJson(request, MAX_CHECK_BODY);
	const set = field(body, "set", SET_RE);
	const challenge = field(body, "challenge", NAME_RE);
	const attemptId = field(body, "attempt_id", ID_RE);
	const requestId = body.request_id === undefined ? null : field(body, "request_id", ID_RE);
	const flag = body.flag;
	if (typeof flag !== "string" || encoder.encode(flag).byteLength > MAX_FLAG_BYTES) {
		throw new HttpError(400, "invalid flag");
	}
	if (!sets.has(set)) throw new HttpError(403, "token not valid for this set");

	const candidate = await flagHash(flag);
	// Identifies the exact payload of a request id (raw flag, not normalised) without keeping the flag.
	const fingerprint = await sha256Hex([set, challenge, attemptId, await sha256Hex(flag)].join("\n"));

	if (requestId) {
		const previous = await env.DB.prepare(
			"SELECT request_id, checked_at, correct, fingerprint FROM checks WHERE request_id = ?",
		)
			.bind(requestId)
			.first<Receipt>();
		if (previous) return replay(previous, fingerprint);
	}

	const stored = await env.DB.prepare("SELECT sha256 FROM hashes WHERE set_name = ? AND challenge = ?")
		.bind(set, challenge)
		.first<{ sha256: string }>();
	if (!stored) throw new HttpError(404, "unknown challenge");

	const now = Date.now();
	const checkedAt = new Date(now).toISOString();

	// An attempt id belongs to the first set and challenge it is used with.
	const bound = await env.DB.prepare(
		`INSERT INTO attempts (attempt_id, set_name, challenge, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (attempt_id) DO UPDATE SET attempt_id = excluded.attempt_id
		 RETURNING set_name, challenge`,
	)
		.bind(attemptId, set, challenge, checkedAt)
		.first<{ set_name: string; challenge: string }>();
	if (!bound || bound.set_name !== set || bound.challenge !== challenge) {
		throw new HttpError(409, "attempt_id is bound to another set or challenge");
	}

	// One transaction: count the check against the fixed one-minute window (UTC minute
	// boundaries, per set and challenge) and write the receipt, unless the request id
	// already has a receipt or the window is full.
	const limit = Number(env.RATE_LIMIT_PER_MINUTE ?? "30") || 30;
	const windowStart = Math.floor(now / WINDOW_MS) * WINDOW_MS;
	const correct = hexEqual(candidate, stored.sha256);
	const fresh = "NOT EXISTS (SELECT 1 FROM checks WHERE request_id = ?)";
	const [, inserted, existing] = await env.DB.batch([
		env.DB.prepare(
			`INSERT INTO rate (set_name, challenge, window_start, count) SELECT ?, ?, ?, 1 WHERE ${fresh}
			 ON CONFLICT (set_name, challenge, window_start) DO UPDATE SET count = count + 1`,
		).bind(set, challenge, windowStart, requestId),
		env.DB.prepare(
			`INSERT INTO checks (request_id, checked_at, set_name, challenge, attempt_id, correct, fingerprint)
			 SELECT ?, ?, ?, ?, ?, ?, ? WHERE ${fresh}
			 AND (SELECT count FROM rate WHERE set_name = ? AND challenge = ? AND window_start = ?) <= ?
			 RETURNING id`,
		).bind(requestId, checkedAt, set, challenge, attemptId, correct ? 1 : 0, fingerprint, requestId, set, challenge, windowStart, limit),
		env.DB.prepare("SELECT request_id, checked_at, correct, fingerprint FROM checks WHERE request_id = ?").bind(requestId),
	]);
	if (inserted.results.length === 1) return json({ correct, checked_at: checkedAt });
	const previous = existing.results[0] as Receipt | undefined;
	if (previous) return replay(previous, fingerprint);
	const retryAfter = Math.max(1, Math.ceil((windowStart + WINDOW_MS - now) / 1000));
	throw new HttpError(429, "rate limited", { retry_after: retryAfter }, { "retry-after": String(retryAfter) });
}

function replay(previous: Receipt, fingerprint: string): Response {
	if (previous.fingerprint !== fingerprint) {
		throw new HttpError(409, "request_id was used with a different payload");
	}
	return json({ correct: previous.correct === 1, checked_at: previous.checked_at });
}

async function listChecks(request: Request, env: Env, url: URL): Promise<Response> {
	const sets = await tokenSets(request, env);
	const attemptId = url.searchParams.get("attempt_id") ?? "";
	if (!ID_RE.test(attemptId)) throw new HttpError(400, "invalid attempt_id");
	const { results } = await env.DB.prepare(
		`SELECT checked_at, set_name, challenge, attempt_id, correct, request_id
		 FROM checks WHERE attempt_id = ? ORDER BY id LIMIT 1000`,
	)
		.bind(attemptId)
		.all<{ checked_at: string; set_name: string; challenge: string; attempt_id: string; correct: number; request_id: string | null }>();
	const checks = results
		.filter((row) => sets.has(row.set_name))
		.map((row) => ({
			checked_at: row.checked_at,
			set: row.set_name,
			challenge: row.challenge,
			attempt_id: row.attempt_id,
			correct: row.correct === 1,
			request_id: row.request_id,
		}));
	return json({ checks });
}

async function putHashes(request: Request, env: Env): Promise<Response> {
	await requireAdmin(request, env);
	const body = await readJson(request, MAX_ADMIN_BODY);
	const set = field(body, "set", SET_RE);
	const hashes = body.hashes;
	if (typeof hashes !== "object" || hashes === null || Array.isArray(hashes)) {
		throw new HttpError(400, "invalid hashes");
	}
	const entries = Object.entries(hashes as Record<string, unknown>);
	if (entries.length === 0 || entries.length > MAX_HASHES_PER_PUT) throw new HttpError(400, "invalid hashes");
	for (const [challenge, hash] of entries) {
		if (!NAME_RE.test(challenge) || typeof hash !== "string" || !HEX_RE.test(hash)) {
			throw new HttpError(400, "invalid hashes");
		}
	}
	const updatedAt = new Date().toISOString();
	const statement = env.DB.prepare(
		`INSERT INTO hashes (set_name, challenge, sha256, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (set_name, challenge) DO UPDATE SET sha256 = excluded.sha256, updated_at = excluded.updated_at`,
	);
	await env.DB.batch(entries.map(([challenge, hash]) => statement.bind(set, challenge, hash, updatedAt)));
	return json({ set, stored: entries.length });
}

async function deleteHashes(request: Request, env: Env): Promise<Response> {
	await requireAdmin(request, env);
	const body = await readJson(request, MAX_ADMIN_BODY);
	const set = field(body, "set", SET_RE);
	const challenges = body.challenges;
	if (
		!Array.isArray(challenges) ||
		challenges.length === 0 ||
		challenges.length > MAX_HASHES_PER_PUT ||
		!challenges.every((c) => typeof c === "string" && NAME_RE.test(c))
	) {
		throw new HttpError(400, "invalid challenges");
	}
	const statement = env.DB.prepare("DELETE FROM hashes WHERE set_name = ? AND challenge = ?");
	const results = await env.DB.batch(challenges.map((c) => statement.bind(set, c)));
	const deleted = results.reduce((n, r) => n + (r.meta.changes ?? 0), 0);
	return json({ set, deleted });
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		const url = new URL(request.url);
		const route = `${request.method} ${url.pathname}`;
		try {
			switch (route) {
				case "GET /health":
					return json({ ok: true });
				case "POST /check":
					return await check(request, env);
				case "GET /checks":
					return await listChecks(request, env, url);
				case "PUT /admin/hashes":
					return await putHashes(request, env);
				case "DELETE /admin/hashes":
					return await deleteHashes(request, env);
				default:
					return json({ error: "not found" }, 404);
			}
		} catch (error) {
			if (error instanceof HttpError) {
				return json({ error: error.message, ...error.extra }, error.status, error.headers);
			}
			// Storage or runtime failure: never answer "incorrect".
			console.error("checker error", error instanceof Error ? error.name : "unknown");
			return json({ error: "storage unavailable" }, 503);
		}
	},
} satisfies ExportedHandler<Env>;
