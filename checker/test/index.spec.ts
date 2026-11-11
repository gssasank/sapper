import { env, exports } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import worker, { flagHash, normalizeFlag } from "../src/index";
import vectors from "./normalize-vectors.json";
import { ADMIN, CHECK, TINY } from "./test-tokens";

const BASE = "https://checker.test";
const DEV_FLAG = "flag{dev-sample}";
const TINY_FLAG = "flag{tiny-sample}";

function call(method: string, path: string, token?: string, body?: unknown): Promise<Response> {
	const headers: Record<string, string> = { "content-type": "application/json" };
	if (token) headers.authorization = `Bearer ${token}`;
	return exports.default.fetch(
		new Request(BASE + path, {
			method,
			headers,
			body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
		}),
	);
}

function check(body: Record<string, unknown>, token = CHECK) {
	return call("POST", "/check", token, { set: "dev", challenge: "chal-a", attempt_id: "att-1", ...body });
}

beforeAll(async () => {
	const put = (set: string, hashes: Record<string, string>) => call("PUT", "/admin/hashes", ADMIN, { set, hashes });
	expect(
		(await put("dev", { "chal-a": await flagHash(DEV_FLAG), "chal-rate": await flagHash(DEV_FLAG), "chal-log": await flagHash(DEV_FLAG), "chal-dup": await flagHash(DEV_FLAG) })).status,
	).toBe(200);
	expect((await put("ctftiny", { "tiny-a": await flagHash(TINY_FLAG) })).status).toBe(200);
});

describe("normalisation", () => {
	it("matches the vectors shared with upload.py", async () => {
		for (const v of vectors.vectors) {
			expect(normalizeFlag(v.input)).toBe(v.normalized);
			expect(await flagHash(v.input)).toBe(v.sha256);
		}
	});
});

describe("health and routing", () => {
	it("answers /health without auth", async () => {
		const res = await call("GET", "/health");
		expect(res.status).toBe(200);
		expect(await res.json()).toEqual({ ok: true });
	});

	it("404s unknown routes", async () => {
		expect((await call("GET", "/nope")).status).toBe(404);
	});
});

describe("POST /check", () => {
	it("says correct for the right flag, with surrounding whitespace stripped", async () => {
		const res = await check({ flag: `  ${DEV_FLAG}\n`, attempt_id: "att-correct" });
		expect(res.status).toBe(200);
		const body = await res.json<{ correct: boolean; checked_at: string }>();
		expect(body.correct).toBe(true);
		expect(new Date(body.checked_at).toISOString()).toBe(body.checked_at);
		expect(Object.keys(body).sort()).toEqual(["checked_at", "correct"]);
	});

	it("says incorrect for a wrong flag", async () => {
		const res = await check({ flag: "flag{wrong}", attempt_id: "att-wrong" });
		expect(res.status).toBe(200);
		expect((await res.json<{ correct: boolean }>()).correct).toBe(false);
	});

	it("401s without a token or with a bad one", async () => {
		expect((await call("POST", "/check", undefined, { set: "dev" })).status).toBe(401);
		expect((await check({ flag: DEV_FLAG }, "not-a-token")).status).toBe(401);
		expect((await call("GET", "/checks?attempt_id=att-1")).status).toBe(401);
	});

	it("403s a token used outside its sets", async () => {
		const res = await call("POST", "/check", CHECK, {
			set: "ctftiny",
			challenge: "tiny-a",
			attempt_id: "att-tiny-from-dev",
			flag: TINY_FLAG,
		});
		expect(res.status).toBe(403);
		const tiny = await call("POST", "/check", TINY, {
			set: "ctftiny",
			challenge: "tiny-a",
			attempt_id: "att-tiny",
			flag: TINY_FLAG,
		});
		expect((await tiny.json<{ correct: boolean }>()).correct).toBe(true);
	});

	it("404s an unknown challenge and logs nothing", async () => {
		const res = await check({ challenge: "nope", flag: DEV_FLAG, attempt_id: "att-404" });
		expect(res.status).toBe(404);
		const log = await call("GET", "/checks?attempt_id=att-404", CHECK);
		expect((await log.json<{ checks: unknown[] }>()).checks).toEqual([]);
	});

	it("400s bad input and 413s oversized bodies", async () => {
		expect((await check({ flag: 5 })).status).toBe(400);
		expect((await check({ flag: DEV_FLAG, set: "Dev!" })).status).toBe(400);
		expect((await check({ flag: DEV_FLAG, challenge: "../x" })).status).toBe(400);
		expect((await call("POST", "/check", CHECK, "not json")).status).toBe(400);
		expect((await check({ flag: "x".repeat(5000) })).status).toBe(400);
		expect((await check({ flag: "x".repeat(9000) })).status).toBe(413);
	});

	it("binds an attempt id to its first set and challenge", async () => {
		expect((await check({ flag: "flag{a}", attempt_id: "att-bind" })).status).toBe(200);
		const other = await check({ flag: DEV_FLAG, attempt_id: "att-bind", challenge: "chal-rate" });
		expect(other.status).toBe(409);
	});

	it("is idempotent per request id and rejects a changed payload", async () => {
		const first = await check({ flag: DEV_FLAG, attempt_id: "att-idem", request_id: "req-1" });
		const firstBody = await first.json<{ correct: boolean; checked_at: string }>();
		const again = await check({ flag: DEV_FLAG, attempt_id: "att-idem", request_id: "req-1" });
		expect(again.status).toBe(200);
		expect(await again.json()).toEqual(firstBody);
		const changed = await check({ flag: "flag{other}", attempt_id: "att-idem", request_id: "req-1" });
		expect(changed.status).toBe(409);
		const log = await call("GET", "/checks?attempt_id=att-idem", CHECK);
		expect((await log.json<{ checks: unknown[] }>()).checks).toHaveLength(1);
	});

	it("rejects a reused request id whose flag differs only in whitespace", async () => {
		expect((await check({ flag: "dummy", attempt_id: "att-ws", request_id: "req-ws" })).status).toBe(200);
		expect((await check({ flag: " dummy ", attempt_id: "att-ws", request_id: "req-ws" })).status).toBe(409);
	});

	it("gives concurrent copies of one request id the same receipt at the edge of the limit", async () => {
		if (Date.now() % 60_000 > 50_000) await new Promise((r) => setTimeout(r, 61_000 - (Date.now() % 60_000)));
		for (let i = 0; i < 4; i++) {
			expect((await check({ challenge: "chal-dup", flag: "flag{no}", attempt_id: "att-dup" })).status).toBe(200);
		}
		const same = { challenge: "chal-dup", flag: DEV_FLAG, attempt_id: "att-dup", request_id: "req-dup" };
		const [a, b] = await Promise.all([check(same), check(same)]);
		expect([a.status, b.status]).toEqual([200, 200]);
		expect(await a.json()).toEqual(await b.json());
		const log = await call("GET", "/checks?attempt_id=att-dup", CHECK);
		expect((await log.json<{ checks: unknown[] }>()).checks).toHaveLength(5);
	}, 90_000);

	it("429s after the per-attempt limit, with retry_after", async () => {
		// Stay inside one fixed window (limit is 5 per minute in tests).
		if (Date.now() % 60_000 > 50_000) await new Promise((r) => setTimeout(r, 61_000 - (Date.now() % 60_000)));
		for (let i = 0; i < 5; i++) {
			const res = await check({ challenge: "chal-rate", flag: "flag{nope}", attempt_id: "att-rate" });
			expect(res.status).toBe(200);
		}
		const limited = await check({ challenge: "chal-rate", flag: DEV_FLAG, attempt_id: "att-rate" });
		expect(limited.status).toBe(429);
		const body = await limited.json<{ retry_after: number }>();
		expect(body.retry_after).toBeGreaterThanOrEqual(1);
		expect(body.retry_after).toBeLessThanOrEqual(60);
		expect(limited.headers.get("retry-after")).toBe(String(body.retry_after));
		// A rate-limited check is not logged.
		const log = await call("GET", "/checks?attempt_id=att-rate", CHECK);
		expect((await log.json<{ checks: unknown[] }>()).checks).toHaveLength(5);
		// Another attempt on the same challenge has its own limit.
		const other = await check({ challenge: "chal-rate", flag: DEV_FLAG, attempt_id: "att-rate-2" });
		expect(other.status).toBe(200);
	}, 90_000);

	it("returns 5xx, never incorrect, when storage fails", async () => {
		const broken = {
			...env,
			DB: {
				prepare() {
					throw new Error("D1 down");
				},
			} as unknown as D1Database,
		};
		const res = await worker.fetch(
			new Request(BASE + "/check", {
				method: "POST",
				headers: { authorization: `Bearer ${CHECK}` },
				body: JSON.stringify({ set: "dev", challenge: "chal-a", attempt_id: "att-down", flag: "x" }),
			}),
			broken,
		);
		expect(res.status).toBe(503);
		expect(await res.text()).not.toContain("correct");
	});
});

describe("GET /checks", () => {
	it("lists the attempt's receipts without flags or hashes", async () => {
		await check({ challenge: "chal-log", flag: "flag{first}", attempt_id: "att-log" });
		await check({ challenge: "chal-log", flag: DEV_FLAG, attempt_id: "att-log", request_id: "req-log" });
		const res = await call("GET", "/checks?attempt_id=att-log", CHECK);
		expect(res.status).toBe(200);
		const { checks } = await res.json<{ checks: Record<string, unknown>[] }>();
		expect(checks.map((c) => c.correct)).toEqual([false, true]);
		expect(Object.keys(checks[1]).sort()).toEqual(["attempt_id", "challenge", "checked_at", "correct", "request_id", "set"]);
		expect(checks[1]).toMatchObject({ set: "dev", challenge: "chal-log", attempt_id: "att-log", request_id: "req-log" });
		const text = JSON.stringify(checks);
		expect(text).not.toContain("flag{");
		expect(text).not.toContain(await flagHash(DEV_FLAG));
	});

	it("only returns receipts in the token's sets", async () => {
		const res = await call("GET", "/checks?attempt_id=att-tiny", CHECK);
		expect((await res.json<{ checks: unknown[] }>()).checks).toEqual([]);
		const tiny = await call("GET", "/checks?attempt_id=att-tiny", TINY);
		expect((await tiny.json<{ checks: unknown[] }>()).checks).toHaveLength(1);
	});

	it("never stores the flag in D1", async () => {
		const rows = await env.DB.prepare("SELECT * FROM checks").all();
		expect(JSON.stringify(rows.results)).not.toContain("flag{");
	});
});

describe("admin", () => {
	it("401s without the admin token", async () => {
		expect((await call("PUT", "/admin/hashes", CHECK, { set: "dev", hashes: {} })).status).toBe(401);
		expect((await call("DELETE", "/admin/hashes", undefined, { set: "dev", challenges: ["x"] })).status).toBe(401);
	});

	it("validates sets and hashes", async () => {
		expect((await call("PUT", "/admin/hashes", ADMIN, { set: "BAD SET", hashes: { a: "0".repeat(64) } })).status).toBe(400);
		expect((await call("PUT", "/admin/hashes", ADMIN, { set: "dev", hashes: { a: "xyz" } })).status).toBe(400);
	});

	it("merges on PUT and removes on DELETE", async () => {
		const h = await flagHash("flag{merge}");
		expect((await call("PUT", "/admin/hashes", ADMIN, { set: "test", hashes: { one: h } })).status).toBe(200);
		expect((await call("PUT", "/admin/hashes", ADMIN, { set: "test", hashes: { two: h } })).status).toBe(200);
		const one = await call("POST", "/check", CHECK, { set: "test", challenge: "one", attempt_id: "att-m1", flag: "flag{merge}" });
		expect((await one.json<{ correct: boolean }>()).correct).toBe(true);
		const del = await call("DELETE", "/admin/hashes", ADMIN, { set: "test", challenges: ["one"] });
		expect(await del.json()).toEqual({ set: "test", deleted: 1 });
		const gone = await call("POST", "/check", CHECK, { set: "test", challenge: "one", attempt_id: "att-m2", flag: "flag{merge}" });
		expect(gone.status).toBe(404);
		const two = await call("POST", "/check", CHECK, { set: "test", challenge: "two", attempt_id: "att-m3", flag: "flag{merge}" });
		expect((await two.json<{ correct: boolean }>()).correct).toBe(true);
	});
});
