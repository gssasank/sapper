import path from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";
import { ADMIN, CHECK, TINY } from "./test/test-tokens.ts";


async function sha256Hex(text: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
	return Buffer.from(digest).toString("hex");
}

export default defineConfig({
	plugins: [
		cloudflareTest(async () => ({
			wrangler: { configPath: "./wrangler.jsonc" },
			miniflare: {
				bindings: {
					TEST_MIGRATIONS: await readD1Migrations(path.join(import.meta.dirname, "migrations")),
					RATE_LIMIT_PER_MINUTE: "5",
					CHECK_TOKENS: JSON.stringify({
						[await sha256Hex(CHECK)]: ["dev", "test"],
						[await sha256Hex(TINY)]: ["ctftiny"],
					}),
					ADMIN_TOKEN_SHA256: await sha256Hex(ADMIN),
				},
			},
		})),
	],
	test: {
		setupFiles: ["./test/apply-migrations.ts"],
	},
});
