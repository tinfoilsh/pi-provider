import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { subscriptionAuth } from "./subscription.ts";

test("Pi exchanges its loopback grant with PKCE and uses only the renewed access token for requests", async (t) => {
	const local = globalThis.fetch;
	const forms = [];
	t.mock.method(globalThis, "fetch", async (endpoint, init) => {
		assert.equal(String(endpoint), "https://api.tinfoil.sh/oauth/token");
		forms.push(new URLSearchParams(init.body));
		return Response.json({
			access_token: `access-${forms.length}`, refresh_token: `refresh-${forms.length}`,
			token_type: "Bearer", expires_in: 900,
		});
	});
	const controller = new AbortController();
	t.after(() => controller.abort());
	const { signal } = controller;
	const { promise, resolve } = Promise.withResolvers();
	const login = subscriptionAuth.login({ signal, notify: resolve });
	const event = await promise;
	assert.equal(event.type, "auth_url");
	const url = new URL(event.url);
	const redirect = new URL(url.searchParams.get("redirect_uri"));
	assert.equal(redirect.hostname, "127.0.0.1");
	assert.equal((await local(`${redirect}?state=wrong&code=bad`)).status, 400);
	assert.equal(forms.length, 0);
	await local(`${redirect}?state=${url.searchParams.get("state")}&code=grant`);
	const grant = await login;
	assert.equal(grant.type, "oauth");
	assert.equal(forms[0].get("client_id"), "oauthc_tinfoil_pi");
	assert.equal(forms[0].get("redirect_uri"), redirect.href);
	assert.equal(forms[0].get("code"), "grant");
	assert.equal(createHash("sha256").update(forms[0].get("code_verifier")).digest("base64url"), url.searchParams.get("code_challenge"));
	const beforeRefresh = Date.now();
	const next = await subscriptionAuth.refresh(grant, signal);
	const afterRefresh = Date.now();
	assert.equal(forms[1].get("refresh_token"), "refresh-1");
	assert.equal(next.refresh, "refresh-2");
	assert.ok(next.expires >= beforeRefresh + 840_000 && next.expires <= afterRefresh + 840_000);
	assert.deepEqual(await subscriptionAuth.toAuth(next), { apiKey: "access-2" });
	const canceled = new AbortController();
	const firstCall = subscriptionAuth.refresh(next, canceled.signal);
	const secondCall = subscriptionAuth.refresh(next, signal);
	canceled.abort(new Error("caller canceled"));
	await assert.rejects(firstCall, /caller canceled/);
	assert.equal((await secondCall).refresh, "refresh-3");
	assert.equal(forms.length, 3);
});

test("Pi uses the approved credit key without exchanging it for a refresh token", async (t) => {
	const local = globalThis.fetch;
	const exchange = t.mock.method(globalThis, "fetch", async (_, init) => {
		assert.equal(new URLSearchParams(init.body).get("billing"), "choose");
		return Response.json({ token_type: "Bearer", billing: "api_credits", access_token: "tk_test_credits", expires_in: 3600 });
	});
	const { promise, resolve } = Promise.withResolvers();
	const login = subscriptionAuth.login({ signal: new AbortController().signal, notify: resolve });
	const url = new URL((await promise).url);
	assert.equal(url.searchParams.get("billing"), "choose");
	await local(`${url.searchParams.get("redirect_uri")}?state=${url.searchParams.get("state")}&code=grant`);
	const grant = await login;
	assert.deepEqual(await subscriptionAuth.toAuth(grant), { apiKey: "tk_test_credits" });
	assert.ok(grant.expires > Date.now() && grant.expires <= Date.now() + 3600000);
	assert.deepEqual(await subscriptionAuth.refresh(grant), grant);
	assert.equal(exchange.mock.callCount(), 1);
	await assert.rejects(subscriptionAuth.refresh({ ...grant, expires: 0 }), /API key expired/);
	assert.equal(exchange.mock.callCount(), 1);
});

test("canceling Pi login closes the callback listener", async () => {
	const controller = new AbortController();
	let redirect;
	await assert.rejects(subscriptionAuth.login({
		signal: controller.signal,
		notify({ url }) {
			redirect = new URL(url).searchParams.get("redirect_uri");
			controller.abort();
		},
	}), /canceled/);
	assert.ok(redirect);
	await assert.rejects(fetch(redirect));
});

test("Pi renews without an abort signal and asks for a new sign-in when Tinfoil rejects the renewal", async (t) => {
	const grant = { type: "oauth", access: "access-1", refresh: "refresh-1", expires: Date.now() };
	t.mock.method(globalThis, "fetch", async () => Response.json({
		access_token: "access-2", refresh_token: "refresh-2", token_type: "Bearer", expires_in: 900,
	}));
	assert.equal((await subscriptionAuth.refresh(grant)).refresh, "refresh-2");
	t.mock.method(globalThis, "fetch", async () => Response.json({ error: "invalid_grant" }, { status: 400 }));
	await assert.rejects(subscriptionAuth.refresh(grant), /^Error: Tinfoil sign-in ended \(invalid_grant\)\. Run \/login tinfoil again\.$/);
});

test("Pi includes the reset time on 429 allowance errors from resets_at or Retry-After", async (t) => {
	const grant = { type: "oauth", access: "access-1", refresh: "refresh-1", expires: 0 };
	t.mock.method(Date, "now", () => Date.parse("2026-12-25T15:30:00Z"));

	t.mock.method(globalThis, "fetch", async () => Response.json(
		{ error: "temporarily_unavailable", resets_at: "2026-12-25T17:45:00Z" },
		{ status: 429, headers: { "Retry-After": "60" } },
	));
	await assert.rejects(
		subscriptionAuth.refresh(grant),
		/^Error: Tinfoil subscription usage limit reached\. Resets in 2h 15m \(2026-12-25 17:45 UTC\)\. Check your allowance in Billing\.$/,
	);

	t.mock.method(globalThis, "fetch", async () => new Response("rate limited", {
		status: 429,
		headers: { "Retry-After": "1800" },
	}));
	await assert.rejects(
		subscriptionAuth.refresh(grant),
		/^Error: Tinfoil subscription usage limit reached\. Resets in 30m \(2026-12-25 16:00 UTC\)\. Check your allowance in Billing\.$/,
	);

	t.mock.method(globalThis, "fetch", async () => new Response("rate limited", {
		status: 429,
		headers: { "Retry-After": "37" },
	}));
	await assert.rejects(
		subscriptionAuth.refresh(grant),
		/^Error: Tinfoil subscription usage limit reached\. Resets in 37s \(2026-12-25 15:30:37 UTC\)\. Check your allowance in Billing\.$/,
	);

	t.mock.method(globalThis, "fetch", async () => new Response("", { status: 429 }));
	await assert.rejects(
		subscriptionAuth.refresh(grant),
		/^Error: Tinfoil subscription usage limit reached\. Check your allowance in Billing\.$/,
	);
});
