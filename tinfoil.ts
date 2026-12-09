// pi only aliases a few pi-ai specifiers for extensions. "/compat" is one,
// and is a superset of the root entry; deeper paths do not resolve.
import {
	createProvider,
	envApiKeyAuth,
	lazyStream,
	type Model,
	openAICompletionsApi,
	type ProviderStreams,
} from "@earendil-works/pi-ai/compat";
import { type ExtensionAPI, getAgentDir } from "@earendil-works/pi-coding-agent";
import { Box, Text } from "@earendil-works/pi-tui";
import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
// Resolves from this package's node_modules: pi loads extensions with jiti,
// which uses normal Node resolution for anything it does not alias.
import { RouterHTTPClient } from "tinfoil";

/** The report of the verification the client relies on; the SDK exposes it only through `currentVerification()`. */
type Verification = NonNullable<ReturnType<RouterHTTPClient["currentVerification"]>>;

/**
 * Tinfoil provider for the pi coding agent.
 *
 * Attestation happens in-process via the `tinfoil` SDK: it verifies the
 * enclave's attestation document against the Sigstore-signed release, and pins
 * every connection to the attested TLS key so only the verified enclave can
 * read a request. Not a full external verifier; for that use
 * github.com/tinfoilsh/tinfoil-cli.
 *
 * See README.md for setup.
 */

const PROVIDER_ID = "tinfoil";
const ENTRY_TYPE = "tinfoil-report";
const HELP_URL = "https://tinfoil.sh/coding-agents";

const DISCOVER_TIMEOUT_MS = 8000;

/**
 * Every model's base URL. Only the guard's fetch sends it to the verified
 * enclave, so a pi that ignores that fetch (pi-ai before 0.83 did) cannot
 * reach a real host: `.invalid` is reserved by RFC 2606 and never resolves.
 */
const PLACEHOLDER_BASE_URL = "https://tinfoil.invalid/v1";
const PLACEHOLDER_ORIGIN = new URL(PLACEHOLDER_BASE_URL).origin;

// =============================================================================
// Verification state
// =============================================================================

/**
 * The verdict. "verifying" lasts from load until the first attempt settles;
 * requests wait for it. "failed" blocks every request (see the guard).
 *
 * No "stale" state and no refresh TTL: a client only exists once verified, and
 * its `fetch` verifies again on its own when the verification expires or the
 * enclave rotates keys. A client is closed only once a newly verified one
 * replaces it. Renderers read `client.currentVerification()` on every call, so a
 * recovered rotation still shows up.
 */
type VerifyState =
	| { kind: "verifying" }
	| { kind: "verified"; client: RouterHTTPClient }
	| { kind: "failed"; reason: string };

type Settled = Exclude<VerifyState, { kind: "verifying" }>;

// =============================================================================
// Model discovery
// =============================================================================

interface TinfoilApiModel {
	id?: string;
	name?: string;
	type?: string;
	endpoints?: string[];
	context_window?: number;
	max_tokens?: number;
	reasoning?: boolean;
	multimodal?: boolean;
	tool_calling?: boolean;
	pricing?: {
		inputTokenPricePer1M?: number;
		outputTokenPricePer1M?: number;
		cachedInputTokenPricePer1M?: number;
		requestPrice?: number;
	};
}

/** /v1/models reports no output-token limit; derive a conservative one. */
function deriveMaxTokens(contextWindow: number): number {
	return Math.min(32768, Math.max(4096, Math.floor(contextWindow / 8)));
}

function toModel(raw: TinfoilApiModel): Model<"openai-completions"> {
	const contextWindow = raw.context_window ?? 128000;
	return {
		id: raw.id as string,
		name: raw.name ?? (raw.id as string),
		api: "openai-completions",
		provider: PROVIDER_ID,
		baseUrl: PLACEHOLDER_BASE_URL,
		reasoning: raw.reasoning === true,
		input: raw.multimodal ? ["text", "image"] : ["text"],
		cost: {
			input: raw.pricing?.inputTokenPricePer1M ?? 0,
			output: raw.pricing?.outputTokenPricePer1M ?? 0,
			cacheRead: raw.pricing?.cachedInputTokenPricePer1M ?? 0,
			cacheWrite: 0,
		},
		contextWindow,
		maxTokens: raw.max_tokens ?? deriveMaxTokens(contextWindow),
		// Tinfoil's open-weight backends reject the OpenAI-only `developer` role.
		compat: { supportsDeveloperRole: false },
	};
}

/** A coding agent needs chat plus tool calling; anything else fails in the picker. */
function isUsable(raw: TinfoilApiModel): boolean {
	if (!raw.id) return false;
	if (raw.type && raw.type !== "chat") return false;
	if (raw.endpoints && !raw.endpoints.includes("/v1/chat/completions")) return false;
	if (raw.tool_calling === false) return false;
	return true;
}

/**
 * The startup catalog until a verified session has cached the live one, and
 * what stays in use if discovery then fails. Inevitably stale, but safe: the
 * guard still blocks all requests while unverified. Snapshot of https://inference.tinfoil.sh/v1/models,
 * 2026-12; keep current when shipping releases.
 */
const FALLBACK_CATALOG: TinfoilApiModel[] = [
	{
		id: "kimi-k3-1-pro",
		name: "Kimi K3.1 Pro",
		type: "chat",
		context_window: 1048576,
		reasoning: true,
		multimodal: true,
		tool_calling: true,
		pricing: { inputTokenPricePer1M: 4, outputTokenPricePer1M: 20, cachedInputTokenPricePer1M: 0.4 },
	},
	{
		id: "deepseek-v4-1-flash",
		name: "DeepSeek V4.1 Flash",
		type: "chat",
		context_window: 1048576,
		reasoning: true,
		multimodal: true,
		tool_calling: true,
		pricing: { inputTokenPricePer1M: 0.6, outputTokenPricePer1M: 1.45, cachedInputTokenPricePer1M: 0.01 },
	},
	{
		id: "glm-5-3",
		name: "GLM-5.3",
		type: "chat",
		context_window: 1048576,
		reasoning: true,
		tool_calling: true,
		pricing: { inputTokenPricePer1M: 1.8, outputTokenPricePer1M: 5.75, cachedInputTokenPricePer1M: 0.45 },
	},
	{
		id: "inkling-2-small",
		name: "Inkling 2 Small",
		type: "chat",
		context_window: 524288,
		reasoning: true,
		multimodal: true,
		tool_calling: true,
		pricing: { inputTokenPricePer1M: 0.3, outputTokenPricePer1M: 1, cachedInputTokenPricePer1M: 0.03 },
	},
	{
		id: "gpt-oss-120b",
		name: "GPT-OSS 120B",
		type: "chat",
		context_window: 131072,
		reasoning: true,
		tool_calling: true,
		pricing: { inputTokenPricePer1M: 0.15, outputTokenPricePer1M: 0.6 },
	},
	{
		id: "llama3-3-70b",
		name: "Llama 3.3 70B",
		type: "chat",
		context_window: 131072,
		tool_calling: true,
		pricing: { inputTokenPricePer1M: 1.75, outputTokenPricePer1M: 2.75 },
	},
	{
		id: "gemma4-31b",
		name: "Gemma 4 31B",
		type: "chat",
		context_window: 262144,
		reasoning: true,
		multimodal: true,
		tool_calling: true,
		pricing: { inputTokenPricePer1M: 0.4, outputTokenPricePer1M: 1 },
	},
];

interface Discovery {
	models: Model<"openai-completions">[];
	skipped: string[];
	usedFallback: boolean;
	error?: string;
	/** The usable entries, for the catalog cache. Only set by live discovery. */
	raw?: TinfoilApiModel[];
}

/**
 * The last catalog the verified enclave served, so pi can offer the right
 * models before this session's verification finishes. Metadata only: every
 * model still gets the placeholder base URL, and the guard still blocks
 * requests until verified, so a tampered file can change the picker's names,
 * limits and prices, but not where a request goes.
 */
const catalogCachePath = () => join(getAgentDir(), "tinfoil-models.json");

const optional = <T>(value: unknown, type: string): T | undefined => (typeof value === type ? (value as T) : undefined);

/** Keep only known fields of the expected types. */
function sanitize(entry: unknown): TinfoilApiModel | undefined {
	if (!entry || typeof entry !== "object") return undefined;
	const raw = entry as Record<string, unknown>;
	const id = optional<string>(raw.id, "string");
	if (!id) return undefined;
	const number = (value: unknown) => (Number.isFinite(value) && (value as number) >= 0 ? (value as number) : undefined);
	const pricing = raw.pricing && typeof raw.pricing === "object" ? (raw.pricing as Record<string, unknown>) : {};
	return {
		id,
		name: optional<string>(raw.name, "string"),
		type: optional<string>(raw.type, "string"),
		endpoints: Array.isArray(raw.endpoints) ? raw.endpoints.filter((e): e is string => typeof e === "string") : undefined,
		context_window: number(raw.context_window),
		max_tokens: number(raw.max_tokens),
		reasoning: optional<boolean>(raw.reasoning, "boolean"),
		multimodal: optional<boolean>(raw.multimodal, "boolean"),
		tool_calling: optional<boolean>(raw.tool_calling, "boolean"),
		pricing: {
			inputTokenPricePer1M: number(pricing.inputTokenPricePer1M),
			outputTokenPricePer1M: number(pricing.outputTokenPricePer1M),
			cachedInputTokenPricePer1M: number(pricing.cachedInputTokenPricePer1M),
		},
	};
}

/** The cached catalog, or the built-in one when there is no usable cache. Never touches the network. */
async function startupCatalog(): Promise<Discovery> {
	try {
		const parsed: unknown = JSON.parse(await readFile(catalogCachePath(), "utf8"));
		const entries = (Array.isArray(parsed) ? parsed : []).map(sanitize).filter((e) => e !== undefined).filter(isUsable);
		if (entries.length) return { models: entries.map(toModel), skipped: [], usedFallback: false };
	} catch {
		// Missing or unreadable: the first run, or a cache we cannot trust to parse.
	}
	return { models: FALLBACK_CATALOG.map(toModel), skipped: [], usedFallback: true };
}

/** Best effort: a write that fails only costs the next startup the live catalog. */
async function saveCatalog(raw: TinfoilApiModel[]): Promise<void> {
	const path = catalogCachePath();
	// Unique per write: two pi processes, or a reload, may write at once.
	const temporary = `${path}.${randomUUID()}.tmp`;
	try {
		await mkdir(getAgentDir(), { recursive: true });
		await writeFile(temporary, `${JSON.stringify(raw, null, "\t")}\n`, { mode: 0o600 });
		await rename(temporary, path);
	} catch {
		// Read-only home, full disk: startup falls back to the built-in catalog.
		await rm(temporary, { force: true }).catch(() => {});
	}
}

/**
 * Discover models through the verified client; the response is OpenAI-shaped.
 * The client's `fetch` refuses any origin but the verified enclave.
 */
async function discoverModels(client: RouterHTTPClient): Promise<Discovery> {
	try {
		const response = await client.fetch(new URL("v1/models", client.baseURL), {
			signal: AbortSignal.timeout(DISCOVER_TIMEOUT_MS),
		});
		if (!response.ok) throw new Error(`HTTP ${response.status} from /v1/models`);
		const body = (await response.json()) as { data?: TinfoilApiModel[] };
		const raw = body.data ?? [];
		const usable = raw.map(sanitize).filter((entry) => entry !== undefined).filter(isUsable);
		return {
			models: usable.map(toModel),
			skipped: raw.filter((entry) => !isUsable(entry)).map((entry) => entry.id ?? "(unnamed)"),
			usedFallback: false,
			raw: usable,
		};
	} catch (error) {
		return {
			models: FALLBACK_CATALOG.map(toModel),
			skipped: [],
			usedFallback: true,
			error: errorMessage(error),
		};
	}
}

// =============================================================================
// Rendering
// =============================================================================

// Plain markers, not emoji: padlock glyphs differ in width across fonts, so
// the footer would jitter when the state flips.
const MARK_OK = "[\u2713]";
const MARK_BAD = "[!]";
const MARK_WAIT = "[\u2026]";

const shortHash = (value?: string) => (value ? value.replace(/^sha256:/, "").slice(0, 12) : "unknown");

function isTrusted(state: VerifyState): boolean {
	return state.kind === "verified";
}

function mark(state: VerifyState): string {
	if (state.kind === "verifying") return MARK_WAIT;
	return isTrusted(state) ? MARK_OK : MARK_BAD;
}

function errorMessage(error: unknown): string {
	const message = error instanceof Error ? error.message : String(error);
	// The SDK retries verification once and appends the first attempt's error;
	// drop it when both attempts failed the same way.
	const attempts = /^(.*) \(first attempt: (.*)\)$/s.exec(message);
	return attempts && attempts[1] === attempts[2] ? attempts[1] : message;
}

/** Stop waiting when the user cancels; the request is never sent. */
function abortable<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
	if (!signal) return promise;
	return new Promise((resolve, reject) => {
		const onAbort = () => reject(new Error("Tinfoil: request cancelled while verifying the enclave."));
		if (signal.aborted) return onAbort();
		signal.addEventListener("abort", onAbort, { once: true });
		promise.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
	});
}

/** End a reason with a period, so the hint that follows it starts a new sentence. */
function sentence(reason: string): string {
	return /[.!?]$/.test(reason) ? reason : `${reason}.`;
}

/** Verdict and detail as separate parts so callers can color the marker on its own. */
function summaryParts(state: VerifyState, verification?: Verification): { verdict: string; detail: string } {
	if (state.kind === "verifying") return { verdict: "Tinfoil verifying", detail: "" };
	if (state.kind !== "verified") return { verdict: "Tinfoil unverified", detail: "" };
	return { verdict: "Tinfoil verified", detail: shortHash(verification?.verifiedFacts?.codeDigest) };
}

/** Plain one-line summary, marker included. */
function summary(state: VerifyState, verification?: Verification): string {
	const { verdict, detail } = summaryParts(state, verification);
	return [verdict, mark(state), detail].filter(Boolean).join(" ");
}

/** Payload of a `/tinfoil` transcript entry. */
interface TinfoilReport {
	trusted: boolean;
	summary: string;
	lines: string[];
}

/** A measurement as the verified facts' JSON form gives it: the platform, then registers as hex. */
type Measurement = ReturnType<NonNullable<Verification["verifiedFacts"]>["toJSON"]>["enclave_measurement"];

/** A measurement's set registers, one per line, labeled as the verifier names them. */
function measurementLines(label: string, measurement: Measurement): string[] {
	const { platform, ...registers } = measurement;
	return [
		`  ${label.padEnd(17)}${platform}`,
		...Object.entries(registers)
			.filter((pair): pair is [string, string] => Boolean(pair[1]))
			.map(([name, value]) => `    ${name.padEnd(15)}${value}`),
	];
}

function reportLines(
	state: VerifyState,
	verification: Verification | undefined,
	models: number,
): string[] {
	const verified = verification?.verifiedFacts;
	if (state.kind !== "verified" || !verification || !verified) {
		// No base URL: nothing was verified, so there is no enclave URL to show.
		return [
			`Reason:    ${state.kind === "failed" ? state.reason : "no verification"}`,
			"",
			`Run /tinfoil to retry verification. See ${HELP_URL}`,
		];
	}

	// The JSON form renders registers as hex and drops facts that were not established.
	const facts = verified.toJSON();
	const { metadata } = verification;
	return [
		"Connection",
		`  Base URL:        ${state.client.baseURL}v1`,
		`  Enclave host:    ${state.client.enclave || "unknown"}`,
		`  Config repo:     ${facts.config_repo || "unknown"}`,
		`  Models:          ${models}`,
		"",
		"Release",
		`  Tag:             ${facts.code_tag || "unknown"}`,
		`  Digest:          ${facts.code_digest || "unknown"}`,
		...(facts.runtime ? [`  Runtime:         ${facts.runtime.repo}@${facts.runtime.tag} (${shortHash(facts.runtime.digest)})`] : []),
		...(facts.config ? [`  Config:          ${facts.config.name || "unnamed"} (${shortHash(facts.config.digest)})`] : []),
		"",
		"Attested keys",
		`  TLS fingerprint: ${verified.tlsPublicKeyFP ?? "unknown"}`,
		`  HPKE public key: ${verified.hpkePublicKey ?? "unknown"}`,
		"",
		"Measurements",
		...(facts.code_measurement ? measurementLines("Code:", facts.code_measurement) : []),
		...measurementLines("Enclave:", facts.enclave_measurement),
		"",
		"Verifier",
		`  Verifier:        ${metadata.verifier.name} ${metadata.verifier.version}`,
		`  Verified at:     ${metadata.verifiedAt.toISOString()}`,
		`  Fresh until:     ${facts.freshness_expires_at ?? "no expiry"}`,
	];
}

// =============================================================================
// Extension
// =============================================================================

export default async function (pi: ExtensionAPI) {
	// Fail closed on the request, not on load: pi starts without waiting for
	// the network. Verification starts with the session (or the first request,
	// if that comes first) and runs while the user types; every request waits
	// for its verdict. The guard turns a failure into a hard request block;
	// /tinfoil retries it. Loading also runs for `pi --list-models`, which
	// starts no session and so never verifies.
	//
	// Default config only: discovers the router and verifies its attestation
	// document against the Sigstore-signed release before the client exists.
	// A retry first re-verifies the router we have, and falls back to fresh
	// discovery, which may pick a different router.
	let client: RouterHTTPClient | undefined;
	const attempt = async (): Promise<Settled> => {
		const previous = client;
		if (previous) {
			try {
				await previous.reverify();
				return { kind: "verified", client: previous };
			} catch {
				// Discover again, keeping the old client open in case that fails:
				// a reply may still be streaming over it, and the "failed" state
				// already blocks new requests. Replacing it does close it, ending
				// such a reply, but then its router has just failed to verify.
			}
		}
		try {
			client = await RouterHTTPClient.create();
			void previous?.close();
			return { kind: "verified", client };
		} catch (error) {
			return { kind: "failed", reason: errorMessage(error) };
		}
	};

	// One attempt at a time: /tinfoil can run again while an attempt is in
	// flight, and two attempts would race to replace `client`.
	let state: VerifyState = { kind: "verifying" };
	let pending: Promise<Settled> | undefined;
	const verify = (): Promise<Settled> =>
		(pending ??= attempt()
			.then((next) => (state = next))
			.finally(() => {
				pending = undefined;
			}));

	/** The verdict requests go by: the first attempt's, once it settles. Starts it if no session has. */
	const verdict = (): Promise<Settled> => (state.kind === "verifying" ? verify() : Promise.resolve(state));

	/**
	 * The client's fetch, with the placeholder origin swapped for the verified
	 * enclave's. Only the scheme and host change, so nothing in the path can
	 * move the request elsewhere; the placeholder's `/v1` path is kept, and
	 * `baseURL` is the router's root. Any other origin is passed on as is, and
	 * the SDK refuses it.
	 */
	const enclaveFetch =
		(verified: RouterHTTPClient): typeof fetch =>
		(input, init) => {
			const swap = (raw: string): string => {
				const url = new URL(raw);
				if (url.origin !== PLACEHOLDER_ORIGIN) return raw;
				const enclave = new URL(verified.baseURL);
				url.protocol = enclave.protocol;
				url.host = enclave.host;
				return url.toString();
			};
			if (input instanceof Request) {
				const swapped = swap(input.url);
				return verified.fetch(swapped === input.url ? input : new Request(swapped, input), init);
			}
			return verified.fetch(swap(String(input)), init);
		};

	/**
	 * Wrap pi's OpenAI-completions adapter so every request rides the verified,
	 * attested channel.
	 *
	 * 1. Fail closed: wait for the verdict, and unless it is "verified", throw
	 *    before any byte (key, system prompt, tools, user prompt) leaves the
	 *    machine. Notifications only exist in interactive mode, so the request
	 *    path is the only place that covers print/JSON runs too.
	 * 2. Inject the verified client's `fetch`: pi-ai 0.83 and later pass
	 *    `options.fetch` to the OpenAI client, so this one hook covers every
	 *    request (older pi-ai ignores it and fails on the placeholder). It sends the
	 *    models' placeholder URL to the enclave the client verified, so a model
	 *    registered before a /tinfoil re-verify still reaches the right one. The
	 *    SDK pins each connection to the attested key, refuses origins other
	 *    than the verified enclave, and re-verifies on its own when the server
	 *    rotates keys.
	 */
	const guard = (streams: ProviderStreams): ProviderStreams => {
		const requireVerified = async (signal?: AbortSignal) => {
			const current = await abortable(verdict(), signal);
			if (current.kind !== "verified") {
				throw new Error(
					`Tinfoil: refusing to send this request. Enclave verification failed: ${sentence(current.reason)} ` +
						`Run /tinfoil to retry, or see ${HELP_URL}`,
				);
			}
			return enclaveFetch(current.client);
		};
		return {
			stream: (model, context, options) =>
				lazyStream(model, async () => {
					const fetch = await requireVerified(options?.signal);
					return streams.stream(model, context, { ...options, fetch });
				}),
			streamSimple: (model, context, options) =>
				lazyStream(model, async () => {
					const fetch = await requireVerified(options?.signal);
					return streams.streamSimple(model, context, { ...options, fetch });
				}),
		};
	};

	// The background verification reports to the latest context pi handed us.
	// A session switch makes it stale and replaces this whole instance.
	let ui: StatusContext | undefined;
	let closed = false;

	// Start with the last verified catalog, or the built-in one; live
	// discovery replaces it once verified. Until then the picker is usable and
	// the guard holds requests.
	let discovery: Discovery = await startupCatalog();

	const api = guard(openAICompletionsApi());
	let registered: string | undefined;
	/** Registering again after load replaces the provider's models at once. */
	const register = () => {
		const key = JSON.stringify(discovery.models);
		if (key === registered) return;
		pi.registerProvider(
			createProvider({
				id: PROVIDER_ID,
				name: "Tinfoil",
				baseUrl: PLACEHOLDER_BASE_URL,
				auth: { apiKey: envApiKeyAuth("Tinfoil API key", ["TINFOIL_API_KEY"]) },
				// A static list, replaced by discovery. `fetchModels` would be
				// dead code: `pi update --models` runs without extensions loaded.
				models: discovery.models,
				api,
			}),
		);
		registered = key;
	};
	register();

	/**
	 * Discovery runs only over a verified channel. When unverified, or when
	 * discovery fails, keep the catalog we have rather than the built-in one.
	 * One at a time, so an older result never lands last.
	 */
	let discovering = Promise.resolve();
	const rediscover = (verified: Settled): Promise<void> =>
		(discovering = discovering
			.catch(() => {})
			.then(async () => {
				if (verified.kind !== "verified") return;
				const live = await discoverModels(verified.client);
				discovery = live.raw ? live : { ...discovery, error: live.error };
				if (live.raw) await saveCatalog(live.raw);
				if (!closed) register();
			}));

	/** Both session_start and command contexts expose these members. */
	type StatusContext = {
		model?: { provider?: string };
		ui: {
			setStatus(key: string, text: string | undefined): void;
			notify(message: string, type?: "info" | "warning" | "error"): void;
			theme?: { fg(token: string, text: string): string };
		};
	};

	const usesTinfoil = (ctx: StatusContext) => ctx.model?.provider === PROVIDER_ID;

	// Fresh from the SDK at render time, so a rotation it recovered from on
	// its own still shows up. The SDK drops its report once the verification
	// expires, until the next request verifies again; show the last one meanwhile.
	const lastReports = new WeakMap<RouterHTTPClient, Verification>();
	const verificationOf = (): Verification | undefined => {
		if (state.kind !== "verified") return undefined;
		const report = state.client.currentVerification();
		if (report) lastReports.set(state.client, report);
		return report ?? lastReports.get(state.client);
	};

	// The footer belongs to the active model; a Tinfoil status next to another
	// provider's model would claim a guarantee that does not apply.
	const showStatus = (ctx: StatusContext, active = usesTinfoil(ctx)) => {
		if (!active) {
			ctx.ui.setStatus(PROVIDER_ID, undefined);
			return;
		}
		const theme = ctx.ui.theme;
		if (!theme) {
			ctx.ui.setStatus(PROVIDER_ID, summary(state, verificationOf()));
			return;
		}
		const { verdict, detail } = summaryParts(state, verificationOf());
		const token = state.kind === "verifying" ? "warning" : isTrusted(state) ? "success" : "error";
		const parts = [
			theme.fg("dim", verdict),
			theme.fg(token, mark(state)),
			detail ? theme.fg("dim", detail) : "",
		];
		ctx.ui.setStatus(PROVIDER_ID, parts.filter(Boolean).join(" "));
	};

	/** The warning that the current state deserves, or undefined when all is well. */
	const warning = (): { message: string; level: "warning" | "error" } | undefined => {
		if (state.kind === "failed") {
			return {
				message:
					`Tinfoil: enclave verification failed: ${sentence(state.reason)} ` +
					`Requests are blocked. Run /tinfoil for the full report. See ${HELP_URL}`,
				level: "error",
			};
		}
		return undefined;
	};

	// A transcript entry rather than a notification: it renders in muted theme
	// colors and stays out of the LLM context.
	pi.registerEntryRenderer<TinfoilReport>(ENTRY_TYPE, (entry, { expanded }, theme) => {
		const data = entry.data;
		const box = new Box(1, 0);
		if (!data) {
			box.addChild(new Text(theme.fg("dim", `${MARK_BAD} Tinfoil: no report`), 0, 0));
			return box;
		}

		const token = data.trusted ? "success" : "error";
		box.addChild(new Text(theme.fg(token, data.summary), 0, 0));
		for (const line of expanded ? data.lines : []) {
			box.addChild(new Text(theme.fg("dim", line), 0, 0));
		}
		if (!expanded) box.addChild(new Text(theme.fg("dim", "  Expand for the full verification report."), 0, 0));
		return box;
	});

	pi.registerCommand(PROVIDER_ID, {
		description: "Verify the Tinfoil enclave again and show the report",
		handler: async (_args, ctx) => {
			// Verifies again even if the cached verification is still valid. Also
			// the recovery path for a startup failure.
			ui = ctx;
			// A fresh verification may resolve a different enclave or catalog.
			await rediscover(await verify());

			showStatus(ctx);
			pi.appendEntry<TinfoilReport>(ENTRY_TYPE, {
				trusted: isTrusted(state),
				summary: summary(state, verificationOf()),
				lines: reportLines(state, verificationOf(), discovery.models.length),
			});
		},
	});

	// Warn at model selection: that is when the guarantee starts to matter.
	pi.on("model_select", async (event, ctx) => {
		ui = ctx;
		if (event.model?.provider !== PROVIDER_ID) {
			ctx.ui.setStatus(PROVIDER_ID, undefined);
			return;
		}
		showStatus(ctx, true);
		const problem = warning();
		if (problem) ctx.ui.notify(problem.message, problem.level);
	});

	/** Report the startup verdict once it settles. */
	const announce = (ctx: StatusContext) => {
		showStatus(ctx);

		// One message per session; a stack of warnings trains users to ignore them.
		const problem = warning();

		// Stay quiet for users of other providers. Exception: a provider with no
		// models can never be selected, so silence would hide the cause forever.
		if (!usesTinfoil(ctx) && discovery.models.length > 0) return;

		if (problem) {
			ctx.ui.notify(problem.message, problem.level);
		} else if (discovery.error) {
			const catalog = discovery.usedFallback ? "the built-in fallback catalog" : "the last session's catalog";
			ctx.ui.notify(`Tinfoil: model discovery failed (${discovery.error}), so ${catalog} is in use.`, "warning");
		} else if (!discovery.models.length) {
			ctx.ui.notify("Tinfoil: the enclave served no usable chat models.", "warning");
		}
	};

	// Not awaited, so the session starts without waiting on the network.
	let startup: Promise<void> | undefined;
	pi.on("session_start", async (_event, ctx) => {
		ui = ctx;
		showStatus(ctx);
		startup ??= verdict()
			.then(rediscover)
			.catch(() => {
				// Registration failed; the catalog we have stays, and the guard still holds requests.
			})
			.then(() => {
				if (!closed && ui) announce(ui);
			})
			.catch(() => {});
	});

	pi.on("session_shutdown", async () => {
		closed = true;
	});
}
