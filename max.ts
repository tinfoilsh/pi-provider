import type { OAuthAuth, OAuthCredential } from "@earendil-works/pi-ai/compat";
import { once } from "node:events";
import { createServer } from "node:http";
import * as oauth from "oauth4webapi";

const CLIENT = { client_id: "oauthc_tinfoil_pi" };
const SERVER = {
	issuer: "https://api.tinfoil.sh",
	authorization_endpoint: "https://dash.tinfoil.sh/oauth/authorize",
	token_endpoint: "https://api.tinfoil.sh/oauth/token",
};
const HOST = "127.0.0.1";
const CALLBACK = "/oauth/callback";
const LOGIN_TIMEOUT_MS = 5 * 60_000;
const TOKEN_TIMEOUT_MS = 15_000;
const MS_PER_SECOND = 1000;
const HTTP_TOO_MANY_REQUESTS = 429;
const SECONDS_PER_MINUTE = 60;
const MINUTES_PER_HOUR = 60;
const MINUTES_PER_DAY = 24 * MINUTES_PER_HOUR;
const ISO_UTC_MINUTES_LENGTH = 16;
const ISO_UTC_SECONDS_LENGTH = 19;

function credential(tokens: oauth.TokenEndpointResponse): OAuthCredential {
	if (!tokens.refresh_token || !tokens.expires_in || tokens.token_type !== "bearer") {
		throw new Error("Tinfoil returned incomplete credentials. Run /login tinfoil again.");
	}
	return {
		type: "oauth",
		access: tokens.access_token,
		refresh: tokens.refresh_token,
		expires: Date.now() + tokens.expires_in * MS_PER_SECOND,
	};
}

function formatDuration(remainingMs: number): string {
	const totalSeconds = Math.max(1, Math.ceil(remainingMs / MS_PER_SECOND));
	if (totalSeconds < SECONDS_PER_MINUTE) return `${totalSeconds}s`;
	const totalMinutes = Math.ceil(totalSeconds / SECONDS_PER_MINUTE);
	const days = Math.floor(totalMinutes / MINUTES_PER_DAY);
	const hours = Math.floor((totalMinutes % MINUTES_PER_DAY) / MINUTES_PER_HOUR);
	const minutes = totalMinutes % MINUTES_PER_HOUR;
	if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
	if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
	return `${minutes}m`;
}

function formatResetUtc(date: Date): string {
	const length = date.getUTCSeconds() === 0 ? ISO_UTC_MINUTES_LENGTH : ISO_UTC_SECONDS_LENGTH;
	return `${date.toISOString().slice(0, length).replace("T", " ")} UTC`;
}

async function parseResetTime(response: Response): Promise<Date | undefined> {
	try {
		const body = (await response.json()) as { resets_at?: unknown } | null;
		if (body && typeof body.resets_at === "string") {
			const parsed = Date.parse(body.resets_at);
			if (Number.isFinite(parsed)) return new Date(parsed);
		}
	} catch {
		// Fall back to Retry-After header when the body is empty or not JSON.
	}
	const retryAfter = response.headers.get("retry-after")?.trim();
	if (!retryAfter) return undefined;
	if (/^\d+$/.test(retryAfter)) {
		const seconds = Number(retryAfter);
		if (Number.isFinite(seconds)) return new Date(Date.now() + seconds * MS_PER_SECOND);
	}
	const parsed = Date.parse(retryAfter);
	return Number.isFinite(parsed) ? new Date(parsed) : undefined;
}

async function checkAllowance(response: Response) {
	if (response.status !== HTTP_TOO_MANY_REQUESTS) return response;
	const resetAt = await parseResetTime(response);
	if (!resetAt) {
		throw new Error("Tinfoil subscription usage limit reached. Check your allowance in Billing.");
	}
	const remainingMs = resetAt.getTime() - Date.now();
	const utc = formatResetUtc(resetAt);
	const when = remainingMs > 0 ? `in ${formatDuration(remainingMs)} (${utc})` : `at ${utc}`;
	throw new Error(`Tinfoil subscription usage limit reached. Resets ${when}. Check your allowance in Billing.`);
}

async function renewed(response: Response) {
	try {
		return credential(await oauth.processRefreshTokenResponse(SERVER, CLIENT, await checkAllowance(response)));
	} catch (error) {
		if (!(error instanceof oauth.ResponseBodyError)) throw error;
		throw new Error(`Tinfoil Pro sign-in ended (${error.error}). Run /login tinfoil again.`, { cause: error });
	}
}

export const maxAuth: OAuthAuth = {
	name: "Tinfoil Pro",
	loginLabel: "Sign in with Tinfoil Pro",
	isSubscription: true,
	async login({ notify, signal }) {
		const deadline = AbortSignal.any([signal, AbortSignal.timeout(LOGIN_TIMEOUT_MS)]);
		deadline.throwIfAborted();
		const verifier = oauth.generateRandomCodeVerifier();
		const challenge = await oauth.calculatePKCECodeChallenge(verifier);
		const state = oauth.generateRandomState();
		const server = createServer();
		try {
			server.listen(0, HOST);
			await once(server, "listening", { signal: deadline });
			const address = server.address();
			if (!address || typeof address === "string") throw new Error("Unable to start Tinfoil sign-in.");
			const redirect = new URL(CALLBACK, `http://${HOST}:${address.port}`);
			const url = new URL(SERVER.authorization_endpoint);
			url.search = new URLSearchParams({
				client_id: CLIENT.client_id,
				response_type: "code",
				scope: "inference:api offline_access",
				redirect_uri: redirect.href,
				code_challenge: challenge,
				code_challenge_method: "S256",
				state,
			}).toString();
			deadline.throwIfAborted();
			const callback = new Promise<URL>((resolve, reject) => {
				const cancel = () => reject(new Error("Tinfoil login canceled or expired."));
				deadline.addEventListener("abort", cancel, { once: true });
				server.on("request", (req, res) => {
					res.setHeader("Cache-Control", "no-store");
					res.setHeader("Referrer-Policy", "no-referrer");
					res.setHeader("Content-Type", "text/plain; charset=utf-8");
					const incoming = URL.parse(req.url ?? "/", redirect.origin);
					if (!incoming || req.method !== "GET" || req.headers.host !== redirect.host ||
						incoming.origin !== redirect.origin || incoming.pathname !== CALLBACK ||
						incoming.searchParams.get("state") !== state) {
						res.writeHead(400).end("Invalid sign-in callback.");
						return;
					}
					deadline.removeEventListener("abort", cancel);
					res.end("Return to Pi to finish signing in to Tinfoil.");
					resolve(incoming);
				});
				notify({ type: "auth_url", url: url.href, instructions: "Approve Pi in your browser with your Tinfoil Pro or Ultra account." });
			});
			const incoming = await callback;
			const params = oauth.validateAuthResponse(SERVER, CLIENT, incoming, state);
			const response = await oauth.authorizationCodeGrantRequest(SERVER, CLIENT, oauth.None(), params, redirect.href, verifier, {
				signal: AbortSignal.any([deadline, AbortSignal.timeout(TOKEN_TIMEOUT_MS)]),
			});
			return credential(await oauth.processAuthorizationCodeResponse(SERVER, CLIENT, await checkAllowance(response)));
		} finally {
			server.close();
		}
	},
	async refresh(current, signal) {
		const timeout = AbortSignal.timeout(TOKEN_TIMEOUT_MS);
		const response = await oauth.refreshTokenGrantRequest(SERVER, CLIENT, oauth.None(), current.refresh, {
			signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
		});
		return renewed(response);
	},
	async toAuth(current) {
		return { apiKey: current.access };
	},
};
