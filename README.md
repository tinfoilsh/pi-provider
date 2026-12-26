# Tinfoil provider for pi

Use [Tinfoil](https://tinfoil.sh)'s verifiably-private open models from the
[pi](https://pi.dev) coding agent. Inference runs inside hardware secure
enclaves that even Tinfoil cannot read into.

## Setup

1. Install the extension (needs pi 0.83.0 or later):

   ```bash
   pi install npm:@tinfoilsh/pi-provider
   ```

2. Start pi and sign in:

   ```
   /login tinfoil
   ```

   Choose **Sign in with Tinfoil**. In your browser, select **API credits**
   to pay per token or use your Pro or Ultra subscription. You can set a
   spend limit and expiration for the new API key or enter your own key
   directly in pi. pi renews a
   subscription sign-in on its own. Sign-in needs a browser on the same
   machine as pi, so over SSH use an API key instead.

3. Pick a Tinfoil model with `/model`.

## How verification works

When a pi session starts, the extension uses the [`tinfoil`
SDK](https://github.com/tinfoilsh/tinfoil-js) to verify the inference
enclave: it checks the enclave's attestation document and confirms the
running code against the release digest signed in Sigstore. Every
connection is then pinned to the attested TLS key, so only the verified
enclave can read your requests.

Verification runs in the background, so pi starts without waiting for it.
A prompt sent before it finishes waits for the result, and is only sent
once the enclave is verified.

While a Tinfoil model is active, the footer shows `Tinfoil verifying`, then
`Tinfoil verified` or `Tinfoil unverified`. Run `/tinfoil` at any time to
verify again and print what the verification proved. If verification fails,
the extension fails closed: requests are blocked until verification succeeds
again, which a request tries after 30 seconds and `/tinfoil` tries at once.
A failed verification cannot send your prompts anywhere.

pi keeps the model list the verified enclave served last in its own model
store, alongside other providers' lists, so the picker shows current models
before verification finishes. pi refreshes it in the background once the
enclave verifies, so a model released since your last session shows up
shortly after startup.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `TINFOIL_API_KEY` | _(none)_ | Your `tk_…` key, for headless workflows. Does not need to be set if using `/login tinfoil`, the preferred login for everyday operation. A sign-in stored by `/login tinfoil` takes precedence over it. |
