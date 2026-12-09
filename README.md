# Tinfoil provider for pi

Use [Tinfoil](https://tinfoil.sh)'s verifiably-private open models from the
[pi](https://pi.dev) coding agent. Inference runs inside hardware secure
enclaves that even Tinfoil cannot read into.

## Setup

1. Install the extension (needs pi 0.83.0 or later):

   ```bash
   pi install npm:@tinfoilsh/pi-provider
   ```

2. Start pi and set your API key:

   ```
   /login tinfoil
   ```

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
the extension fails closed: requests are blocked until `/tinfoil` succeeds.
A failed verification cannot send your prompts anywhere.

The model list the enclave served last is cached in pi's agent directory
(`~/.pi/agent/tinfoil-models.json`), so the picker shows current models
before verification finishes. It holds model names, limits and prices
only; requests still go nowhere until the enclave verifies. A model released
since your last session shows up once this session has verified.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `TINFOIL_API_KEY` | _(none)_ | Your `tk_…` key, for headless workflows. Does not need to be set if using `/login tinfoil`, the preferred login for everyday operation. |
