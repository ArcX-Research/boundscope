# Sign a report for independent review

An operator can sign a saved v2 report offline. Use a separate trusted
account or machine for signing. Registered programs have the permissions
of the account that runs them. **Keep the private key away from that
account, your project, the evidence store and AI agents.** The MCP server
has no signing tool.

On the signing machine, build Boundscope and make the example reports
available at `build/readme-demo/reports`. Review the original run and
check any independently retained digest before signing. Replace
`BASELINE_ID` with the [original buffer report ID](start.md#writing-past-a-buffer).

```sh
target/debug/boundscope keygen --out "$HOME/boundscope-review"
target/debug/boundscope --store build/readme-demo/reports \
  attest BASELINE_ID --key "$HOME/boundscope-review/private.pem" \
  > build/readme-demo/buffer.dsse.json
```

Run `keygen` once in a trusted location. It refuses an existing destination,
creates a private directory and prints the key ID. If you see
`keys_published_parent_sync_failed`, the files are already in place but
their durability is uncertain. The Ed25519 private key is unencrypted
PKCS#8 PEM. The reader requires an owner-only, single-link regular file
owned by the current user. Both key files are created with mode 0600.
Use paths without symbolic links or `..` components for keys and envelopes.

The saved report directory contains source, inputs and raw logs. Review
those files before sharing them and use a private transfer channel. Give
the reviewer the envelope and the entire report directory. For a retest,
include the immediate baseline. Place each report under its own ID in
the reviewer's private `build/readme-demo/reports` store (mode `0700`).

Transfer the **public** key by a separate trusted channel. On the review
machine, place that SPKI PEM file at
`build/readme-demo/trusted.pem`, then run the following command.

```sh
target/debug/boundscope --store build/readme-demo/reports \
  verify-attestation BASELINE_ID --envelope build/readme-demo/buffer.dsse.json \
  --public-key build/readme-demo/trusted.pem
```

Expect exit **0**, `signature: verified`, `integrity: consistent` and
`outcome: findings_observed` for this example. An incomplete run can have
a valid signature. Always inspect both `execution` and `outcome`. A changed
statement, mismatched key, missing file or inconsistent report gives
exit **2**. The verifier accepts Boundscope's single-signature envelopes,
checks the original signed bytes, then reconstructs the full statement
from the selected report and requires an exact match.

The [DSSE envelope](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
contains an [in-toto v1 statement](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md).
The key ID is the SHA-256 digest of the DER public key. The
[statement schema](../schemas/statement-v1.json) describes the report and
manifest digests, compiler and tool fingerprints, controls, limitations
and isolation status. It includes relative file names. Review them before
sharing. The report digest covers the resource directory name. Individual
runtime libraries are not fingerprinted.

The signature binds one report and its listed files as they were when
signed. It cannot establish who ran the check, what changed before signing,
or whether other reports are missing. Sign a baseline separately to
authenticate its exact bytes.

[Verify a report offline](evidence.md#check-and-export-evidence-offline) · [Understand the limits](limits.md) · [All guides](README.md)
