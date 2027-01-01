# Reviewing a divergence

A different output is unresolved by default. Cite an independent requirement, reproduce the violation, check both outputs with a separate reader and exercise neighboring and deliberately invalid cases. If the requirement is ambiguous, preserve the behavior. A valid signature authenticates a decision. It cannot prove that the signer was right.

Run [proof check](proof.md) on two distinct, full replays of the same candidate against the same original. The owner writes a JSON object with `original_digest`, `candidate_digest` and `rules_digest` from the first report, `repeat_digest` set to the second candidate digest, `rationale`, `compatibility` and `disposition` of `preserve` or `accept_change`. Review the referenced files, the independent requirement and the impact on users before signing.

Use OpenSSH with a separately managed key and trust policy. The reviewer signs the exact file with `ssh-keygen -Y sign -f "$OWNER_KEY" -n linux-anything-review decision.json`. Keep the signing key outside agent access. Provision the allowed signers file with the principal `owner` and the reviewer's public key outside the workspace. The owner or CI controls the verifier, PATH and trust file. Never accept a policy supplied by the candidate.

```sh
linux-anything proof review --run first --repeat second --rules answers.json --decision decision.json --signature decision.json.sig --trusted "$OWNER_SIGNERS" --json
```

An accepted change requires a supporting original-only violation for every differing field and no failed candidate requirement. Replays with different outputs, changed evidence, scoped execution or recorded fallbacks are ineligible. A verified decision still exits 1 for divergence. Invalid decisions exit 2. This command cannot approve a gate, guarantee independent execution from file hashes alone or change a recording.
