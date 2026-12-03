# Read-only, and redact at parse time

driftscan never applies, never takes a state lock (`plan -lock=false`) and never obtains credentials itself: the caller provides them per Root as environment variables, ideally short-lived and read-only. Plan JSON is reduced to resource addresses, types and changed attribute paths the moment it is parsed, and the raw plan file is deleted, so no later stage (Report, Slack, SARIF, metrics) can leak a value. Attribute values are not emitted at all in v1.

## Consequences

- A Finding says which attribute drifted, not to what. Reviewers open the provider console or run `plan` themselves for values.
- Because the plan needs read access to every resource and to state, the identity running driftscan is the real security boundary, not driftscan.

## Update (v0.3.1)

A failed `init` keeps the last 10 lines of terraform's output in the Scan error, not only the `Error:` headlines:
without the detail a "Failed to install provider" cannot be told apart from a full disk or a registry outage. Init
output is provider, module, backend and configuration diagnostics, not state or plan values; configuration diagnostics
can echo source lines, so quoted strings and URL credentials are redacted, and with `TF_LOG` output in stderr only the headlines are kept. An unquoted
literal (a number or bool) in an echoed source line can still appear. Errors of `plan` and `show` keep headlines only.
