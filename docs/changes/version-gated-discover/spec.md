# Requirements

1. A scan connected with protocol version `2026-07-28` may include `server/discover` when that family is enabled.
2. A scan connected with an older protocol version does not include `server/discover`, even when the family is enabled. Existing `initialize` generation remains available for those versions.
3. After connecting through older Streamable HTTP, send exactly one clean `server/discover` request using the negotiated version and session headers. Log success, method-not-found, or another outcome. Do not report an audit issue or use this observation to enable scan requests.
4. Do not add this extra request for modern HTTP or legacy SSE. A failed observation must not fail the established connection.
