# Version-gated server discovery

Older MCP servers can receive repeated `server/discover` scan mutations even though that method belongs to the modern protocol. A method-not-found response wastes requests and does not establish a file traversal result.

After an older Streamable HTTP version is negotiated, send one clean `server/discover` request to observe whether that server also accepts the method. Log the outcome without raising an issue. Generate fuzzable `server/discover` scan requests only for the modern version. Keep the initial connection attempt and its `initialize` fallback.
