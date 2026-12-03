package com.mcpscanner.access.comparison;

import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class FailOpenMetadata {

    static final String FAKE_TOKEN_NAME = "MCP operation accepts a fake token";
    static final String NO_CREDENTIAL_NAME = "MCP owned data reachable with no credential";
    static final String SERVER_FAKE_TOKEN_NAME = "MCP server accepts a fake token";
    static final String SERVER_NO_CREDENTIAL_NAME = "MCP server returns owned data with no credential";
    static final String PRESENCE_NOT_VALIDITY = "The server checks that a credential is present, not that it is "
            + "valid, and may map an unknown token to a default identity.";
    static final String PER_ITEM = " Check access reports this per item, with the owner's object context; the "
            + "scan check \"MCP invalid credential accepted\" covers credential validation per request.";
    static final String PER_SERVER = " Check access reports this once per server when the caller fails open on "
            + "most compared operations; the scan check \"MCP invalid credential accepted\" covers credential "
            + "validation per request.";
    static final String FAKE_TOKEN_BACKGROUND = "The owner's captured MCP call, sent with no credential, was "
            + "refused or returned a different result, but returned the owner's exact result when sent with a "
            + "fabricated token the server never issued. " + PRESENCE_NOT_VALIDITY + PER_ITEM;
    static final String NO_CREDENTIAL_BACKGROUND = "The owner's captured MCP call, naming an object configured as "
            + "the owner's, returned the owner's exact result when sent with no credential at all, so anyone "
            + "who can reach the server can read that object." + PER_ITEM;
    static final String SERVER_FAKE_TOKEN_BACKGROUND = "Across this server's MCP operations, calls refused or "
            + "answered differently with no credential returned the owner's exact result with a fabricated token "
            + "the server never issued. " + PRESENCE_NOT_VALIDITY + PER_SERVER;
    static final String SERVER_NO_CREDENTIAL_BACKGROUND = "Across this server's MCP operations, calls naming "
            + "objects configured as the owner's returned the owner's exact result with no credential at all, so "
            + "anyone who can reach the server can read those objects." + PER_SERVER;
    static final String REMEDIATION = "Reject a missing or unknown credential with HTTP 401 before dispatching "
            + "any MCP request, and never map an unrecognised token to a default identity.";
    static final List<Cwe> CWES = List.of(new Cwe(287, "Improper Authentication"),
            new Cwe(306, "Missing Authentication for Critical Function"));
    static final List<String> REFERENCES = List.of(
            "https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization",
            "https://cwe.mitre.org/data/definitions/287.html",
            "https://cwe.mitre.org/data/definitions/306.html");

    private FailOpenMetadata() {
    }
}
