package com.mcpscanner.access;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.mcp.ScannerSentinels;

import java.util.function.BooleanSupplier;

public interface IdentityBinding {

    IdentityBinding ROUTED = (principal, credentialed) ->
            credentialed.withAddedHeader(ScannerSentinels.IDENTITY_HEADER, principal.id());

    IdentityBinding VIA_PROXY = (principal, credentialed) ->
            credentialed.withHeader(ScannerSentinels.VIA_PROXY_HEADER, ScannerSentinels.SENTINEL_VALUE)
                    .withPath(credentialed.pathWithoutQuery());

    HttpRequest bind(Principal principal, HttpRequest credentialed);

    static IdentityBinding routedWhen(BooleanSupplier routed, IdentityBinding direct) {
        return choosing(routed, ROUTED, direct);
    }

    static IdentityBinding choosing(BooleanSupplier condition, IdentityBinding whenTrue, IdentityBinding otherwise) {
        return (principal, credentialed) ->
                (condition.getAsBoolean() ? whenTrue : otherwise).bind(principal, credentialed);
    }
}
