package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.checks.shared.oauth.UnattendedAuthorization;

final class SignedInCodeRefusal {

    private static final String NO_BROWSER = ", so no token for a second client can be had without a browser "
            + "approval, and a scan never opens a browser";

    private SignedInCodeRefusal() {
    }

    static String why(UnattendedAuthorization authorization, String sessionSource) {
        return "the authorization request for a new client, sent with your signed-in session's cookies from "
                + sessionSource + ", " + outcome(authorization) + NO_BROWSER;
    }

    private static String outcome(UnattendedAuthorization authorization) {
        if (authorization.callback().isPresent()) {
            return "came back to the client without a code";
        }
        if (authorization.exchanges().isEmpty()) {
            return "got no answer";
        }
        HttpResponse last = authorization.exchanges().get(authorization.exchanges().size() - 1).response();
        String page = last.statusCode() / 100 == 2 ? " (a consent or sign-in page)" : "";
        return "ended on HTTP " + last.statusCode() + page + " instead of a code";
    }
}
