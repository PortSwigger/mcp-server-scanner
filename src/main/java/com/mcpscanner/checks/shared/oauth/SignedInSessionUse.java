package com.mcpscanner.checks.shared.oauth;

import java.net.URI;
import java.util.Optional;

public final class SignedInSessionUse {

    public static final String OPT_IN_NAME = "Test OAuth consent with my sign-in";

    private SignedInSessionUse() {
    }

    public static Optional<String> whyNotApplicable(AuthorizationServer server, URI mcpEndpoint) {
        if (!HttpUris.isSecureOrLoopback(server.authorizationEndpoint())) {
            return Optional.of("Burp's cookie jar cannot tell Secure cookies apart, so its cookies are not sent to "
                    + "the plain-http authorization endpoint " + server.authorizationEndpoint());
        }
        return server.whyEndpointsLeaveIssuerOrigin()
                .or(() -> whyResourceLeavesMcpOrigin(server.resource(), mcpEndpoint))
                .map(why -> why + ", so the signed-in session is not used: a code, verifier or token obtained with "
                        + "it could reach a party other than the one that signed the user in");
    }

    public static String optInOff() {
        return "the opt-in setting '" + OPT_IN_NAME + "' is off";
    }

    public static String unapproved(String authorizationHost, String mcpHost) {
        return "the authorization server " + authorizationHost + " is not on the MCP server's host " + mcpHost
                + " and you have not approved it, so your sign-in is not used there: sign in to it with OAuth at "
                + "Connect, or click Approve " + authorizationHost + "… under '" + OPT_IN_NAME + "' in Settings";
    }

    public static String noSession(String authorizationHost) {
        return "no signed-in session for " + authorizationHost + ": sign in through Burp's browser or with OAuth "
                + "at Connect";
    }

    private static Optional<String> whyResourceLeavesMcpOrigin(URI resource, URI mcpEndpoint) {
        return HttpUris.sameOrigin(mcpEndpoint, resource)
                ? Optional.empty()
                : Optional.of("the protected resource " + resource + " is not on the origin of the MCP endpoint "
                        + HttpUris.origin(mcpEndpoint));
    }
}
