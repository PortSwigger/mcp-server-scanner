package com.mcpscanner.checks.shared.oauth;

import java.net.URI;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

public final class UnattendedAuthorizer {

    public static final int MAX_REDIRECTS = 5;

    private final SameOriginRedirects redirects;
    private final AuthorizationServer server;
    private final ResourceNaming resourceNaming;

    public UnattendedAuthorizer(SameOriginRedirects redirects, AuthorizationServer server,
                                ResourceNaming resourceNaming) {
        this.redirects = redirects;
        this.server = server;
        this.resourceNaming = resourceNaming;
    }

    public UnattendedAuthorization authorize(CodeGrantClient client) {
        return authorize(client, server.scope());
    }

    public UnattendedAuthorization authorize(CodeGrantClient client, Optional<String> scope) {
        Pkce pkce = Pkce.generate();
        String state = UUID.randomUUID().toString();
        Map<String, String> parameters =
                AuthorizationParameters.of(server, "code", client.clientId(), client.callback(), state, pkce);
        parameters.remove("scope");
        resourceNaming.applyTo(parameters);
        scope.ifPresent(requested -> parameters.put("scope", requested));
        URI request = AuthorizationParameters.withQuery(server.authorizationEndpoint(), parameters);
        return redirects.follow(request, client::isCallback)
                .map(trail -> authorization(trail, client, state, pkce))
                .orElseGet(UnattendedAuthorization::unanswered);
    }

    private static UnattendedAuthorization authorization(RedirectTrail trail, CodeGrantClient client, String state,
                                                         Pkce pkce) {
        return new UnattendedAuthorization(
                trail.stoppedAt().flatMap(location -> ProbeCallback.response(client.callback(), location, state))
                        .flatMap(CallbackResponse::code)
                        .map(code -> new IssuedCode(code, pkce)),
                trail.exchanges(),
                trail.sessionCreatedBy(),
                trail.hopLimitReached(),
                trail.stoppedAt());
    }
}
