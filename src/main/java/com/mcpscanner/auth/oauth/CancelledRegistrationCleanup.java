package com.mcpscanner.auth.oauth;

import com.mcpscanner.core.oauth.RegistrationMode;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.HttpOrigin;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;

import java.io.IOException;
import java.net.URI;
import java.util.Optional;

final class CancelledRegistrationCleanup {

    private final BurpHttpRequestSender sender;
    private final McpEventLog eventLog;

    CancelledRegistrationCleanup(BurpHttpRequestSender sender, McpEventLog eventLog) {
        this.sender = sender;
        this.eventLog = eventLog;
    }

    void delete(ClientRegistration client, URI registrationEndpoint) {
        if (client.registrationMode() != RegistrationMode.DCR) {
            return;
        }
        boolean interrupted = Thread.interrupted();
        try {
            failure(client, registrationEndpoint).ifPresentOrElse(
                    reason -> eventLog.warn(subject(client) + " could not be deleted: " + reason),
                    () -> eventLog.info("Deleted the OAuth client " + client.clientId()
                            + " registered for the cancelled sign-in"));
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private Optional<String> failure(ClientRegistration client, URI registrationEndpoint) {
        if (client.registrationClientUri().isEmpty() || client.registrationAccessToken().isEmpty()) {
            return Optional.of("the server gave no RFC 7592 registration_client_uri and registration_access_token");
        }
        URI management = URI.create(client.registrationClientUri().get());
        if (HttpOrigin.parse(management).isEmpty()
                || !HttpOrigin.parse(management).equals(HttpOrigin.parse(registrationEndpoint))) {
            return Optional.of("its registration_client_uri is not on the registration endpoint's origin");
        }
        return send(management, client.registrationAccessToken().get());
    }

    private Optional<String> send(URI management, String registrationToken) {
        try {
            HTTPRequest delete = OAuthHttpTimeouts.apply(new HTTPRequest(HTTPRequest.Method.DELETE, management));
            delete.setAuthorization("Bearer " + registrationToken);
            HTTPResponse response = delete.send(sender);
            return response.indicatesSuccess()
                    ? Optional.empty()
                    : Optional.of("the server answered HTTP " + response.getStatusCode());
        } catch (IOException | RuntimeException failure) {
            return Optional.of(String.valueOf(failure.getMessage()));
        }
    }

    private static String subject(ClientRegistration client) {
        return "The OAuth client " + client.clientId() + " registered for the cancelled sign-in";
    }
}
