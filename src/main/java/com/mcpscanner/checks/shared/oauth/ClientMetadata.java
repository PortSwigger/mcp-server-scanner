package com.mcpscanner.checks.shared.oauth;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpscanner.mcp.McpObjectMapper;

import java.util.List;
import java.util.Optional;

public record ClientMetadata(String clientName, List<String> redirectUris, List<String> grantTypes,
                             Optional<String> softwareId, List<String> responseTypes,
                             String tokenEndpointAuthMethod) {

    private static final String CODE_GRANT = "authorization_code";
    private static final String REFRESH_GRANT = "refresh_token";
    private static final String CLIENT_CREDENTIALS_GRANT = "client_credentials";
    private static final List<String> CODE_RESPONSE = List.of("code");
    private static final String PUBLIC_CLIENT = "none";
    private static final String BASIC_SECRET = "client_secret_basic";

    public ClientMetadata {
        redirectUris = List.copyOf(redirectUris);
        grantTypes = List.copyOf(grantTypes);
        responseTypes = List.copyOf(responseTypes);
    }

    public ClientMetadata(String clientName, List<String> redirectUris, List<String> grantTypes,
                          Optional<String> softwareId) {
        this(clientName, redirectUris, grantTypes, softwareId, CODE_RESPONSE, PUBLIC_CLIENT);
    }

    public ClientMetadata(String clientName, List<String> redirectUris, List<String> grantTypes) {
        this(clientName, redirectUris, grantTypes, Optional.empty());
    }

    public static ClientMetadata codeGrant(String clientName, List<String> redirectUris) {
        return new ClientMetadata(clientName, redirectUris, List.of(CODE_GRANT));
    }

    public static ClientMetadata clientCredentialsGrant(String clientName) {
        return new ClientMetadata(clientName, List.of(), List.of(CLIENT_CREDENTIALS_GRANT), Optional.empty(),
                List.of(), BASIC_SECRET);
    }

    public ClientMetadata withRefreshGrant() {
        return new ClientMetadata(clientName, redirectUris, List.of(CODE_GRANT, REFRESH_GRANT), softwareId,
                responseTypes, tokenEndpointAuthMethod);
    }

    public ClientMetadata withSoftwareId(String id) {
        return new ClientMetadata(clientName, redirectUris, grantTypes, Optional.of(id), responseTypes,
                tokenEndpointAuthMethod);
    }

    String toJson() {
        ObjectNode body = McpObjectMapper.INSTANCE.createObjectNode().put("client_name", clientName);
        putUnlessEmpty(body, "redirect_uris", redirectUris);
        grantTypes.forEach(body.putArray("grant_types")::add);
        putUnlessEmpty(body, "response_types", responseTypes);
        body.put("token_endpoint_auth_method", tokenEndpointAuthMethod);
        softwareId.ifPresent(id -> body.put("software_id", id));
        return body.toString();
    }

    private static void putUnlessEmpty(ObjectNode body, String field, List<String> values) {
        if (!values.isEmpty()) {
            values.forEach(body.putArray(field)::add);
        }
    }
}
