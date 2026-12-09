package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.core.oauth.TokenExchange;
import com.mcpscanner.core.oauth.TokenResponse;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.ISSUER;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.MCP_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.jwt;

final class RefreshingAuthorizationServer {

    static final String LIVE_REFRESH_TOKEN = "refresh-0";

    private final Set<String> liveRefreshTokens = new HashSet<>(Set.of(LIVE_REFRESH_TOKEN));
    private final Map<String, String> audienceByToken = new LinkedHashMap<>();
    private boolean honoursResource = true;
    private boolean rotates;
    private boolean opaque;
    private String refusal;
    private int restoresToRefuse;
    private String extraAudience;
    private boolean omitsRefreshTokenOnRestore;
    private boolean omitsAccessTokenForOtherResource;
    private int issued;

    RefreshingAuthorizationServer ignoringResource() {
        honoursResource = false;
        return this;
    }

    RefreshingAuthorizationServer rotating() {
        rotates = true;
        return this;
    }

    RefreshingAuthorizationServer issuingOpaqueTokens() {
        opaque = true;
        return this;
    }

    RefreshingAuthorizationServer refusingTheFirstRestore() {
        restoresToRefuse = 1;
        return this;
    }

    RefreshingAuthorizationServer omittingTheRefreshTokenOnRestore() {
        omitsRefreshTokenOnRestore = true;
        return this;
    }

    RefreshingAuthorizationServer omittingTheAccessTokenForTheOtherResource() {
        omitsAccessTokenForOtherResource = true;
        return this;
    }

    RefreshingAuthorizationServer addingAudience(String audience) {
        extraAudience = audience;
        return this;
    }

    RefreshingAuthorizationServer refusingWith(String error) {
        refusal = error;
        return this;
    }

    boolean accepts(String refreshToken) {
        return liveRefreshTokens.contains(refreshToken);
    }

    boolean issuedForOtherResource(String accessToken) {
        return MadeUpResource.IDENTIFIER.toString().equals(audienceOf(accessToken));
    }

    String tokenEndpoint(HttpRequest request) {
        TokenResponse response = refresh(form(request.bodyToString()));
        String body = response.fields().entrySet().stream()
                .map(field -> "\"" + field.getKey() + "\":" + (field.getValue() instanceof String text
                        ? "\"" + text + "\"" : field.getValue()))
                .collect(Collectors.joining(",", "{", "}"));
        return AudienceServers.jsonResponse(response.status(), body);
    }

    String introspection(HttpRequest request) {
        String audience = opaque ? audienceByToken.get(form(request.bodyToString()).get("token")) : null;
        return AudienceServers.jsonResponse(200, audience == null ? "{\"active\":false}"
                : "{\"active\":true,\"aud\":\"" + audience + "\"}");
    }

    TokenExchange sessionRefreshes() {
        return request -> refresh(request.form());
    }

    private TokenResponse refresh(Map<String, String> form) {
        if (refusal != null) {
            return new TokenResponse(400, Map.of("error", refusal));
        }
        boolean forOtherResource = MadeUpResource.IDENTIFIER.toString().equals(form.get("resource"));
        if (!forOtherResource && restoresToRefuse > 0) {
            restoresToRefuse--;
            return new TokenResponse(500, Map.of("error", "server_error"));
        }
        String presented = form.get("refresh_token");
        if (!liveRefreshTokens.contains(presented)) {
            return new TokenResponse(400, Map.of("error", "invalid_grant"));
        }
        String audience = honoursResource && form.containsKey("resource") ? form.get("resource") : MCP_URL;
        String refreshToken = presented;
        if (rotates && (forOtherResource || !omitsRefreshTokenOnRestore)) {
            liveRefreshTokens.remove(presented);
            refreshToken = "refresh-" + ++issued;
            liveRefreshTokens.add(refreshToken);
        }
        Map<String, Object> fields = new LinkedHashMap<>(Map.of("token_type", "Bearer", "expires_in", 3600));
        if (!(forOtherResource && omitsAccessTokenForOtherResource)) {
            fields.put("access_token", accessToken(audience));
        }
        if (forOtherResource || !omitsRefreshTokenOnRestore) {
            fields.put("refresh_token", refreshToken);
        }
        return new TokenResponse(200, fields);
    }

    boolean issuedForThisServer(String accessToken) {
        return MCP_URL.equals(audienceOf(accessToken));
    }

    private String accessToken(String audience) {
        String audiences = "\"" + audience + "\"" + (extraAudience == null || audience.equals(MCP_URL) ? ""
                : ",\"" + extraAudience + "\"");
        String token = opaque ? "opaque-" + ++issued : jwt("{\"iss\":\"" + ISSUER + "\",\"aud\":[" + audiences
                + "],\"client_id\":\"primary\",\"jti\":\"" + ++issued + "\"}");
        audienceByToken.put(token, audience);
        return token;
    }

    private String audienceOf(String accessToken) {
        return audienceByToken.getOrDefault(accessToken, "");
    }

    private static Map<String, String> form(String body) {
        return Arrays.stream(body.split("&")).map(pair -> pair.split("=", 2)).filter(pair -> pair.length == 2)
                .collect(Collectors.toMap(pair -> decode(pair[0]), pair -> decode(pair[1]), (a, b) -> b));
    }

    private static String decode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
