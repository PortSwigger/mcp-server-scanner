package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.checks.shared.oauth.ScriptedHttp;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.mcpscanner.checks.shared.oauth.ScriptedHttp.html;
import static com.mcpscanner.checks.shared.oauth.ScriptedHttp.json;
import static com.mcpscanner.checks.shared.oauth.ScriptedHttp.queryParameter;
import static com.mcpscanner.checks.shared.oauth.ScriptedHttp.redirect;
import static com.mcpscanner.checks.shared.oauth.ScriptedHttp.status;

final class AudienceServers {

    static final String MCP_URL = "https://mcp.test/mcp";
    static final String ISSUER = "https://idp.test/";
    static final String METADATA_URL = "https://idp.test/.well-known/oauth-authorization-server";
    static final String REGISTRATION_URL = "https://idp.test/oauth2/register";
    static final String CLIENT_URL = "https://idp.test/oauth2/register/c2";
    static final String TOKEN_URL = "https://idp.test/oauth2/token";
    static final String REVOCATION_URL = "https://idp.test/oauth2/revoke";
    static final String AUTHORIZATION_URL = "https://idp.test/oauth2/auth";
    static final String INTROSPECTION_URL = "https://idp.test/oauth2/introspect";
    static final String SESSION_COOKIE = "sid=signed-in";
    static final String FOREIGN_REFRESH_TOKEN = "foreign-refresh";
    static final String FOREIGN_CLAIMS = "{\"iss\":\"" + ISSUER + "\",\"aud\":[],\"client_id\":\"c2\"}";
    private static final String TOOLS = "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"call_aws\"}]}}";
    private static final Pattern ID = Pattern.compile("\"id\":(\\d+)");

    private final ScriptedHttp http = new ScriptedHttp();
    private String primaryToken = jwt("{\"iss\":\"" + ISSUER + "\",\"aud\":[],\"client_id\":\"primary\"}");
    private String foreignToken = jwt(FOREIGN_CLAIMS);
    private Predicate<String> accepted = token -> token.equals(primaryToken);
    private String grantTypes = "[\"authorization_code\",\"client_credentials\"]";
    private boolean asksConsent;
    private RefreshingAuthorizationServer refreshes = new RefreshingAuthorizationServer();
    private boolean introspects;
    private boolean issuesRefreshTokens;
    private boolean managesClients = true;
    private int revocationStatus = 200;
    private final Set<String> failingSends = new HashSet<>();

    AudienceServers acceptingForeignTokens() {
        accepted = token -> token.equals(primaryToken) || token.equals(foreignToken);
        return this;
    }

    AudienceServers acceptingForeignTokensOnce() {
        int[] foreignAcceptances = {0};
        accepted = token -> token.equals(primaryToken)
                || token.equals(foreignToken) && foreignAcceptances[0]++ == 0;
        return this;
    }

    AudienceServers acceptingEveryJwt() {
        accepted = token -> token.split("\\.").length == 3;
        return this;
    }

    AudienceServers acceptingAnonymousCalls() {
        accepted = token -> true;
        return this;
    }

    AudienceServers holdingTokenClaims(String claims) {
        primaryToken = jwt(claims);
        return this;
    }

    AudienceServers holdingAnOpaqueToken() {
        primaryToken = "opaque-held-token";
        return this;
    }

    String primaryToken() {
        return primaryToken;
    }

    AudienceServers issuingForeignTokenClaims(String claims) {
        foreignToken = jwt(claims);
        return this;
    }

    AudienceServers issuingForeignTokenWithoutSignature() {
        foreignToken = foreignToken.substring(0, foreignToken.lastIndexOf('.') + 1);
        return this;
    }

    AudienceServers grantingOnly(String grantTypesJson) {
        grantTypes = grantTypesJson;
        return this;
    }

    AudienceServers refreshingThrough(RefreshingAuthorizationServer server) {
        refreshes = server;
        return this;
    }

    AudienceServers introspecting() {
        introspects = true;
        return this;
    }

    AudienceServers acceptingEveryTokenTheIssuerSigned() {
        accepted = token -> token.equals(primaryToken) || token.equals(foreignToken)
                || refreshes.issuedForOtherResource(token) || isSessionToken(token);
        return this;
    }

    AudienceServers acceptingOnlyTokensForThisServer() {
        accepted = token -> token.equals(primaryToken) || isSessionToken(token);
        return this;
    }

    private boolean isSessionToken(String token) {
        return refreshes.issuedForThisServer(token);
    }

    AudienceServers issuingRefreshTokens() {
        issuesRefreshTokens = true;
        return this;
    }

    AudienceServers withoutClientManagement() {
        managesClients = false;
        return this;
    }

    AudienceServers refusingRevocation() {
        revocationStatus = 400;
        return this;
    }

    AudienceServers failingSendsTo(String url) {
        failingSends.add(url);
        return this;
    }

    AudienceServers askingConsent() {
        asksConsent = true;
        return this;
    }

    ScriptedHttp scripted() {
        return http;
    }

    Http http() {
        http.on("POST", MCP_URL, this::mcp)
                .on("GET", METADATA_URL, request -> json(200, metadata(grantTypes)))
                .on("GET", "https://mcp.test/.well-known/oauth-protected-resource/mcp", request -> json(200,
                        "{\"resource\":\"" + MCP_URL + "\",\"authorization_servers\":[\"" + ISSUER + "\"]}"))
                .on("POST", REGISTRATION_URL, json(201, "{\"client_id\":\"c2\",\"client_secret\":\"s2\","
                        + "\"token_endpoint_auth_method\":\"client_secret_basic\"" + (managesClients
                        ? ",\"registration_client_uri\":\"" + CLIENT_URL + "\",\"registration_access_token\":\"rat\""
                        : "") + "}"))
                .on("POST", TOKEN_URL, failing(TOKEN_URL, this::token))
                .on("POST", INTROSPECTION_URL, refreshes::introspection)
                .on("GET", AUTHORIZATION_URL, this::authorize)
                .on("POST", REVOCATION_URL, failing(REVOCATION_URL, request -> status(revocationStatus)))
                .on("DELETE", CLIENT_URL, failing(CLIENT_URL, request -> status(204)));
        return http.http();
    }

    private Function<HttpRequest, String> failing(String url, Function<HttpRequest, String> responder) {
        return request -> {
            if (failingSends.contains(url)) {
                throw new IllegalStateException("send to " + url + " failed");
            }
            return responder.apply(request);
        };
    }

    static String jsonResponse(int status, String body) {
        return json(status, body);
    }

    private String token(HttpRequest request) {
        if (request.bodyToString().contains("grant_type=refresh_token")) {
            return refreshes.tokenEndpoint(request);
        }
        return json(200, "{\"access_token\":\"" + foreignToken + "\",\"token_type\":\"bearer\""
                + (issuesRefreshTokens ? ",\"refresh_token\":\"" + FOREIGN_REFRESH_TOKEN + "\"" : "") + "}");
    }

    String foreignToken() {
        return foreignToken;
    }

    static String jwt(String claims) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + ".c2lnbmF0dXJlLWJ5dGVz";
    }

    private String authorize(HttpRequest request) {
        boolean signedIn = SESSION_COOKIE.equals(request.headerValue("Cookie"));
        if (asksConsent || !signedIn) {
            return html("<form>Allow MCP Scanner audience probe?</form>");
        }
        return redirect(queryParameter(request, "redirect_uri") + "?code=code-1&state="
                + queryParameter(request, "state"));
    }

    private String mcp(HttpRequest request) {
        String authorization = request.headerValue("Authorization");
        String token = authorization == null ? "" : authorization.replaceFirst("^Bearer ", "");
        Matcher id = ID.matcher(request.bodyToString());
        if (accepted.test(token)) {
            return json(200, TOOLS.formatted(id.find() ? id.group(1) : "1"));
        }
        return "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer"
                + "\r\nContent-Type: application/json\r\n\r\n{\"error\":\"invalid_token\"}";
    }

    private String metadata(String grantTypes) {
        return "{\"issuer\":\"" + ISSUER + "\",\"authorization_endpoint\":\"" + AUTHORIZATION_URL + "\","
                + "\"registration_endpoint\":\"" + REGISTRATION_URL + "\",\"token_endpoint\":\"" + TOKEN_URL
                + "\",\"revocation_endpoint\":\"" + REVOCATION_URL + "\""
                + (introspects ? ",\"introspection_endpoint\":\"" + INTROSPECTION_URL + "\"" : "")
                + ",\"grant_types_supported\":" + grantTypes + "}";
    }
}
