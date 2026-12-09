package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.auth.OAuthAuthCodeStrategy;
import com.mcpscanner.auth.oauth.TestOAuthStrategies;
import com.mcpscanner.core.oauth.RegistrationMode;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.List;

import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.INTROSPECTION_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.ISSUER;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.MCP_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.REGISTRATION_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.REVOCATION_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.TOKEN_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.RefreshingAuthorizationServer.LIVE_REFRESH_TOKEN;
import static org.assertj.core.api.Assertions.assertThat;

class OtherResourceRefreshTest {

    private static final String OTHER_RESOURCE_PARAMETER =
            "resource=https%3A%2F%2Fother-resource.mcp-scanner.invalid%2Fmcp";

    private final McpEventLog eventLog = new McpEventLog(null);
    private final RefreshingAuthorizationServer authorizationServer = new RefreshingAuthorizationServer();
    private AudienceServers servers;
    private OAuthAuthCodeStrategy session;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        servers = new AudienceServers().refreshingThrough(authorizationServer);
    }

    @Test
    void reportsATokenRefreshedForAnotherResourceThatTheServerAccepts() {
        servers.acceptingEveryTokenTheIssuerSigned();

        List<AuditIssue> issues = audit();

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.detail()).contains("refreshed your own sign-in")
                    .contains("other-resource.mcp-scanner.invalid").contains("left to expire");
            assertThat(issue.requestResponses()).extracting(exchange -> exchange.request().url())
                    .containsExactly(MCP_URL, MCP_URL, TOKEN_URL, MCP_URL);
        });
        assertThat(servers.scripted().sentTo(TOKEN_URL)).singleElement().satisfies(refresh ->
                assertThat(refresh.bodyToString()).contains("grant_type=refresh_token")
                        .contains("refresh_token=" + LIVE_REFRESH_TOKEN).contains(OTHER_RESOURCE_PARAMETER)
                        .contains("scope=mcp%3Atools"));
        assertThat(servers.scripted().sentTo(REGISTRATION_URL)).isEmpty();
        assertThat(servers.scripted().sentTo(REVOCATION_URL)).isEmpty();
        assertSessionUntouched();
    }

    @Test
    void keepsTheScannersSessionWorkingWhenTheAuthorizationServerRotatesTheRefreshToken() {
        authorizationServer.rotating();
        servers.acceptingEveryTokenTheIssuerSigned();

        assertThat(audit()).hasSize(1);

        assertThat(authorizationServer.accepts(LIVE_REFRESH_TOKEN)).isFalse();
        String heldRefreshToken = session.withExclusiveGrant(live -> live.grant().refreshToken()).orElseThrow();
        assertThat(authorizationServer.accepts(heldRefreshToken)).isTrue();
        String heldAccessToken = session.currentToken().orElseThrow().value();
        assertThat(authorizationServer.issuedForOtherResource(heldAccessToken)).isFalse();
        assertThat(servers.scripted().sentTo(TOKEN_URL)).extracting(HttpRequest::bodyToString)
                .satisfiesExactly(probe -> assertThat(probe).contains(OTHER_RESOURCE_PARAMETER),
                        restore -> assertThat(restore).contains("resource=https%3A%2F%2Fmcp.test%2Fmcp"));
        assertThat(session.refresh()).isTrue();
        assertThat(authorizationServer.issuedForOtherResource(session.currentToken().orElseThrow().value()))
                .isFalse();
    }

    @Test
    void keepsTheRotatedRefreshTokenWhenRestoringTheSessionFails() {
        authorizationServer.rotating().refusingTheFirstRestore();
        servers.acceptingEveryTokenTheIssuerSigned();

        audit();

        String heldRefreshToken = session.withExclusiveGrant(live -> live.grant().refreshToken()).orElseThrow();
        assertThat(heldRefreshToken).isNotEqualTo(LIVE_REFRESH_TOKEN);
        assertThat(authorizationServer.accepts(heldRefreshToken)).isTrue();
        assertThat(infoLines()).anyMatch(line -> line.contains("keeps the new refresh token and uses it when its access token expires"));
        assertThat(session.refresh()).isTrue();
        assertThat(authorizationServer.issuedForThisServer(session.currentToken().orElseThrow().value())).isTrue();
    }

    @Test
    void keepsTheHeldAccessTokenUntilItExpiresWhenRestoringTheSessionFails() {
        authorizationServer.rotating().refusingTheFirstRestore();
        servers.acceptingEveryTokenTheIssuerSigned();

        audit();

        assertThat(session.currentToken()).hasValueSatisfying(held -> {
            assertThat(held.value()).isEqualTo(servers.primaryToken());
            assertThat(held.expiresAt()).hasValueSatisfying(expiry ->
                    assertThat(expiry).isAfter(Instant.now().plusSeconds(3000)));
        });
    }

    @Test
    void keepsTheRotatedRefreshTokenWhenTheRestoreReplyOmitsOne() {
        authorizationServer.rotating().omittingTheRefreshTokenOnRestore();
        servers.acceptingEveryTokenTheIssuerSigned();

        assertThat(audit()).hasSize(1);

        String heldRefreshToken = session.withExclusiveGrant(live -> live.grant().refreshToken()).orElseThrow();
        assertThat(heldRefreshToken).isNotEqualTo(LIVE_REFRESH_TOKEN);
        assertThat(authorizationServer.accepts(heldRefreshToken)).isTrue();
        assertThat(authorizationServer.issuedForThisServer(session.currentToken().orElseThrow().value())).isTrue();
    }

    @Test
    void restoresTheSessionWhenTheRefreshRotatesTheRefreshTokenButIssuesNoAccessToken() {
        authorizationServer.rotating().omittingTheAccessTokenForTheOtherResource();
        servers.acceptingOnlyTokensForThisServer();

        assertThat(audit()).isEmpty();

        String heldRefreshToken = session.withExclusiveGrant(live -> live.grant().refreshToken()).orElseThrow();
        assertThat(authorizationServer.accepts(heldRefreshToken)).isTrue();
        assertThat(authorizationServer.issuedForThisServer(session.currentToken().orElseThrow().value())).isTrue();
        assertThat(infoLines()).anyMatch(line -> line.contains("refresh for another resource: ")
                && line.contains("did not issue a token"));
    }

    @Test
    void sendsTheRefreshTokenNowhereButTheSessionsOwnAuthorizationServer() {
        servers.acceptingEveryTokenTheIssuerSigned().grantingOnly("[\"authorization_code\"]");

        assertThat(audit("https://session-idp.test/")).isEmpty();

        assertThat(servers.scripted().sentTo(TOKEN_URL)).noneMatch(request ->
                request.bodyToString().contains("grant_type=refresh_token"));
        assertThat(infoLines()).anyMatch(line -> line.contains("is not on the origin of the one your session "
                + "signed in at (https://session-idp.test/)"));
        assertSessionUntouched();
    }

    @Test
    void doesNotJudgeARefreshedTokenThatAlsoCarriesAnotherAudience() {
        authorizationServer.addingAudience("mcp-api");
        servers.acceptingEveryTokenTheIssuerSigned().grantingOnly("[\"authorization_code\"]");

        assertThat(audit()).isEmpty();

        assertThat(infoLines()).anyMatch(line -> line.contains("also carries the audiences")
                && line.contains("mcp-api"));
    }

    @Test
    void doesNotJudgeASecondClientsAudienceWhenTheServersOwnTokenIsOpaque() {
        authorizationServer.refusingWith("invalid_target");
        servers.holdingAnOpaqueToken().acceptingForeignTokens()
                .issuingForeignTokenClaims("{\"iss\":\"" + ISSUER + "\",\"aud\":[\"mcp-api\"],\"client_id\":\"c2\"}");

        assertThat(audit()).isEmpty();

        assertThat(infoLines()).anyMatch(line -> line.contains("second client: the server's own token is opaque"));
    }

    @Test
    void reportsATokenForOnlyTheMadeUpResourceWhenTheServersOwnTokenIsOpaque() {
        servers.holdingAnOpaqueToken().acceptingEveryTokenTheIssuerSigned();

        assertThat(audit()).singleElement().satisfies(issue ->
                assertThat(issue.detail()).contains("refreshed your own sign-in"));
    }

    @Test
    void fallsBackToASecondClientWhenTheAuthorizationServerIgnoresTheResource() {
        authorizationServer.ignoringResource();
        servers.acceptingEveryTokenTheIssuerSigned();

        List<AuditIssue> issues = audit();

        assertThat(issues).singleElement().satisfies(issue ->
                assertThat(issue.detail()).contains("registered client c2"));
        assertThat(servers.scripted().sentTo(REGISTRATION_URL)).hasSize(1);
        assertSessionUntouched();
    }

    @Test
    void logsWhyWhenTheAuthorizationServerRefusesTheOtherResource() {
        authorizationServer.refusingWith("invalid_target");
        servers.acceptingOnlyTokensForThisServer();

        assertThat(audit()).isEmpty();

        assertThat(infoLines()).anyMatch(line -> line.contains("refresh for another resource: ")
                && line.contains("HTTP 400 invalid_target")
                && line.contains("; second client: the server refused the token issued for someone else"));
        assertSessionUntouched();
    }

    @Test
    void reportsAnOpaqueTokenWhoseIntrospectionNamesTheOtherResource() {
        authorizationServer.issuingOpaqueTokens();
        servers.introspecting().acceptingEveryTokenTheIssuerSigned();

        List<AuditIssue> issues = audit();
        assertThat(issues).singleElement().satisfies(issue ->
                assertThat(issue.detail()).contains("refreshed your own sign-in").contains("introspection"));
        assertThat(servers.scripted().sentTo(INTROSPECTION_URL)).singleElement().satisfies(introspection ->
                assertThat(introspection.bodyToString()).contains("token_type_hint=access_token"));
        assertThat(issues).singleElement().satisfies(issue ->
                assertThat(issue.requestResponses()).extracting(exchange -> exchange.request().url())
                        .containsExactly(MCP_URL, MCP_URL, TOKEN_URL, INTROSPECTION_URL, MCP_URL));
    }

    @Test
    void doesNotGuessTheAudienceOfAnOpaqueTokenWithoutIntrospection() {
        authorizationServer.issuingOpaqueTokens();
        servers.acceptingEveryTokenTheIssuerSigned().grantingOnly("[\"authorization_code\"]");

        assertThat(audit()).isEmpty();

        assertThat(infoLines()).anyMatch(line -> line.contains("is opaque")
                && line.contains("advertises no introspection endpoint"));
    }

    @Test
    void staysSilentWhenTheServerRefusesTheRefreshedTokenAndTheSecondClientsToken() {
        servers.acceptingOnlyTokensForThisServer();

        assertThat(audit()).isEmpty();

        assertThat(infoLines()).anyMatch(line -> line.contains(
                "refresh for another resource: the server refused the token issued for someone else; second client:"));
        assertSessionUntouched();
    }

    private void assertSessionUntouched() {
        assertThat(session.currentToken().orElseThrow().value()).isEqualTo(servers.primaryToken());
        assertThat(session.withExclusiveGrant(live -> live.grant().refreshToken())).contains(LIVE_REFRESH_TOKEN);
    }

    private List<AuditIssue> audit() {
        return audit(ISSUER);
    }

    private List<AuditIssue> audit(String sessionIssuer) {
        session = TestOAuthStrategies.authenticated(new TestOAuthStrategies.Login(URI.create(sessionIssuer),
                URI.create(MCP_URL), List.of("mcp:tools"), new TestOAuthStrategies.Client("primary", null, "none",
                RegistrationMode.DCR), servers.primaryToken(), LIVE_REFRESH_TOKEN, Instant.now().plusSeconds(3600),
                Clock.systemUTC()), authorizationServer.sessionRefreshes());
        OAuthTokenAudienceCheck check = new OAuthTokenAudienceCheck(() -> session, eventLog);
        assertThat(check.appliesTo(base())).isTrue();
        return check.audit(base(), servers.http());
    }

    private List<String> infoLines() {
        return eventLog.snapshot().stream().map(McpEventLog.LogEntry::message).toList();
    }

    private HttpRequestResponse base() {
        HttpRequest request = HttpRequest.httpRequestFromUrl(MCP_URL).withMethod("POST")
                .withHeader("Content-Type", "application/json")
                .withHeader("Authorization", "Bearer " + servers.primaryToken())
                .withBody("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}");
        return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}}"));
    }
}
