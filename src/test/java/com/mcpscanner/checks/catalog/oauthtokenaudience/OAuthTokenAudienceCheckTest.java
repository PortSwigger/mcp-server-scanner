package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.auth.BearerTokenAuthStrategy;
import com.mcpscanner.checks.api.SignedInConsent;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.AUTHORIZATION_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.CLIENT_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.FOREIGN_REFRESH_TOKEN;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.SESSION_COOKIE;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.MCP_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.REGISTRATION_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.REVOCATION_URL;
import static com.mcpscanner.checks.catalog.oauthtokenaudience.AudienceServers.TOKEN_URL;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OAuthTokenAudienceCheckTest {

    private static final String CODE_GRANT_ONLY = "[\"authorization_code\"]";

    private final McpEventLog eventLog = new McpEventLog(null);
    private AudienceServers servers;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        servers = new AudienceServers();
    }

    @Test
    void reportsATokenIssuedToAnotherClientThatTheServerAccepts() {
        servers.acceptingForeignTokens();

        List<AuditIssue> issues = audit();

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo(OAuthTokenAudienceIssues.NAME);
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(issue.detail()).contains("c2").contains("primary");
            assertThat(issue.requestResponses()).extracting(exchange -> exchange.request().url())
                    .containsExactly(MCP_URL, MCP_URL, TOKEN_URL, MCP_URL);
            assertThat(issue.requestResponses().get(3).request().headerValue("Authorization"))
                    .isEqualTo("Bearer " + servers.foreignToken());
        });
        assertCleanedUp();
    }

    @Test
    void staysSilentWhenTheServerRefusesTheOtherClientsToken() {
        assertThat(audit()).isEmpty();
        assertCleanedUp();
    }

    @Test
    void skipsATokenWhoseAudienceNamesThisServer() {
        servers.acceptingForeignTokens().issuingForeignTokenClaims(
                "{\"iss\":\"https://idp.test/\",\"aud\":[\"" + MCP_URL + "\"],\"client_id\":\"c2\"}");

        assertThat(audit()).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("audience names this server"));
        assertCleanedUp();
    }

    @Test
    void skipsATokenThatSharesAnAudienceWithTheHeldToken() {
        String sharedAudience = "\"iss\":\"https://idp.test/\",\"aud\":[\"api://default\"]";
        servers.holdingTokenClaims("{" + sharedAudience + ",\"client_id\":\"primary\"}").acceptingForeignTokens()
                .issuingForeignTokenClaims("{" + sharedAudience + ",\"client_id\":\"c2\"}");

        assertThat(audit()).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("audience the server's own token also carries"));
        assertCleanedUp();
    }

    @Test
    void skipsAServerThatAcceptsATokenWithAnAlteredSignature() {
        servers.acceptingEveryJwt();

        assertThat(audit()).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("altered signature"));
        assertCleanedUp();
    }

    @Test
    void staysSilentWhenTheServerAcceptsTheOtherTokenOnlyOnce() {
        servers.acceptingForeignTokensOnce();

        assertThat(audit()).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("accepted the other token once but not on the "
                + "confirmation"));
        assertCleanedUp();
    }

    @Test
    void skipsAnUnsignedTokenItCannotAlter() {
        servers.acceptingForeignTokens().issuingForeignTokenWithoutSignature();

        assertThat(audit()).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("carries no signature"));
        assertCleanedUp();
    }

    @Test
    void registersNothingWhenTheServerDoesNotRefuseAnonymousCalls() {
        servers.acceptingAnonymousCalls();

        assertThat(audit()).isEmpty();
        assertThat(servers.scripted().sentTo(REGISTRATION_URL)).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("no baseline"));
    }

    @Test
    void registersNothingWhenTheAuthorizationServerOffersNoClientCredentialsGrant() {
        servers.acceptingForeignTokens().grantingOnly(CODE_GRANT_ONLY);

        assertThat(audit()).isEmpty();
        assertThat(servers.scripted().sentTo(REGISTRATION_URL)).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("client_credentials")
                && line.contains("Test OAuth consent with my sign-in' is off"));
    }

    @Test
    void reportsATokenIssuedToASecondClientAuthorizedWithTheSignedInSession() {
        servers.acceptingForeignTokens().grantingOnly(CODE_GRANT_ONLY);

        List<AuditIssue> issues = audit(SignedInSessionStub.signedIn());

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.detail()).contains("authorization_code grant").contains("cookie jar");
            assertThat(issue.requestResponses().get(3).request().headerValue("Authorization"))
                    .isEqualTo("Bearer " + servers.foreignToken());
        });
        assertThat(servers.scripted().sentTo(AUTHORIZATION_URL)).singleElement().satisfies(authorization -> {
            assertThat(authorization.headerValue("Cookie")).isEqualTo(SESSION_COOKIE);
            assertThat(authorization.url()).doesNotContain("resource=");
        });
        assertThat(servers.scripted().sentTo(TOKEN_URL)).singleElement().satisfies(redemption ->
                assertThat(redemption.bodyToString()).contains("grant_type=authorization_code")
                        .doesNotContain("resource="));
        assertCleanedUp();
    }

    @Test
    void revokesTheSecondClientsRefreshTokenBeforeItsAccessTokenWhenTheClientCannotBeDeleted() {
        servers.acceptingForeignTokens().grantingOnly(CODE_GRANT_ONLY).issuingRefreshTokens()
                .withoutClientManagement();

        assertThat(audit(SignedInSessionStub.signedIn())).singleElement().satisfies(issue ->
                assertThat(issue.detail()).contains("revoked 2 of the 2 tokens")
                        .contains("deleted 0 of the 1 clients"));
        assertThat(servers.scripted().sentTo(REVOCATION_URL)).extracting(HttpRequest::bodyToString).satisfiesExactly(
                first -> assertThat(first).contains("token=" + FOREIGN_REFRESH_TOKEN)
                        .contains("token_type_hint=refresh_token"),
                second -> assertThat(second).contains("token=" + servers.foreignToken())
                        .contains("token_type_hint=access_token"));
        assertThat(servers.scripted().sentTo(CLIENT_URL)).isEmpty();
    }

    @Test
    void saysWhichTokensWereLeftLiveWhenRevocationIsRefused() {
        servers.acceptingForeignTokens().issuingRefreshTokens().refusingRevocation();

        assertThat(audit()).singleElement().satisfies(issue ->
                assertThat(issue.detail()).contains("revoked 0 of the 2 tokens").contains("deleted 1 of the 1 clients")
                        .doesNotContain("The token was revoked"));
        assertThat(infoLines()).anyMatch(line -> line.contains("2 OAuth token(s) (refresh_token, access_token) left live"));
    }

    @Test
    void deletesTheSecondClientWhenARevocationSendThrows() {
        servers.acceptingForeignTokens().failingSendsTo(REVOCATION_URL);

        assertThatThrownBy(this::audit).hasMessageContaining(REVOCATION_URL);
        assertThat(servers.scripted().sentTo(CLIENT_URL)).singleElement().satisfies(deletion ->
                assertThat(deletion.method()).isEqualTo("DELETE"));
    }

    @Test
    void keepsTheFirstFailureWhenCleanupAlsoThrows() {
        servers.acceptingForeignTokens().failingSendsTo(TOKEN_URL).failingSendsTo(CLIENT_URL);

        assertThatThrownBy(this::audit).hasMessageContaining(TOKEN_URL)
                .satisfies(failure -> assertThat(failure.getSuppressed()).singleElement()
                        .satisfies(cleanup -> assertThat(cleanup).hasMessageContaining(CLIENT_URL)));
    }

    @Test
    void logsWhyWhenTheAuthorizationServerAsksConsentForTheSecondClient() {
        servers.acceptingForeignTokens().grantingOnly(CODE_GRANT_ONLY).askingConsent();

        assertThat(audit(SignedInSessionStub.signedIn())).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("consent or sign-in page")
                && line.contains("a scan never opens a browser"));
        assertThat(servers.scripted().sentTo(TOKEN_URL)).isEmpty();
        assertThat(servers.scripted().sentTo(CLIENT_URL)).singleElement().satisfies(deletion ->
                assertThat(deletion.method()).isEqualTo("DELETE"));
    }

    @Test
    void registersNothingForASignInAtAnUnapprovedAuthorizationServer() {
        servers.acceptingForeignTokens().grantingOnly(CODE_GRANT_ONLY);

        assertThat(audit(new SignedInSessionStub(false, true))).isEmpty();
        assertThat(servers.scripted().sentTo(REGISTRATION_URL)).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("you have not approved it"));
    }

    @Test
    void registersNothingWithoutASignedInSession() {
        servers.acceptingForeignTokens().grantingOnly(CODE_GRANT_ONLY);

        assertThat(audit(new SignedInSessionStub(true, false))).isEmpty();
        assertThat(servers.scripted().sentTo(REGISTRATION_URL)).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("no signed-in session for idp.test"));
    }

    @Test
    void sendsNothingWithoutAHeldBearerToken() {
        OAuthTokenAudienceCheck check = new OAuthTokenAudienceCheck(() -> new BearerTokenAuthStrategy(""), eventLog);

        assertThat(check.appliesTo(base())).isFalse();
    }

    private List<AuditIssue> audit() {
        return audit(SignedInConsent.OPTED_OUT);
    }

    private List<AuditIssue> audit(SignedInConsent consent) {
        OAuthTokenAudienceCheck check = new OAuthTokenAudienceCheck(
                () -> new BearerTokenAuthStrategy(servers.primaryToken()), eventLog, consent);
        assertThat(check.appliesTo(base())).isTrue();
        return check.audit(base(), servers.http());
    }

    private void assertCleanedUp() {
        assertThat(servers.scripted().sentTo(REVOCATION_URL)).singleElement().satisfies(revocation ->
                assertThat(revocation.bodyToString()).contains("token=" + servers.foreignToken()));
        assertThat(servers.scripted().sentTo(CLIENT_URL)).singleElement().satisfies(deletion ->
                assertThat(deletion.method()).isEqualTo("DELETE"));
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
