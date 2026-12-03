package com.mcpscanner.identity.discovery;

import com.mcpscanner.auth.AuthStrategy;
import com.mcpscanner.auth.BearerTokenAuthStrategy;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.crossidentity.SyntheticPrincipals;
import com.mcpscanner.client.McpServerConfig;
import com.mcpscanner.client.PrimaryConnection;
import com.mcpscanner.client.RecordedCatalog;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.core.connection.ConnectionAuthException;
import com.mcpscanner.core.connection.RecoveryResult;
import com.mcpscanner.identity.IdentityRegistry;
import com.mcpscanner.identity.IdentityStore;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.testutil.InMemoryPersistedObject;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DiscoveryRefusalTest {

    private static final AuthStrategy PRIMARY_AUTH = new BearerTokenAuthStrategy("alice");

    private final IdentityListings listings = new IdentityListings();
    private final McpEventLog eventLog = new McpEventLog(null);

    @Test
    void aRefusedSignInIsGivenInTheTestersWordsWithoutTheInternalRecoveryState() {
        discoverRefusing(RecoveryResult.STOP);

        assertThat(listings.outcome(Principal.ANONYMOUS_ID)).hasValueSatisfying(outcome ->
                assertThat(((DiscoveryOutcome.Failed) outcome).reason())
                        .isEqualTo("the server refused its credentials").doesNotContain("STOP"));
    }

    @Test
    void theServerRefusingNoCredentialIsExpectedSoItIsNotAWarning() {
        discoverRefusing(RecoveryResult.STOP);

        assertThat(eventLog.snapshot()).filteredOn(entry -> entry.message().contains("\"" + Principal.ANONYMOUS_NAME + "\""))
                .isNotEmpty().allSatisfy(entry -> assertThat(entry.level()).isNotEqualTo(McpEventLog.Level.WARN));
    }

    @Test
    void anInteractiveSignInRequestIsNamedAsSuch() {
        assertThat(DiscoveryFailure.of(new IllegalStateException("x",
                new ConnectionAuthException(RecoveryResult.APPROVAL_REQUIRED))).reason())
                .isEqualTo("the server asks for an interactive sign-in");
    }

    @Test
    void anyOtherFailureKeepsItsMessage() {
        assertThat(DiscoveryFailure.of(new IllegalStateException("connect timed out")).reason())
                .isEqualTo("connect timed out");
    }

    private void discoverRefusing(RecoveryResult result) {
        IdentityRegistry registry = new IdentityRegistry(new IdentityStore(InMemoryPersistedObject.configStore(),
                McpEventLog.noop()));
        IdentityDiscoveryService service = new IdentityDiscoveryService(registry, config -> refuse(config, result),
                listings, Runnable::run, eventLog, new SyntheticPrincipals(() -> PRIMARY_AUTH));
        service.start();
        service.onPrimaryConnected(new PrimaryConnection("http://127.0.0.1:9/mcp", TransportType.SSE,
                IdentityDiscoveryServiceTest.catalog("search"), List.of()));
        service.withSyntheticListings().discoverMissing();
    }

    private static RecordedCatalog refuse(McpServerConfig config, RecoveryResult result) {
        throw new IllegalStateException("Failed to establish scanner session for " + config.endpoint(),
                new ConnectionAuthException(result));
    }
}
