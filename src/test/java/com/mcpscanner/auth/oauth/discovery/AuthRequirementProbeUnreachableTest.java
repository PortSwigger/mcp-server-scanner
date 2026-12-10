package com.mcpscanner.auth.oauth.discovery;

import org.junit.jupiter.api.Test;

import java.net.ConnectException;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class AuthRequirementProbeUnreachableTest {

    private static final URI CLOSED_PORT = URI.create("http://127.0.0.1:8999/mcp");

    @Test
    void aRefusedConnectionSaysNothingIsListeningAndDoesNotMentionTheAuthType() {
        ChallengeSender refused = resource -> {
            throw new IllegalStateException(new ConnectException("Connection refused"));
        };

        assertThat(reason(probe(refused), CLOSED_PORT))
                .isEqualTo("Nothing is listening at 127.0.0.1:8999 (the connection was refused) — check the endpoint");
    }

    @Test
    void burpsRefusalWithTheCauseOnlyInItsMessageIsRecognised() {
        ChallengeSender refused = resource -> {
            throw new RuntimeException("java.net.ConnectException: Connection refused");
        };

        assertThat(reason(probe(refused), CLOSED_PORT)).startsWith("Nothing is listening at 127.0.0.1:8999");
    }

    @Test
    void anUnknownHostSaysTheHostWasNotFound() {
        ChallengeSender unknown = resource -> {
            throw new RuntimeException(new UnknownHostException("mcp.nowhere.invalid"));
        };

        assertThat(reason(probe(unknown), URI.create("https://mcp.nowhere.invalid/mcp")))
                .isEqualTo("Host mcp.nowhere.invalid was not found — check the endpoint");
    }

    @Test
    void theDefaultPortIsNamedWhenTheEndpointOmitsIt() {
        ChallengeSender refused = resource -> {
            throw new RuntimeException(new ConnectException("Connection refused"));
        };

        assertThat(reason(probe(refused), URI.create("https://mcp.example.test/mcp")))
                .startsWith("Nothing is listening at mcp.example.test:443 ");
    }

    @Test
    void aServerThatStaysSilentStillSuggestsChoosingAnAuthType() {
        ChallengeSender silent = resource -> Optional.empty();

        assertThat(reason(probe(silent), CLOSED_PORT)).contains("choose an auth type manually");
    }

    private static AuthRequirementProbe probe(ChallengeSender sender) {
        return new AuthRequirementProbe(sender, sender, mock(OAuthMetadataDiscoverer.class));
    }

    private static String reason(AuthRequirementProbe probe, URI endpoint) {
        AuthRequirement requirement = probe.probe(endpoint, ChallengeStrategy.POST_THEN_STREAM_GET);
        assertThat(requirement).isInstanceOf(AuthRequirement.Unsupported.class);
        return ((AuthRequirement.Unsupported) requirement).reason();
    }
}
