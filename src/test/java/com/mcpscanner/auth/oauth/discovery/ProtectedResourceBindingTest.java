package com.mcpscanner.auth.oauth.discovery;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;

import static org.assertj.core.api.Assertions.assertThat;

class ProtectedResourceBindingTest {

    private static final URI SSE_ENDPOINT = URI.create("http://127.0.0.1:8000/sse");
    private static final URI SUFFIXED_PRM = URI.create("http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp");
    private static final URI ROOT_PRM = URI.create("http://127.0.0.1:8000/.well-known/oauth-protected-resource");

    @Test
    void acceptsAResourceThatIsTheMcpEndpointItself() {
        assertThat(ProtectedResourceBinding.accepts(resource("http://127.0.0.1:8000/sse"), ROOT_PRM, SSE_ENDPOINT))
                .isTrue();
    }

    @Test
    void acceptsTheResourceTheFetchedMetadataUrlWasBuiltForWhenItSharesTheEndpointOrigin() {
        assertThat(ProtectedResourceBinding.accepts(resource("http://127.0.0.1:8000/mcp"), SUFFIXED_PRM, SSE_ENDPOINT))
                .isTrue();
    }

    @Test
    void keepsTheQueryOfTheFetchedMetadataUrlInTheResourceItNames() {
        URI prm = URI.create("http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp?tenant=a");

        assertThat(ProtectedResourceBinding.accepts(resource("http://127.0.0.1:8000/mcp?tenant=a"), prm, SSE_ENDPOINT))
                .isTrue();
        assertThat(ProtectedResourceBinding.accepts(resource("http://127.0.0.1:8000/mcp"), prm, SSE_ENDPOINT))
                .isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1:8000", "http://127.0.0.1:8000/"})
    void theRootMetadataUrlNamesTheEndpointOrigin(String origin) {
        assertThat(ProtectedResourceBinding.accepts(resource(origin), ROOT_PRM, SSE_ENDPOINT)).isTrue();
    }

    @ParameterizedTest
    @CsvSource({
            "http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp, http://127.0.0.1:8000/other",
            "http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp, http://127.0.0.1:8000/mcp/",
            "http://127.0.0.1:8000/.well-known/oauth-protected-resource, http://127.0.0.1:8000/mcp",
            "http://127.0.0.1:8000/prm/mcp, http://127.0.0.1:8000/mcp",
            "http://127.0.0.1:8000/.well-known/oauth-protected-resourcex/mcp, http://127.0.0.1:8000/x/mcp"
    })
    void rejectsAResourceTheFetchedMetadataUrlWasNotBuiltFor(String prm, String resource) {
        assertThat(ProtectedResourceBinding.accepts(resource(resource), URI.create(prm), SSE_ENDPOINT)).isFalse();
    }

    @ParameterizedTest
    @CsvSource({
            "http://other.example:8000/.well-known/oauth-protected-resource/mcp, http://other.example:8000/mcp",
            "http://127.0.0.1:9000/.well-known/oauth-protected-resource/mcp, http://127.0.0.1:9000/mcp",
            "https://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp, https://127.0.0.1:8000/mcp"
    })
    void rejectsASelfConsistentResourceOnAnotherOrigin(String prm, String resource) {
        assertThat(ProtectedResourceBinding.accepts(resource(resource), URI.create(prm), SSE_ENDPOINT)).isFalse();
    }

    @Test
    void rejectsEverythingWithoutAnMcpEndpoint() {
        assertThat(ProtectedResourceBinding.accepts(resource("http://127.0.0.1:8000/mcp"), SUFFIXED_PRM, null))
                .isFalse();
    }

    private static JsonNode resource(String value) {
        return MetadataParsers.parseJsonObject("{\"resource\":\"" + value + "\"}").orElseThrow();
    }
}
