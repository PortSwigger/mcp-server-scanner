package com.mcpscanner.checks.catalog.oauthtokenaudience;

import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ServerAudienceTest {

    private static final ServerAudience SERVER = new ServerAudience(URI.create("https://mcp.test/mcp"),
            URI.create("https://mcp.test/mcp"));
    private static final URI MADE_UP = MadeUpResource.IDENTIFIER;

    @Test
    void isNamedByTheResourceTheEndpointOrTheOriginSpelledAnyEquivalentWay() {
        assertThat(List.of("https://mcp.test/mcp", "https://mcp.test/mcp/", "HTTPS://MCP.TEST/mcp",
                "https://mcp.test:443/mcp", "https://mcp.test", "https://mcp.test:443/"))
                .allSatisfy(audience -> assertThat(SERVER.namedBy(List.of(audience))).as(audience).isTrue());
    }

    @Test
    void isNotNamedByAnotherPathPortSchemeOrHost() {
        assertThat(List.of("https://mcp.test/MCP", "https://mcp.test/mcp2", "https://mcp.test:8443/mcp",
                "http://mcp.test/mcp", "https://other.test/mcp", "mcp-api", "https://mcp.test/mcp?tenant=2"))
                .allSatisfy(audience -> assertThat(SERVER.namedBy(List.of(audience))).as(audience).isFalse());
    }

    @Test
    void namesTheMadeUpResourceSpelledAnyEquivalentWay() {
        assertThat(ServerAudience.names(List.of("mcp-api",
                "HTTPS://Other-Resource.mcp-scanner.invalid:443/mcp/"), MADE_UP)).isTrue();
        assertThat(ServerAudience.names(List.of("https://other-resource.mcp-scanner.invalid/mcp2"), MADE_UP))
                .isFalse();
    }

    @Test
    void namesOnlyTheMadeUpResourceWhenEveryAudienceIsIt() {
        assertThat(ServerAudience.namesOnly(List.of(MADE_UP.toString(), MADE_UP + "/"), MADE_UP)).isTrue();
        assertThat(ServerAudience.namesOnly(List.of(MADE_UP.toString(), "mcp-api"), MADE_UP)).isFalse();
        assertThat(ServerAudience.namesOnly(List.of(), MADE_UP)).isFalse();
    }

    @Test
    void comparesAudiencesThatAreNotUrisExactly() {
        assertThat(ServerAudience.names(List.of("mcp-api"), URI.create("mcp-api"))).isTrue();
        assertThat(ServerAudience.names(List.of("MCP-API"), URI.create("mcp-api"))).isFalse();
    }
}
