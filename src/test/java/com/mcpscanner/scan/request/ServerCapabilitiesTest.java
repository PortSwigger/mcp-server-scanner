package com.mcpscanner.scan.request;

import com.mcpscanner.mcp.capability.GatedMethod;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class ServerCapabilitiesTest {

    private static final GatedMethod SUBSCRIPTION = GatedMethod.RESOURCE_SUBSCRIPTION;

    @Test
    void nullCapabilityValuesAreTreatedAsNotAdvertised() {
        Map<String, Object> advertised = new HashMap<>();
        advertised.put("logging", null);
        advertised.put("tools", Map.of());

        ServerCapabilities capabilities = new ServerCapabilities(advertised);

        assertThat(capabilities.advertises("tools")).isTrue();
        assertThat(capabilities.advertises("logging")).isFalse();
    }

    @Test
    void subscriptionNeedsAnExplicitTrueFlag() {
        assertThat(new ServerCapabilities(Map.of("resources", Map.of("subscribe", true)))
                .offers(SUBSCRIPTION)).isTrue();
        assertThat(new ServerCapabilities(Map.of("resources", Map.of("subscribe", "yes")))
                .offers(SUBSCRIPTION)).isFalse();
        assertThat(new ServerCapabilities(Map.of("resources", Map.of())).offers(SUBSCRIPTION)).isFalse();
        assertThat(ServerCapabilities.none().offers(SUBSCRIPTION)).isFalse();
    }

    @Test
    void aMethodThatAnsweredWithoutBeingAdvertisedIsOfferedButStillNotAdvertised() {
        ServerCapabilities capabilities = new ServerCapabilities(Map.of(), Set.of(GatedMethod.LOGGING));

        assertThat(capabilities.offers(GatedMethod.LOGGING)).isTrue();
        assertThat(capabilities.offers(GatedMethod.COMPLETION)).isFalse();
        assertThat(capabilities.advertises("logging")).isFalse();
    }

    @Test
    void nullMapMeansNothingAdvertised() {
        assertThat(new ServerCapabilities(null).advertised()).isEmpty();
    }
}
