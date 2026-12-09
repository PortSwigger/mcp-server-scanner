package com.mcpscanner.auth;

import burp.api.montoya.http.HttpService;
import com.mcpscanner.mcp.HttpOrigin;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class OriginBoundAuthTest {

    private final AuthStrategy held = () -> Map.of("Authorization", "Bearer connected-secret");
    private final AuthStrategy bound = new OriginBoundAuth(() -> held,
            () -> Set.of(new HttpOrigin("https", "connected.example", 443))).get();

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void theConnectedOriginGetsTheHeldCredential() {
        HttpService connected = HttpService.httpService("Connected.example", 443, true);

        assertThat(bound.heldFor(connected)).isTrue();
        assertThat(bound.toward(connected).headers()).containsEntry("Authorization", "Bearer connected-secret");
    }

    @Test
    void anotherSchemeHostOrPortGetsNoCredential() {
        assertThat(Set.of(HttpService.httpService("connected.example", 443, false),
                HttpService.httpService("other.example", 443, true),
                HttpService.httpService("connected.example", 8443, true)))
                .allSatisfy(target -> {
                    assertThat(bound.heldFor(target)).isFalse();
                    assertThat(bound.toward(target).headers()).isEmpty();
                    assertThat(bound.toward(target).refreshGrantStore()).isEmpty();
                });
    }
}
