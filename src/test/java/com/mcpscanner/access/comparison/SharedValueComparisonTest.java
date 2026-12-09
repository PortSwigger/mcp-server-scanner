package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.checks.api.OwnedObjects;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.checks.api.crossidentity.FakeReply;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Optional;

import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.argument;
import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.principal;
import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.toolCall;
import static org.assertj.core.api.Assertions.assertThat;

class SharedValueComparisonTest {

    private static final HttpRequest GET_PRODUCT = toolCall("get_product", "{\"productId\":\"1\"}", "A");

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @Test
    void aPeerGettingTheSameSharedProductIsNoPossibleLeak() {
        Principal owner = new Principal(Principal.PRIMARY_ID, Principal.PRIMARY_NAME, PrincipalRole.PRIMARY,
                () -> Map.of("Authorization", "Bearer A"), Optional.empty(),
                new OwnedObjects(Map.of(), Map.of(), Map.of("productId", "1")), null);

        var run = ComparisonHarness.withPeerB().owner(owner).ledger(new RecordingLedger().replayingReads())
                .run(request -> principal(request) != null && "1".equals(argument(request, "productId"))
                        ? FakeReply.data("{\"id\":1,\"name\":\"Lamp\"}") : FakeReply.toolError("not found"),
                        GET_PRODUCT);

        assertThat(run.issues()).isEmpty();
        assertThat(run.ledger().findingsOf("b")).isEmpty();
        assertThat(run.decisions()).contains("peer_replay:no_object_selector");
    }
}
