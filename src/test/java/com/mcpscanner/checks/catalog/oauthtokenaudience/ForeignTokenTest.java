package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.shared.oauth.GrantedToken;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class ForeignTokenTest {

    @Test
    void altersOneCharacterInTheMiddleOfTheSignatureOnly() {
        assertThat(token("aGVhZA.Ym9keQ.c2lnbmF0dXJl").altered()).contains("aGVhZA.Ym9keQ.c2lnbmA0dXJl");
    }

    @Test
    void altersAnACharacterToB() {
        assertThat(token("h.b.xyAzw").altered()).contains("h.b.xyBzw");
    }

    @Test
    void altersAnOpaqueTokenInItsMiddle() {
        assertThat(token("opaque-1").altered()).contains("opaqAe-1");
    }

    @Test
    void cannotAlterATokenWithAnEmptySignature() {
        assertThat(token("aGVhZA.Ym9keQ.").altered()).isEmpty();
    }

    private static ForeignToken token(String value) {
        return new ForeignToken("c2", new GrantedToken(value, mock(HttpRequestResponse.class)),
                new Provenance("obtained"), Optional.of(List.of()), List.of());
    }
}
