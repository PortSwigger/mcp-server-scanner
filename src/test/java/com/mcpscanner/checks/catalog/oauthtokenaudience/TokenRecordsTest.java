package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.shared.auth.JwtClaims;
import com.mcpscanner.checks.shared.oauth.GrantedToken;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class TokenRecordsTest {

    private static final String TOKEN = AudienceServers.jwt(AudienceServers.FOREIGN_CLAIMS);

    @Test
    void printsNoLiveToken() {
        GrantedToken granted = new GrantedToken(TOKEN, mock(HttpRequestResponse.class));
        HeldBearer held = new HeldBearer(TOKEN, JwtClaims.of(TOKEN));
        ForeignToken foreign = new ForeignToken("c2", granted, new Provenance("obtained"), Optional.of(List.of()),
                List.of());

        assertThat(List.of(granted.toString(), held.toString(), foreign.toString()))
                .allSatisfy(printed -> assertThat(printed).doesNotContain(TOKEN).contains("redacted"));
    }
}
