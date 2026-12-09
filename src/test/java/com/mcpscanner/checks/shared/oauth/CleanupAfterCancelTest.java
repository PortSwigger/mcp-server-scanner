package com.mcpscanner.checks.shared.oauth;

import com.mcpscanner.http.CancellableHttp;
import com.mcpscanner.http.CancelledScanSend;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;

import static com.mcpscanner.checks.shared.oauth.ScriptedHttp.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CleanupAfterCancelTest {

    private static final String MANAGED = "https://auth.example.com/register/c1";
    private static final String METADATA = "https://auth.example.com/.well-known/oauth-authorization-server";

    private ScriptedHttp target;
    private OAuthHttp cancelled;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        target = new ScriptedHttp().on("DELETE", MANAGED, status(204)).on("GET", METADATA, status(200));
        cancelled = new OAuthHttp(new CancellableHttp(target.http(), () -> true));
    }

    @Test
    void aRegisteredClientIsStillDeletedAfterTheScanIsCancelled() {
        boolean deleted = new ClientDeleter(cancelled).delete(new ClientManagement(URI.create(MANAGED), "rat"));

        assertThat(deleted).isTrue();
        assertThat(target.sentUrls()).containsExactly(MANAGED);
    }

    @Test
    void aProbeIsNotSentAfterTheScanIsCancelled() {
        assertThatThrownBy(() -> cancelled.getJson(URI.create(METADATA))).isInstanceOf(CancelledScanSend.class);

        assertThat(target.sent()).isEmpty();
    }
}
