package com.mcpscanner.signedin;

import burp.api.montoya.logging.Logging;
import com.mcpscanner.config.ExtensionConfigStore;
import com.mcpscanner.config.SignInServerApprovals;
import com.mcpscanner.testutil.InMemoryPersistedObject;
import com.mcpscanner.testutil.InMemoryPreferences;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class ConnectSignInApprovalsTest {

    private final SignInServerApprovals approvals = new SignInServerApprovals(
            new ExtensionConfigStore(InMemoryPersistedObject.create(), new InMemoryPreferences(), mock(Logging.class)));

    @Test
    void aConnectSignInApprovesTheAuthorizationServerTheTesterSignedInTo() {
        new ConnectSignInApprovals(approvals).signedIn(ConnectSignInsTest.signIn("client-1"));

        assertThat(approvals.approved()).containsExactly("auth.example.com");
    }
}
