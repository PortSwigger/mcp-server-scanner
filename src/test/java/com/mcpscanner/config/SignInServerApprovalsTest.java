package com.mcpscanner.config;

import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.PersistedObject;
import com.mcpscanner.testutil.InMemoryPersistedObject;
import com.mcpscanner.testutil.InMemoryPreferences;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class SignInServerApprovalsTest {

    private final PersistedObject project = InMemoryPersistedObject.create();
    private final SignInServerApprovals approvals = approvals();

    private SignInServerApprovals approvals() {
        return new SignInServerApprovals(new ExtensionConfigStore(project, new InMemoryPreferences(),
                mock(Logging.class)));
    }

    @Test
    void approvesNothingByDefault() {
        assertThat(approvals.approved()).isEmpty();
        assertThat(approvals.approves("login.example.com")).isFalse();
    }

    @Test
    void anApprovedHostIsSavedInTheProjectByNameAlone() {
        approvals.approve("Login.Example.com");

        assertThat(approvals().approves("login.example.com")).isTrue();
        assertThat(project.getString(SettingKey.OAUTH_CONSENT_APPROVED_HOSTS.key())).isEqualTo("login.example.com");
        assertThat(SettingKey.OAUTH_CONSENT_APPROVED_HOSTS.scope()).isEqualTo(SettingScope.PROJECT_ONLY);
    }

    @Test
    void keepsEveryApprovedHost() {
        approvals.approve("b.example.com");
        approvals.approve("a.example.com");

        assertThat(approvals().approved()).containsExactly("a.example.com", "b.example.com");
    }

    @Test
    void remembersTheLastRefusedHostUntilItIsApproved() {
        approvals.refused("idp.example.net");

        assertThat(approvals.awaitingApproval()).contains("idp.example.net");

        approvals.approve("idp.example.net");

        assertThat(approvals.awaitingApproval()).isEmpty();
    }

    @Test
    void tellsListenersWhenApprovalsOrRefusalsChange() {
        AtomicInteger changes = new AtomicInteger();
        approvals.addListener(changes::incrementAndGet);

        approvals.refused("idp.example.net");
        approvals.approve("idp.example.net");

        assertThat(changes).hasValue(2);
    }

    @Test
    void ignoresABlankHost() {
        approvals.approve(" ");
        approvals.refused(null);

        assertThat(approvals.approved()).isEmpty();
        assertThat(approvals.awaitingApproval()).isEmpty();
    }
}
