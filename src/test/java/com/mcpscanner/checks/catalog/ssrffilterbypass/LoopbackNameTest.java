package com.mcpscanner.checks.catalog.ssrffilterbypass;

import com.mcpscanner.checks.shared.collaborator.FakeCollaborator;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class LoopbackNameTest {

    @Test
    void namesLoopbackByEveryAliasAStandardHostsFileGivesIt() {
        assertThat(LoopbackName.values()).extracting(LoopbackName::loopbackHost)
                .containsExactly("localhost", "localhost.", "ip6-localhost", "ip6-loopback");
    }

    @Test
    void aimsItsControlAtTheCollaboratorPayloadHostName() {
        assertThat(LoopbackName.IP6_LOCALHOST.controlHost(
                new CollaboratorTarget(Ipv4Literal.LOOPBACK, FakeCollaborator.payload("abc123"))))
                .isEqualTo("abc123." + FakeCollaborator.DOMAIN);
    }
}
