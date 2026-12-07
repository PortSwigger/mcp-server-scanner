package com.mcpscanner.ui.sendto;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class SendAllPromptTest {

    private final List<String> asked = new ArrayList<>();
    private boolean answer;

    @Test
    void sendsUpToTheLimitWithoutAsking() {
        assertThat(prompt().allows(batchOf(SendAllPrompt.MOST_WITHOUT_ASKING), "Repeater")).isTrue();
        assertThat(asked).isEmpty();
    }

    @Test
    void asksAboveTheLimitNamingTheCountAndDestination() {
        answer = true;

        boolean allowed = prompt().allows(batchOf(SendAllPrompt.MOST_WITHOUT_ASKING + 1), "Repeater");

        assertThat(allowed).isTrue();
        assertThat(asked).containsExactly("Send " + (SendAllPrompt.MOST_WITHOUT_ASKING + 1) + " tools to Repeater?");
    }

    @Test
    void declinedPromptSendsNothing() {
        assertThat(prompt().allows(batchOf(SendAllPrompt.MOST_WITHOUT_ASKING + 1), "Intruder")).isFalse();
    }

    private SendAllPrompt prompt() {
        return new SendAllPrompt((DialogShell<Boolean> shell) -> {
            asked.add(shell.title());
            return answer;
        });
    }

    private static SendAllBatch batchOf(int count) {
        return new SendAllBatch("tool",
                Collections.nCopies(count, new SendToRequest("Tool: echo", () -> mock(HttpRequest.class))));
    }
}
