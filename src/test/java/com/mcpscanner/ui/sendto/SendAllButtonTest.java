package com.mcpscanner.ui.sendto;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.testutil.SwingTree;
import org.junit.jupiter.api.Test;

import javax.swing.JButton;
import javax.swing.JMenuItem;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class SendAllButtonTest {

    private final List<String> sent = new ArrayList<>();
    private List<String> shown = List.of("echo", "ping");
    private final SendToMenu sendTo = new SendToMenu(
            () -> List.of(SendToDestination.of("Alpha", (request, title) -> sent.add(title))),
            Optional::empty, message -> {}, SendToShortcuts::defaults);

    @Test
    void labelSaysItSendsWhatIsShown() {
        assertThat(button(new SendAllButton<String>("tool", () -> shown)).getText()).isEqualTo("Send all shown ▾");
    }

    @Test
    void dropdownSendsEveryShownItem() {
        SendAllButton<String> button = bound();
        shown = List.of("ping");

        ((JMenuItem) button.dropdown().orElseThrow().getComponent(0)).doClick();

        assertThat(sent).containsExactly("Tool: ping");
    }

    @Test
    void unboundOrEmptyOffersNoDropdown() {
        assertThat(new SendAllButton<String>("tool", () -> shown).dropdown()).isEmpty();
        shown = List.of();
        assertThat(bound().dropdown()).isEmpty();
    }

    private SendAllButton<String> bound() {
        SendAllButton<String> button = new SendAllButton<>("tool", () -> shown);
        button.bind(new SendToBinding<>(sendTo, name -> new SendToRequest("Tool: " + name, () -> mock(HttpRequest.class))),
                new SendAllMenu(sendTo, (batch, destination) -> true));
        return button;
    }

    private static JButton button(SendAllButton<?> sendAll) {
        return SwingTree.descendants(sendAll).stream()
                .filter(JButton.class::isInstance).map(JButton.class::cast).findFirst().orElseThrow();
    }
}
