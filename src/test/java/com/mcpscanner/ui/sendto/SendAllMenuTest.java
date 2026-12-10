package com.mcpscanner.ui.sendto;

import burp.api.montoya.http.message.requests.HttpRequest;
import org.junit.jupiter.api.Test;

import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class SendAllMenuTest {

    private final List<String> sent = new ArrayList<>();
    private final List<String> errors = new ArrayList<>();
    private final List<String> asked = new ArrayList<>();
    private final List<String> progress = new ArrayList<>();
    private final List<Runnable> queued = new ArrayList<>();
    private Executor background = Runnable::run;
    private Optional<String> unavailableReason = Optional.empty();
    private boolean confirms = true;
    private List<SendToDestination> destinations = List.of(
            SendToDestination.of("Alpha", (request, title) -> sent.add("Alpha:" + title)),
            SendToDestination.of("Beta", (request, title) -> sent.add("Beta:" + title)));

    @Test
    void offersEveryDestinationNamingHowManyItemsGo() {
        assertThat(texts(menu().popupFor(batch("echo", "ping"), this::recordProgress)))
                .containsExactly("Send 2 tools to Alpha", "Send 2 tools to Beta");
    }

    @Test
    void leavesOutADestinationThatKeepsOnlyOneItemSoNoBatchIsSilentlyLost() {
        destinations = List.of(SendToDestination.of("Alpha", (request, title) -> sent.add(title)),
                SendToDestination.singleSlot("Decoder", (request, title) -> sent.add(title)));

        assertThat(texts(menu().popupFor(batch("echo", "ping"), this::recordProgress))).containsExactly("Send 2 tools to Alpha");
    }

    @Test
    void sendsEveryRequestInOrderWithItsOwnTitle() {
        item(menu().popupFor(batch("echo", "ping", "list"), this::recordProgress), 1).doClick();

        assertThat(sent).containsExactly("Beta:Tool: echo", "Beta:Tool: ping", "Beta:Tool: list");
    }

    @Test
    void sendsOffTheCallingThreadSoBurpsPerItemCostDoesNotFreezeItsUi() {
        background = queued::add;

        item(menu().popupFor(batch("echo", "ping"), this::recordProgress), 0).doClick();

        assertThat(sent).isEmpty();
        queued.forEach(Runnable::run);
        assertThat(sent).containsExactly("Alpha:Tool: echo", "Alpha:Tool: ping");
    }

    @Test
    void reportsProgressFromNoneSentToAllSent() {
        item(menu().popupFor(batch("echo", "ping", "list"), this::recordProgress), 0).doClick();

        assertThat(progress).containsExactly("0/3", "1/3", "2/3", "3/3");
    }

    @Test
    void aFailedItemStillCountsTowardsProgress() {
        destinations = List.of(SendToDestination.of("Alpha", (request, title) -> {
            throw new IllegalStateException("nope");
        }));

        item(menu().popupFor(batch("echo", "ping"), this::recordProgress), 0).doClick();

        assertThat(progress).containsExactly("0/2", "1/2", "2/2");
    }

    @Test
    void stopsBetweenItemsWhenItsThreadIsInterruptedByUnload() {
        destinations = List.of(SendToDestination.of("Alpha", (request, title) -> {
            sent.add(title);
            Thread.currentThread().interrupt();
        }));

        try {
            item(menu().popupFor(batch("echo", "ping", "list"), this::recordProgress), 0).doClick();
        } finally {
            Thread.interrupted();
        }

        assertThat(sent).containsExactly("Tool: echo");
    }

    @Test
    void declinedConfirmationShowsNoProgress() {
        confirms = false;

        item(menu().popupFor(batch("echo", "ping"), this::recordProgress), 0).doClick();

        assertThat(progress).isEmpty();
    }

    @Test
    void asksForConfirmationNamingTheCountAndDestination() {
        item(menu().popupFor(batch("echo", "ping"), this::recordProgress), 0).doClick();

        assertThat(asked).containsExactly("2 tools to Alpha");
    }

    @Test
    void sendsNothingWhenConfirmationIsDeclined() {
        confirms = false;

        item(menu().popupFor(batch("echo", "ping"), this::recordProgress), 0).doClick();

        assertThat(sent).isEmpty();
    }

    @Test
    void itemsAreDisabledWithReasonWhenUnavailable() {
        unavailableReason = Optional.of("Connect first");
        JPopupMenu popup = menu().popupFor(batch("echo"), this::recordProgress);

        assertThat(item(popup, 0).isEnabled()).isFalse();
        assertThat(item(popup, 0).getToolTipText()).isEqualTo("Connect first");
    }

    @Test
    void aFailedItemIsReportedAndTheRestStillGo() {
        destinations = List.of(SendToDestination.of("Alpha", (request, title) -> {
            if (title.endsWith("echo")) {
                throw new IllegalStateException("nope");
            }
            sent.add(title);
        }));

        item(menu().popupFor(batch("echo", "ping"), this::recordProgress), 0).doClick();

        assertThat(errors).containsExactly("Send to Alpha failed: IllegalStateException");
        assertThat(sent).containsExactly("Tool: ping");
    }

    @Test
    void bindingBuildsTheSameRequestsAsSendTo() {
        SendToBinding<String> binding = new SendToBinding<>(sendTo(),
                name -> new SendToRequest("Tool: " + name, () -> mock(HttpRequest.class)));

        item(menu().popupFor(binding.batchOf(List.of("echo", "ping"), "tool"), this::recordProgress), 0).doClick();

        assertThat(sent).containsExactly("Alpha:Tool: echo", "Alpha:Tool: ping");
    }

    private SendAllMenu menu() {
        return new SendAllMenu(sendTo(), (batch, destination) -> {
            asked.add(batch.counted() + " to " + destination);
            return confirms;
        }, command -> background.execute(command));
    }

    private void recordProgress(int done, int total) {
        progress.add(done + "/" + total);
    }

    private SendToMenu sendTo() {
        return new SendToMenu(() -> destinations, () -> unavailableReason, errors::add, SendToShortcuts::defaults);
    }

    private static SendAllBatch batch(String... names) {
        return new SendAllBatch("tool", Arrays.stream(names)
                .map(name -> new SendToRequest("Tool: " + name, () -> mock(HttpRequest.class))).toList());
    }

    private static JMenuItem item(JPopupMenu popup, int index) {
        return (JMenuItem) popup.getComponent(index);
    }

    private static List<String> texts(JPopupMenu popup) {
        return Arrays.stream(popup.getComponents()).map(component -> ((JMenuItem) component).getText()).toList();
    }
}
