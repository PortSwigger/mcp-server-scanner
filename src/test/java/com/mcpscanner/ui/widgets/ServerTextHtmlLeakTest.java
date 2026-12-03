package com.mcpscanner.ui.widgets;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.mcpscanner.testutil.HtmlViews;
import com.mcpscanner.testutil.LoopbackBeaconServer;
import com.mcpscanner.testutil.ShownText;
import com.mcpscanner.ui.detail.Chip;
import com.mcpscanner.ui.detail.DetailLabels;
import com.mcpscanner.ui.serverinfo.ServerIdentityView;
import com.mcpscanner.ui.widgets.dialog.ChoiceList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.AbstractButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

class ServerTextHtmlLeakTest {

    private static final Duration FETCH_WINDOW = Duration.ofSeconds(2);

    private LoopbackBeaconServer beacon;
    private String hostile;

    @BeforeEach
    void startBeacon() throws IOException {
        beacon = new LoopbackBeaconServer();
        hostile = HtmlViews.imageBeacon(beacon.url());
    }

    @AfterEach
    void stopBeacon() {
        beacon.close();
    }

    @Test
    void anUnguardedLabelFetchesTheImageSoThisTestCanSeeALeak() {
        laidOut(new JLabel(hostile));

        await().atMost(FETCH_WINDOW).until(() -> beacon.hits() > 0);
    }

    @Test
    void aLiteralDetailLabelBuildsNoHtmlViewAndFetchesNothing() {
        JLabel label = laidOut(DetailLabels.literal(hostile));

        assertThat(HtmlViews.rendersLiterally(label)).isTrue();
        assertNoFetch();
    }

    @Test
    void aChipBuildsNoHtmlViewAndFetchesNothing() {
        Chip chip = laidOut(Chip.neutral(hostile));

        assertThat(HtmlViews.rendersLiterally(chip)).isTrue();
        assertNoFetch();
    }

    @Test
    void aChoiceListBuildsNoHtmlViewAndFetchesNothing() {
        ChoiceList<String> choices = laidOut(new ChoiceList<>(List.of(new ChoiceList.Choice<>(hostile, "value"))));

        AbstractButton button = (AbstractButton) choices.getComponent(0);
        assertThat(HtmlViews.rendersLiterally(button)).isTrue();
        assertNoFetch();
    }

    @Test
    void aServerNamedWithHtmlShowsItsIdentityLiterallyAndFetchesNothing() {
        ServerIdentityView view = laidOut(ServerIdentityView.of(
                Map.of("name", hostile, "title", hostile, "version", hostile),
                JsonNodeFactory.instance.arrayNode()));

        assertThat(ShownText.everyLabelIsHtmlDisabled(view)).isTrue();
        assertNoFetch();
    }

    private void assertNoFetch() {
        await().during(FETCH_WINDOW).atMost(FETCH_WINDOW.plusSeconds(1)).until(() -> beacon.hits() == 0);
    }

    private static <T extends JComponent> T laidOut(T component) {
        component.getPreferredSize();
        return component;
    }
}
