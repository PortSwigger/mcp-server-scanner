package com.mcpscanner.ui.access;

import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.SwingUtilities;
import java.awt.Dimension;
import java.awt.Rectangle;
import java.util.List;

import static com.mcpscanner.ui.access.AccessPanelFixture.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

class CollectIdsSplitPaneLayoutTest {

    private static final int USERS_PANEL = 300;
    private static final int HEIGHT = 700;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @ParameterizedTest(name = "Collect IDs {0} px wide after being 1600 px")
    @ValueSource(ints = {700, 560})
    void everyCollectingControlAndIdActionIsVisibleAndClearOfTheCountsRow(int width) throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            JFrame frame = onEdt(() -> {
                JFrame built = new JFrame();
                JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, opened.panel(), usersPanel());
                split.setResizeWeight(1.0);
                built.setContentPane(split);
                built.addNotify();
                resize(built, split, 1600);
                resize(built, split, width);
                return built;
            });
            onEdt(() -> {
                frame.validate();
                return null;
            });
            onEdt(() -> {
                assertEveryControlVisibleAndClearOfTheCounts(opened);
                frame.dispose();
                return null;
            });
        }
    }

    @Test
    void theFirstWrapAfterTheSameHeightWasRequestedEarlierIsStillDrawn() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            Shown shown = show(opened);
            shown.settleAt(560);
            shown.settleAt(1600);
            shown.settleAt(802);
            onEdt(() -> {
                assertEveryControlVisibleAndClearOfTheCounts(opened);
                return null;
            });
            shown.close();
        }
    }

    @Test
    void wideningBackGivesTheWrappedHeightBack() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            Shown shown = show(opened);
            shown.settleAt(1600);
            int oneRowCounts = onEdt(() -> boundsIn(opened.values().countLabels().get(0), opened.panel()).y);
            shown.settleAt(700);
            shown.settleAt(1600);
            assertThat(onEdt(() -> boundsIn(opened.values().countLabels().get(0), opened.panel()).y))
                    .isEqualTo(oneRowCounts);
            shown.close();
        }
    }

    private static Shown show(CollectIdsScene.Opened opened) throws Exception {
        return onEdt(() -> {
            JFrame frame = new JFrame();
            JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, opened.panel(), usersPanel());
            split.setResizeWeight(1.0);
            frame.setContentPane(split);
            frame.addNotify();
            return new Shown(frame, split);
        });
    }

    private record Shown(JFrame frame, JSplitPane split) {
        void settleAt(int width) throws Exception {
            onEdt(() -> {
                resize(frame, split, width);
                return null;
            });
            onEdt(() -> {
                frame.validate();
                return null;
            });
            onEdt(() -> null);
        }

        void close() throws Exception {
            onEdt(() -> {
                frame.dispose();
                return null;
            });
        }
    }

    private static void assertEveryControlVisibleAndClearOfTheCounts(CollectIdsScene.Opened opened) {
        MineIdsControl control = opened.control();
        OwnedValuesView values = opened.values();
        Rectangle counts = boundsIn(values.countLabels().get(0), opened.panel());
        List<JComponent> toolbar = List.of(control.mineButton(), control.passes(),
                control.toolCount(), control.chooseToolsLink(),
                control.minedInWriteTools());
        List<JComponent> actions = List.of(values.userCombo(), values.addButton(), values.editButton(),
                values.deleteButton(), values.clearButton());
        java.util.stream.Stream.concat(toolbar.stream(), actions.stream()).forEach(part -> {
            assertThat(part.getHeight()).as(part + " height").isPositive();
            assertThat(part.getVisibleRect().height).as(part + " visible height").isEqualTo(part.getHeight());
            assertThat(part.getVisibleRect().width).as(part + " visible width").isEqualTo(part.getWidth());
            assertThat(boundsIn(part, opened.panel()).getMaxY()).as(part + " above the table")
                    .isLessThanOrEqualTo(boundsIn(values.table(), opened.panel()).getMinY());
        });
        toolbar.forEach(part -> assertThat(boundsIn(part, opened.panel()).intersects(counts))
                .as(part + " overlaps the counts").isFalse());
    }

    private static JPanel usersPanel() {
        JPanel users = new JPanel();
        users.setPreferredSize(new Dimension(USERS_PANEL, HEIGHT));
        users.setMinimumSize(new Dimension(USERS_PANEL, 100));
        return users;
    }

    private static void resize(JFrame frame, JSplitPane split, int accessWidth) {
        frame.setSize(accessWidth + USERS_PANEL + split.getDividerSize() + frame.getInsets().left
                + frame.getInsets().right, HEIGHT);
        split.setDividerLocation(accessWidth);
        frame.validate();
    }

    private static Rectangle boundsIn(JComponent part, JComponent root) {
        return SwingUtilities.convertRectangle(part.getParent(), part.getBounds(), root);
    }
}
