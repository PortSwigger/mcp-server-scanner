package com.mcpscanner.ui.access;

import com.mcpscanner.testutil.OffscreenLayout;

import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.ui.widgets.Tooltips;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.swing.JComponent;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.border.TitledBorder;
import java.awt.Component;
import java.awt.Container;
import java.awt.Point;
import java.util.List;
import java.util.stream.Stream;

import static com.mcpscanner.ui.access.AccessPanelFixture.onEdt;
import static com.mcpscanner.ui.access.OwnedValuesTableModel.ARGUMENT;
import static com.mcpscanner.ui.access.OwnedValuesTableModel.FOUND_IN;
import static com.mcpscanner.ui.access.OwnedValuesTableModel.SCOPE;
import static com.mcpscanner.ui.access.OwnedValuesTableModel.VALUE;
import static org.assertj.core.api.Assertions.assertThat;

class CollectIdsLayoutTest {

    private static final int HEIGHT = 560;
    private static final int ORIGIN = 4;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void atAThousandPixelsEveryCollectingControlSitsOnOneRow() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(false, false).open()) {
            onEdt(() -> {
                OffscreenLayout.layOut(opened.panel(), 1000, HEIGHT);
                MineIdsControl control = opened.control();
                List<JComponent> row = List.of(control.mineButton(), control.cancelButton(), control.passes(),
                        control.toolCount(), control.chooseToolsLink(),
                        control.minedInWriteTools());
                int top = centreY(control.mineButton(), opened.panel());
                row.forEach(part -> assertThat(centreY(part, opened.panel())).as(part.toString())
                        .isBetween(top - 4, top + 4));
                return null;
            });
        }
    }

    @ParameterizedTest(name = "{0} px")
    @ValueSource(ints = {700, 1000, 1600})
    void theControlsWrapOnlyWhenTheWidthForcesItAndNothingIsCutOff(int width) throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            onEdt(() -> {
                OffscreenLayout.layOut(opened.panel(), width, HEIGHT);
                Stream.of(opened.control().minedInWriteTools(), opened.values().clearButton())
                        .forEach(part -> assertThat(right(part, opened.panel())).as(part.getText())
                                .isLessThanOrEqualTo(width));
                return null;
            });
        }
    }

    @ParameterizedTest(name = "from 1600 to {0} px")
    @ValueSource(ints = {700, 560})
    void narrowingTheTabWrapsTheControlsAboveTheCountsRowInOneValidation(int width) throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            onEdt(() -> {
                OffscreenLayout.layOut(opened.panel(), 1600, HEIGHT);
                opened.panel().setSize(width, HEIGHT);
                opened.panel().validate();
                MineIdsControl control = opened.control();
                int countsTop = top(opened.values().countLabels().get(0), opened.panel());
                Stream.of(control.mineButton(), control.passes(), control.toolCount(),
                        control.chooseToolsLink(), control.minedInWriteTools())
                        .forEach(part -> {
                            assertThat(bottom(part, opened.panel())).as(part.toString())
                                    .isLessThanOrEqualTo(countsTop);
                            assertThat(bottom(part, opened.panel())).as(part + " drawn inside its row")
                                    .isLessThanOrEqualTo(bottom(control, opened.panel()));
                        });
                return null;
            });
        }
    }

    @Test
    void theExplanationIsTheCollectIdsTooltipAndThereIsNoWriteToolsBox() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(false, false).open()) {
            onEdt(() -> {
                assertThat(opened.control().mineButton().getToolTipText()).isEqualTo(Tooltips.text(MineIdsControl.TOOLTIP));
                assertThat(descendants(opened.control()).filter(JComponent.class::isInstance)
                        .map(part -> ((JComponent) part).getBorder())).noneMatch(TitledBorder.class::isInstance);
                return null;
            });
        }
    }

    @Test
    void theCountsAndEveryIdActionSitInOneRowAboveTheTable() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            onEdt(() -> {
                OffscreenLayout.layOut(opened.panel(), 1000, HEIGHT);
                OwnedValuesView values = opened.values();
                int counts = centreY(values.countLabels().get(0), opened.panel());
                Stream.of(values.userCombo(), values.addButton(), values.editButton(), values.deleteButton(),
                        values.clearButton()).forEach(part -> assertThat(centreY(part, opened.panel()))
                        .as(part.toString()).isBetween(counts - 4, counts + 4));
                assertThat(counts).isLessThan(top(values.table(), opened.panel()));
                return null;
            });
        }
    }

    @Test
    void howThisIdWasFoundTakesNoSpaceUntilAnIdIsSelected() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            onEdt(() -> {
                OwnedValuesView values = opened.values();
                OffscreenLayout.layOut(opened.panel(), 1000, HEIGHT);
                assertThat(values.howFoundPanel().isVisible()).isFalse();
                int unselected = values.table().getParent().getHeight();

                values.table().setRowSelectionInterval(0, 0);
                OffscreenLayout.layOut(opened.panel(), 1000, HEIGHT);

                assertThat(values.howFoundPanel().isVisible()).isTrue();
                assertThat(values.table().getParent().getHeight()).isLessThan(unselected);
                return null;
            });
        }
    }

    @Test
    void valueAndFoundInTakeTheWidthWhileArgumentScopeAndOriginStayNarrow() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            onEdt(() -> {
                OffscreenLayout.layOut(opened.panel(), 1000, HEIGHT);
                JTable table = opened.values().table();
                int narrowest = Math.min(width(table, VALUE), width(table, FOUND_IN));
                Stream.of(ARGUMENT, SCOPE, ORIGIN).forEach(column ->
                        assertThat(width(table, column)).as(table.getColumnName(column)).isLessThan(narrowest));
                assertThat(width(table, FOUND_IN)).isGreaterThan(width(table, ARGUMENT) * 2);
                return null;
            });
        }
    }

    @Test
    void atSevenHundredPixelsScopeStaysNarrowAndValueAndFoundInKeepTheirWidth() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            onEdt(() -> {
                OffscreenLayout.layOut(opened.panel(), 700, HEIGHT);
                JTable table = opened.values().table();
                assertThat(width(table, SCOPE)).isLessThanOrEqualTo(80);
                assertThat(width(table, VALUE)).isGreaterThanOrEqualTo(150);
                assertThat(width(table, FOUND_IN)).isGreaterThanOrEqualTo(200);
                return null;
            });
        }
    }

    @Test
    void anAttributedIdShowsOwnAndItsTooltipNamesThePrivateMarker() throws Exception {
        try (CollectIdsScene.Opened opened = new CollectIdsScene(true, false).open()) {
            onEdt(() -> {
                OffscreenLayout.layOut(opened.panel(), 1000, HEIGHT);
                JTable table = opened.values().table();
                int attributed = rowOf(table, "p-7f3c9e21-4b8a-4d6e-9a12-0c5e8f1b2d34");
                assertThat(table.getValueAt(attributed, SCOPE)).isEqualTo(OwnedValuesTableModel.OWN);
                java.awt.Rectangle cell = table.getCellRect(attributed, SCOPE, false);
                int x = (int) cell.getCenterX();
                int y = (int) cell.getCenterY();
                assertThat(table.getToolTipText(new java.awt.event.MouseEvent(table,
                        java.awt.event.MouseEvent.MOUSE_MOVED, 0, 0, x, y, x, y, 0, false, 0)))
                        .isEqualTo(Tooltips.text(OwnedValuesTableModel.OWN_TOOLTIP));
                return null;
            });
        }
    }

    private static int rowOf(JTable table, String value) {
        for (int row = 0; row < table.getRowCount(); row++) {
            if (value.equals(table.getValueAt(row, VALUE))) {
                return row;
            }
        }
        throw new AssertionError(value + " not listed");
    }

    private static int width(JTable table, int column) {
        return table.getColumnModel().getColumn(column).getWidth();
    }

    private static int centreY(Component part, Component root) {
        return top(part, root) + part.getHeight() / 2;
    }

    private static int bottom(Component part, Component root) {
        return top(part, root) + part.getHeight();
    }

    private static int top(Component part, Component root) {
        return SwingUtilities.convertPoint(part.getParent(), part.getLocation(), root).y;
    }

    private static int right(Component part, Component root) {
        Point location = SwingUtilities.convertPoint(part.getParent(), part.getLocation(), root);
        return location.x + part.getWidth();
    }

    private static Stream<Component> descendants(Container root) {
        return Stream.of(root.getComponents()).flatMap(child -> Stream.concat(Stream.of(child),
                child instanceof Container container ? descendants(container) : Stream.empty()));
    }
}
