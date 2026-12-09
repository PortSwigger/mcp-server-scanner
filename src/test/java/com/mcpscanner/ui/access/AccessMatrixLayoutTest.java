package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.MiddleEllipsis;
import com.mcpscanner.testutil.OffscreenLayout;

import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.ui.widgets.SelectAllHeader;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import java.awt.Point;
import java.awt.Rectangle;
import java.util.List;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static com.mcpscanner.ui.access.AccessColumnWidths.ITEM_MIN_WIDTH;
import static com.mcpscanner.ui.access.AccessColumnWidths.ITEM_SQUEEZED_WIDTH;
import static com.mcpscanner.ui.access.AccessColumnWidths.RESULT_WIDTH;
import static com.mcpscanner.ui.access.AccessColumnWidths.SYMBOL_WIDTH;
import static com.mcpscanner.ui.access.AccessPanelFixture.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

class AccessMatrixLayoutTest {

    private static final int HEIGHT = 600;
    private static final int ITEM = 2;
    private static final int FIRST_IDENTITY = 3;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    static Stream<Arguments> layouts() {
        return Stream.of(700, 1000, 1600).flatMap(width -> Stream.of(1, 3, 8).flatMap(identities ->
                Stream.of(false, true).flatMap(longNames -> Stream.of(false, true).map(problems ->
                        Arguments.of(width, new MatrixScene(identities, longNames, problems))))));
    }

    @ParameterizedTest(name = "{0} px, {1}")
    @MethodSource("layouts")
    void itemIsTruncatedOnlyWithoutRoomTheIdentitiesFollowItAndNoAngledLabelIsClipped(int width, MatrixScene scene)
            throws Exception {
        try (AccessPanelFixture fixture = scene.fixture()) {
            onEdt(() -> {
                AccessMatrixView view = OffscreenLayout.layOut(scene.open(fixture), width, HEIGHT).matrixView();
                assertItemWidth(view);
                assertThat(scrollsSideways(view)).as("sideways scrollbar").isFalse();
                assertIdentitiesFollowItem(view, scene);
                assertTickResultAndItemAreFrozen(view);
                assertNoLabelClipped(view.header());
                assertHeaderHeightIsBounded(view.header());
                return null;
            });
        }
    }

    @Test
    void scrollingSidewaysKeepsResultAndItemInView() throws Exception {
        MatrixScene scene = new MatrixScene(14, true);
        try (AccessPanelFixture fixture = scene.fixture()) {
            onEdt(() -> {
                AccessPanel panel = OffscreenLayout.layOut(scene.open(fixture), 700, HEIGHT);
                MatrixTables tables = panel.matrixView().tables();
                JScrollBar sideways = tables.scrollPane().getHorizontalScrollBar();
                assertThat(sideways.getMaximum()).isGreaterThan(sideways.getVisibleAmount());
                Rectangle frozenBefore = tables.scrollPane().getRowHeader().getBounds();

                tables.scrollPane().getViewport().setViewPosition(new Point(sideways.getMaximum(), 0));
                OffscreenLayout.layOut(panel, 700, HEIGHT);

                assertThat(tables.scrollPane().getViewport().getViewPosition().x).isPositive();
                assertThat(tables.scrollPane().getRowHeader().getBounds()).isEqualTo(frozenBefore);
                assertThat(tables.scrollPane().getRowHeader().getViewPosition().x).isZero();
                return null;
            });
        }
    }

    @Test
    void selectingACellInOneHalfClearsTheOtherAndTheDetailFollows() throws Exception {
        MatrixScene scene = new MatrixScene(3, false);
        try (AccessPanelFixture fixture = scene.fixture()) {
            onEdt(() -> {
                AccessMatrixView view = OffscreenLayout.layOut(scene.open(fixture), 1000, HEIGHT).matrixView();
                MatrixTables tables = view.tables();

                tables.select(1, FIRST_IDENTITY + 1);
                assertThat(tables.selectedModelColumn()).contains(FIRST_IDENTITY + 1);
                assertThat(view.detail().sentence()).contains(" as user1");

                tables.select(1, ITEM);
                assertThat(tables.scrolling().getSelectedColumn()).isEqualTo(-1);
                assertThat(tables.selectedModelColumn()).contains(ITEM);
                assertThat(tables.frozen().getSelectedRow()).isEqualTo(tables.scrolling().getSelectedRow());
                return null;
            });
        }
    }

    @Test
    void aUserWithSetupProblemsShowsOnlyItsNameAndLevelBesideAWarningMark() throws Exception {
        MatrixScene scene = new MatrixScene(3, false, true);
        try (AccessPanelFixture fixture = scene.fixture()) {
            onEdt(() -> {
                AccessMatrixView view = OffscreenLayout.layOut(scene.open(fixture), 1000, HEIGHT).matrixView();
                AngledHeader header = view.header();
                int user1 = header.getColumnModel().getColumnIndex(view.model().getColumnName(FIRST_IDENTITY + 1));

                assertThat(header.marked(user1)).isTrue();
                assertThat(header.shownLabel(user1)).isEqualTo("user1");
                assertThat(header.getToolTipText(at(header, user1))).contains("could not sign in").contains("no IDs");
                assertThat(header.marked(user1 - 1)).isFalse();

                view.tables().select(0, FIRST_IDENTITY + 1);
                assertThat(view.detail().sentence()).contains("user1 could not sign in");
                return null;
            });
        }
    }

    @Test
    void longNamesAreCutInTheMiddleSoEachUserStaysDistinct() throws Exception {
        MatrixScene scene = new MatrixScene(14, true);
        try (AccessPanelFixture fixture = scene.fixture()) {
            onEdt(() -> {
                AngledHeader header = OffscreenLayout.layOut(scene.open(fixture), 1000, HEIGHT).matrixView().header();
                java.util.List<String> labels = IntStream.range(1, scene.identities())
                        .mapToObj(user -> header.shownLabel(user)).toList();
                assertThat(labels).doesNotHaveDuplicates().allSatisfy(label -> assertThat(label)
                        .contains(MiddleEllipsis.ELLIPSIS).startsWith("reporting"));
                assertThat(labels.get(labels.size() - 1)).endsWith("name-13");
                return null;
            });
        }
    }

    @Test
    void oneLongItemDoesNotSetTheItemWidthAndIsCutInTheMiddleWithItsFullTextInTheTooltip() throws Exception {
        String uri = MatrixScene.LONG_RESOURCE;
        try (AccessPanelFixture fixture = MatrixScene.tenToolsAndOneLongResource()) {
            onEdt(() -> {
                AccessMatrixView view = OffscreenLayout.layOut(fixture.panel(), 1600, HEIGHT).matrixView();
                JTable frozen = view.tables().frozen();
                int longRow = IntStream.range(0, frozen.getRowCount())
                        .filter(row -> AccessCellText.item(((com.mcpscanner.access.AccessRow) frozen
                                .getValueAt(row, ITEM)).item()).contains("readme.txt"))
                        .findFirst().orElseThrow();
                javax.swing.JLabel cell = (javax.swing.JLabel) frozen.prepareRenderer(
                        frozen.getCellRenderer(longRow, ITEM), longRow, ITEM);
                int fullWidth = cell.getFontMetrics(cell.getFont()).stringWidth("resource  " + uri);

                assertThat(itemWidth(view)).isGreaterThanOrEqualTo(ITEM_MIN_WIDTH).isLessThan(fullWidth);
                assertThat(cell.getText()).contains(MiddleEllipsis.ELLIPSIS).endsWith("readme.txt");
                assertThat(cell.getToolTipText()).isEqualTo(com.mcpscanner.ui.widgets.Tooltips.text("resource  " + uri));
                return null;
            });
        }
    }

    private static java.awt.event.MouseEvent at(AngledHeader header, int column) {
        Rectangle cell = header.getHeaderRect(column);
        int x = (int) cell.getCenterX();
        int y = (int) cell.getCenterY();
        return new java.awt.event.MouseEvent(header, java.awt.event.MouseEvent.MOUSE_MOVED, 0, 0, x, y, x, y, 0,
                false, java.awt.event.MouseEvent.NOBUTTON);
    }

    private static void assertItemWidth(AccessMatrixView view) {
        int item = itemWidth(view);
        int fit = view.widths().itemFit();
        int spacer = lastColumnWidth(view.tables().scrolling());
        assertThat(item).isBetween(ITEM_SQUEEZED_WIDTH, fit);
        if (item < fit) {
            assertThat(spacer).as("spare width while Item is truncated").isEqualTo(view.header().overhang());
        }
        if (scrollsSideways(view)) {
            assertThat(item).isEqualTo(ITEM_SQUEEZED_WIDTH);
        }
    }

    private static void assertIdentitiesFollowItem(AccessMatrixView view, MatrixScene scene) {
        JScrollPane pane = view.tables().scrollPane();
        assertThat(pane.getRowHeader().getWidth()).isEqualTo(SelectAllHeader.COLUMN_WIDTH + RESULT_WIDTH + itemWidth(view));
        JTable scrolling = view.tables().scrolling();
        IntStream.range(0, scene.identities() + 2).forEach(offset -> {
            Rectangle identity = scrolling.getCellRect(0, offset, true);
            assertThat(identity.width).isEqualTo(SYMBOL_WIDTH);
            assertThat(identity.x).isEqualTo(offset * SYMBOL_WIDTH);
        });
        assertThat(pane.getViewport().getX()).isEqualTo(pane.getRowHeader().getX() + pane.getRowHeader().getWidth());
    }

    private static void assertTickResultAndItemAreFrozen(AccessMatrixView view) {
        MatrixTables tables = view.tables();
        assertThat(tables.scrollPane().getRowHeader().getView()).isSameAs(tables.frozen());
        assertThat(tables.frozen().getColumnCount()).isEqualTo(3);
    }

    private static void assertNoLabelClipped(AngledHeader header) {
        Rectangle visible = new Rectangle(0, 0, header.getWidth(), header.getHeight());
        for (int column = 0; column < header.getColumnModel().getColumnCount() - 1; column++) {
            assertThat(visible.contains(header.labelBounds(column)))
                    .as("label %s of column %d inside %s", header.labelBounds(column), column, visible).isTrue();
        }
    }

    private static void assertHeaderHeightIsBounded(AngledHeader header) {
        int font = header.getFontMetrics(header.getFont()).getHeight();
        int bound = (int) Math.ceil(AngledHeader.LABEL_CAP * Math.sqrt(0.5)) + WarningMark.SIZE + font + 16;
        assertThat(header.getHeight()).isLessThanOrEqualTo(bound);
        for (int column = 0; column < header.getColumnModel().getColumnCount() - 1; column++) {
            assertThat(header.getFontMetrics(header.getFont()).stringWidth(header.shownLabel(column)))
                    .isLessThanOrEqualTo(AngledHeader.LABEL_CAP);
        }
    }

    private static int itemWidth(AccessMatrixView view) {
        return view.tables().frozen().getColumnModel().getColumn(ITEM).getWidth();
    }

    private static int lastColumnWidth(JTable table) {
        return table.getColumnModel().getColumn(table.getColumnCount() - 1).getWidth();
    }

    private static boolean scrollsSideways(AccessMatrixView view) {
        JTable table = view.tables().scrolling();
        return table.getWidth() > table.getParent().getWidth();
    }
}
