package com.mcpscanner.ui;

import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.testutil.OffscreenLayout;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.swing.JScrollBar;
import javax.swing.JTable;
import javax.swing.JViewport;
import javax.swing.SwingUtilities;
import java.awt.Rectangle;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

class InventoryLastRowTest {

    private static final int ROWS = 40;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @ParameterizedTest(name = "{0} px tall")
    @ValueSource(ints = {430, 517, 600, 733})
    void scrolledToTheBottomTheLastResourceRowIsWholeWithTheDetailOpen(int height) throws Exception {
        assertLastRowWhole(onEdt(() -> {
            ResourceTablePanel panel = new ResourceTablePanel();
            panel.populate(IntStream.range(0, ROWS).mapToObj(index -> new McpResourceDefinition("docs://" + index,
                    "item " + index, "", "text/plain")).toList());
            panel.setAvailability(InventoryView.Availability.CONNECTED);
            return panel;
        }), height);
    }

    @ParameterizedTest(name = "{0} px tall")
    @ValueSource(ints = {430, 517, 600, 733})
    void scrolledToTheBottomTheLastToolRowIsWholeWithTheDetailOpen(int height) throws Exception {
        assertLastRowWhole(onEdt(() -> {
            ToolTablePanel panel = new ToolTablePanel();
            panel.populate(IntStream.range(0, ROWS).mapToObj(index -> new McpToolDefinition("tool_" + index,
                    "does thing " + index, "{\"type\":\"object\",\"properties\":{}}")).toList());
            panel.setAvailability(InventoryView.Availability.CONNECTED);
            return panel;
        }), height);
    }

    private static void assertLastRowWhole(AbstractInventoryTablePanel<?, ?> panel, int height) throws Exception {
        onEdt(() -> {
            JTable table = panel.table();
            OffscreenLayout.layOut(panel, 900, height);
            table.setRowSelectionInterval(ROWS - 1, ROWS - 1);
            OffscreenLayout.layOut(panel, 900, height);
            JScrollBar vertical = scrollBar(table);
            vertical.setValue(vertical.getMaximum());
            OffscreenLayout.layOut(panel, 900, height);

            JViewport viewport = (JViewport) table.getParent();
            Rectangle last = table.getCellRect(ROWS - 1, 0, true);
            assertThat(viewport.getViewRect().contains(last))
                    .as("last row %s inside the view %s", last, viewport.getViewRect()).isTrue();
            return null;
        });
    }

    private static JScrollBar scrollBar(JTable table) {
        return ((javax.swing.JScrollPane) table.getParent().getParent()).getVerticalScrollBar();
    }

    private static <T> T onEdt(java.util.concurrent.Callable<T> callable) throws Exception {
        AtomicReference<T> result = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                result.set(callable.call());
            } catch (Exception exception) {
                failure.set(exception);
            }
        });
        if (failure.get() != null) {
            throw failure.get();
        }
        return result.get();
    }
}
