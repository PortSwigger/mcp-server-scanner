package com.mcpscanner.ui;

import com.formdev.flatlaf.FlatDarkLaf;
import com.formdev.flatlaf.FlatLightLaf;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.testutil.OffscreenLayout;
import com.mcpscanner.testutil.OffscreenRender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.LookAndFeel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("ui-render")
class InventoryRenders {

    private static final Path OUTPUT = Path.of(System.getProperty("uiRenders.dir", "build/ui-renders"))
            .resolve("inventory");
    private static final int HEIGHT = 560;
    private static final int ROWS = 40;

    private LookAndFeel original;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        original = UIManager.getLookAndFeel();
    }

    @AfterEach
    void restore() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                UIManager.setLookAndFeel(original);
            } catch (Exception ignored) {
                // the next test sets its own look and feel
            }
        });
    }

    static Stream<Arguments> renders() {
        return Stream.of("tools", "resources").flatMap(kind -> Stream.of(false, true).flatMap(dark ->
                Stream.of(700, 1000, 1600).map(width -> Arguments.of(kind, dark, width))));
    }

    @ParameterizedTest(name = "{0}, dark={1}, {2} px, scrolled to the last row")
    @MethodSource("renders")
    void rendersTheTableScrolledToItsLastRowWithTheDetailOpen(String kind, boolean dark, int width) throws Exception {
        Path file = OUTPUT.resolve(String.format("%s-%s-%d-last-row.png", kind, dark ? "dark" : "light", width));
        SwingUtilities.invokeAndWait(() -> {
            try {
                UIManager.setLookAndFeel(dark ? new FlatDarkLaf() : new FlatLightLaf());
                AbstractInventoryTablePanel<?, ?> panel = panels().get(kind.equals("tools") ? 0 : 1).get();
                OffscreenLayout.layOut(panel, width, HEIGHT);
                panel.table().setRowSelectionInterval(ROWS - 1, ROWS - 1);
                OffscreenLayout.layOut(panel, width, HEIGHT);
                JScrollBar vertical = ((JScrollPane) panel.table().getParent().getParent()).getVerticalScrollBar();
                vertical.setValue(vertical.getMaximum());
                OffscreenRender.write(panel, width, HEIGHT, file);
            } catch (Exception failure) {
                throw new IllegalStateException(failure);
            }
        });
        assertThat(file).exists();
    }

    private static List<Supplier<AbstractInventoryTablePanel<?, ?>>> panels() {
        return List.of(InventoryRenders::tools, InventoryRenders::resources);
    }

    private static AbstractInventoryTablePanel<?, ?> tools() {
        ToolTablePanel panel = new ToolTablePanel();
        panel.populate(IntStream.range(0, ROWS).mapToObj(index -> new McpToolDefinition("tool_" + index,
                "Does thing number " + index, "{\"type\":\"object\",\"properties\":{}}")).toList());
        panel.setAvailability(InventoryView.Availability.CONNECTED);
        return panel;
    }

    private static AbstractInventoryTablePanel<?, ?> resources() {
        ResourceTablePanel panel = new ResourceTablePanel();
        panel.populate(IntStream.range(0, ROWS).mapToObj(index -> new McpResourceDefinition("docs://item/" + index,
                "item " + index, "Document number " + index, "text/plain")).toList());
        panel.setAvailability(InventoryView.Availability.CONNECTED);
        return panel;
    }
}
