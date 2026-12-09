package com.mcpscanner.ui.widgets.dialog;

import com.mcpscanner.testutil.HtmlViews;
import com.mcpscanner.testutil.SwingTree;
import com.mcpscanner.ui.widgets.PrimaryActionButton;
import com.mcpscanner.ui.widgets.WarningBanner;

import javax.swing.CellRendererPane;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

public final class ShellProbe<A> {

    private final DialogShell<A> shell;
    private final JPanel panel;
    private final List<A> answers = new CopyOnWriteArrayList<>();

    private ShellProbe(DialogShell<A> shell) throws Exception {
        this.shell = shell;
        this.panel = onEdt(() -> shell.panel(answers::add));
    }

    public static <A> ShellProbe<A> of(Callable<DialogShell<A>> shell) throws Exception {
        return new ShellProbe<>(onEdt(shell));
    }

    public JPanel panel() {
        return panel;
    }

    public String title() {
        return shell.title();
    }

    public String text() throws Exception {
        return onEdt(() -> SwingTree.visibleDescendants(panel).stream().map(ShellProbe::shownText)
                .filter(text -> !text.isEmpty()).collect(Collectors.joining("\n")));
    }

    private static String shownText(Component component) {
        if (component.getParent() instanceof CellRendererPane) {
            return "";
        }
        if (component instanceof JLabel label) {
            return String.valueOf(label.getText());
        }
        if (component instanceof JToggleButton toggle) {
            return toggle.getText();
        }
        return component instanceof JTextComponent text ? text.getText() : "";
    }

    public List<String> warnings() throws Exception {
        return onEdt(() -> SwingTree.visibleDescendants(panel).stream().filter(WarningBanner.class::isInstance)
                .map(banner -> ((WarningBanner) banner).message()).toList());
    }

    public List<String> buttons() throws Exception {
        return onEdt(() -> footerButtons().stream().map(JButton::getText).toList());
    }

    public String enterButton() throws Exception {
        return onEdt(() -> footerButtons().stream().filter(PrimaryActionButton.class::isInstance)
                .map(PrimaryActionButton.class::cast).filter(PrimaryActionButton::isPrimary)
                .map(JButton::getText).findFirst().orElseThrow());
    }

    public JButton button(String label) throws Exception {
        return onEdt(() -> SwingTree.button(panel, label));
    }

    public A click(String label) throws Exception {
        int before = answers.size();
        press(label);
        if (answers.size() == before) {
            throw new AssertionError(label + " did not answer the dialog");
        }
        return answers.get(answers.size() - 1);
    }

    public void press(String label) throws Exception {
        onEdt(() -> {
            SwingTree.button(panel, label).doClick();
            return null;
        });
    }

    public <T extends Component> T find(Class<T> type) throws Exception {
        return findAll(type).get(0);
    }

    public <T extends Component> List<T> findAll(Class<T> type) throws Exception {
        return onEdt(() -> SwingTree.descendants(panel).stream().filter(type::isInstance).map(type::cast).toList());
    }

    public List<List<String>> tableRows() throws Exception {
        JTable table = find(JTable.class);
        return onEdt(() -> {
            List<List<String>> rows = new ArrayList<>();
            rows.add(IntStream.range(0, table.getColumnCount()).mapToObj(table::getColumnName).toList());
            IntStream.range(0, table.getRowCount()).forEach(row -> rows.add(IntStream.range(0,
                    table.getColumnCount()).mapToObj(column -> String.valueOf(table.getValueAt(row, column)))
                    .toList()));
            return rows;
        });
    }

    public boolean rendersHtmlLiterally() throws Exception {
        return onEdt(() -> SwingTree.descendants(panel).stream().allMatch(ShellProbe::literal));
    }

    private static boolean literal(Component component) {
        if (component.getParent() instanceof CellRendererPane) {
            return true;
        }
        if (component instanceof JTable table) {
            return literal((Component) table.getDefaultRenderer(String.class));
        }
        if (component instanceof JLabel || component instanceof JToggleButton) {
            return HtmlViews.rendersLiterally((JComponent) component);
        }
        return true;
    }

    private List<JButton> footerButtons() {
        DialogFooter footer = SwingTree.descendants(panel).stream().filter(DialogFooter.class::isInstance)
                .map(DialogFooter.class::cast).findFirst().orElseThrow();
        return SwingTree.descendants(footer).stream().filter(PrimaryActionButton.class::isInstance)
                .map(JButton.class::cast).toList();
    }

    public static <T> T onEdt(Callable<T> work) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) {
            return work.call();
        }
        AtomicReference<T> result = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                result.set(work.call());
            } catch (Exception thrown) {
                failure.set(thrown);
            }
        });
        if (failure.get() != null) {
            throw failure.get();
        }
        return result.get();
    }
}
