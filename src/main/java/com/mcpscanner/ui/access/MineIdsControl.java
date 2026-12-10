package com.mcpscanner.ui.access;

import com.mcpscanner.logging.Counted;
import com.mcpscanner.access.mining.AccessMining;
import com.mcpscanner.access.mining.MiningBlocker;
import com.mcpscanner.access.mining.MiningListener;
import com.mcpscanner.access.mining.MiningReport;
import com.mcpscanner.access.mining.MiningSettings;
import com.mcpscanner.access.mining.MiningStep;
import com.mcpscanner.access.mining.WriteCallApproval;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.OwnedValueStore;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.ui.widgets.Edt;
import com.mcpscanner.ui.widgets.HyperlinkLabel;
import com.mcpscanner.ui.widgets.PrimaryActionButton;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.Tooltips;
import com.mcpscanner.ui.widgets.WrapLayout;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.SpinnerNumberModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;

final class MineIdsControl extends JPanel {

    static final String MINE = "Collect IDs";
    static final String MINED_IN_WRITE_TOOLS = "Send collected IDs to write tools";
    static final String CHOOSE_TOOLS = "Choose in Check access";
    static final String TOOLTIP = "Calls the server's tools as each user and " + Principal.ANONYMOUS_NAME
            + ", keeping the IDs in the replies for Check access and Scan to send. Sends real requests.";
    private static final int GAP = 8;

    private final AccessMining mining;
    private final OwnedValueStore store;
    private final Supplier<List<Identity>> users;
    private final Runnable storeChanged = () -> Edt.run(this::minedValuesChanged);
    private final MiningConsent consent;
    private final WriteCallApproval approval;
    private final Runnable reportChanged;
    private final List<Runnable> queued = new ArrayList<>();
    private Optional<MiningReport> lastReport = Optional.empty();
    private Set<String> reportedHolders = Set.of();
    private final PrimaryActionButton mine = new PrimaryActionButton(MINE);
    private final JButton cancel = SwingHtmlGuard.button("Cancel");
    private final JLabel progress = new JLabel();
    private final JSpinner passes;
    private final AccessTicks ticks;
    private final JLabel toolCount = new JLabel();
    private final HyperlinkLabel chooseTools = new HyperlinkLabel(CHOOSE_TOOLS);
    private final JCheckBox minedInWriteTools = SwingHtmlGuard.literal(new JCheckBox(), MINED_IN_WRITE_TOOLS);

    MineIdsControl(MiningServices services, MiningConsent consent, WriteCallApproval approval,
                   Runnable reportChanged, ToolChoice tools) {
        super(new BorderLayout());
        this.mining = services.mining();
        this.store = services.ownedValues();
        this.users = services.users();
        this.consent = consent;
        this.approval = approval;
        this.reportChanged = reportChanged;
        this.passes = new JSpinner(new SpinnerNumberModel(mining.preferences().passes(), MiningSettings.MIN_PASSES,
                MiningSettings.MAX_PASSES, 1));
        this.ticks = tools.ticks();
        chooseTools.onActivate(tools.showTicks());
        Tooltips.set(chooseTools, "Collect IDs calls only the tools ticked in Check access");
        ticks.addListener(this::showToolCount);
        Tooltips.set(mine, TOOLTIP);
        mine.addActionListener(event -> confirmThenMine());
        cancel.addActionListener(event -> mining.cancel());
        passes.addChangeListener(event -> mining.preferences().setPasses((Integer) passes.getValue()));
        minedInWriteTools.setSelected(mining.preferences().minedIdsInWriteTools());
        Tooltips.set(minedInWriteTools, "Also fill write tools with collected IDs. You confirm every value before any write.");
        minedInWriteTools.addActionListener(event ->
                mining.preferences().setMinedIdsInWriteTools(minedInWriteTools.isSelected()));
        progress.setForeground(ThemeColors.muted());
        add(controls(), BorderLayout.NORTH);
        store.addListener(storeChanged);
        refresh();
    }

    void dispose() {
        store.removeListener(storeChanged);
    }

    void mine(Runnable afterwards) {
        if (mining.start(new Progress(), approval, ticks, consent.takeConsentedWriteTools()).isPresent()) {
            queued.clear();
            queued.add(afterwards);
            clearReport();
            progress.setText("Collecting…");
        }
        refresh();
    }

    void afterCurrentRun(Runnable action) {
        queued.add(action);
    }

    Optional<MiningReport> lastReport() {
        return lastReport;
    }

    Set<String> usersWithoutIds() {
        return lastReport.map(MiningReport::usersWithoutIds).orElse(Set.of());
    }

    private void confirmThenMine() {
        if (consent.confirmMining(this)) {
            mine(() -> { });
        }
    }

    void refresh() {
        boolean running = mining.running();
        Optional<String> blocker = mining.blocker().map(MineIdsControl::blockerText);
        mine.setEnabled(blocker.isEmpty());
        Tooltips.set(mine, blocker.orElse(TOOLTIP));
        cancel.setEnabled(running);
        passes.setEnabled(!running);
        showToolCount();
    }

    private void showToolCount() {
        List<McpToolDefinition> tools = mining.tools();
        long called = tools.stream().filter(ticks::callsTool).count();
        toolCount.setText("Calls " + called + " of " + tools.size() + (tools.size() == 1 ? " tool" : " tools"));
    }

    PrimaryActionButton mineButton() {
        return mine;
    }

    JButton cancelButton() {
        return cancel;
    }

    JLabel progress() {
        return progress;
    }

    JSpinner passes() {
        return passes;
    }

    JCheckBox minedInWriteTools() {
        return minedInWriteTools;
    }

    JLabel toolCount() {
        return toolCount;
    }

    HyperlinkLabel chooseToolsLink() {
        return chooseTools;
    }

    private JPanel controls() {
        JPanel row = new JPanel(new WrapLayout(FlowLayout.LEADING, GAP, GAP / 2));
        row.setBorder(BorderFactory.createEmptyBorder(GAP / 2, 0, 0, 0));
        row.add(mine);
        row.add(cancel);
        row.add(progress);
        row.add(labelled("Passes", passes));
        row.add(together(toolCount, chooseTools));
        row.add(minedInWriteTools);
        return row;
    }

    private static JPanel labelled(String text, JComponent field) {
        JLabel label = SwingHtmlGuard.label(text);
        label.setLabelFor(field);
        return together(label, field);
    }

    private static JPanel together(JComponent... parts) {
        JPanel group = new JPanel(new FlowLayout(FlowLayout.LEADING, GAP / 2, 0));
        for (JComponent part : parts) {
            group.add(part);
        }
        return group;
    }

    private static String blockerText(MiningBlocker blocker) {
        return switch (blocker) {
            case NOT_CONNECTED -> "Connect to an MCP server first";
            case RUNNING -> "Collecting IDs is already running";
        };
    }

    private void minedValuesChanged() {
        if (!minedHolders().containsAll(reportedHolders)) {
            clearReport();
            progress.setText("");
        }
    }

    private void clearReport() {
        lastReport = Optional.empty();
        reportedHolders = Set.of();
        reportChanged.run();
    }

    private Set<String> minedHolders() {
        return users.get().stream().filter(user -> !user.ownedValues().mined().isEmpty()).map(Identity::id)
                .collect(Collectors.toUnmodifiableSet());
    }

    private void finish(MiningReport finished) {
        lastReport = Optional.of(finished);
        reportedHolders = minedHolders();
        progress.setText(finished.stop().completed() ? "" : finished.summary());
        refresh();
        reportChanged.run();
        List<Runnable> continuations = List.copyOf(queued);
        queued.clear();
        if (finished.stop().completed()) {
            continuations.forEach(Runnable::run);
        }
    }

    private final class Progress implements MiningListener {

        @Override
        public void progressed(String user, MiningStep step) {
            Edt.run(() -> progress.setText("Collecting as " + user + ": pass " + step.pass() + ", "
                    + Counted.of(step.requestsSent(), "request")));
        }

        @Override
        public void finished(MiningReport finished) {
            Edt.run(() -> finish(finished));
        }
    }
}
