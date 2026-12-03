package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.Tooltips;
import com.mcpscanner.ui.widgets.WrapLayout;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import java.awt.FlowLayout;
import javax.swing.JPanel;
import java.util.Optional;

final class AccessToolbar extends JPanel {

    static final String EXPLANATION = "Calls each item as the baseline user, then replays it as every other user, "
            + "with no credential and with a fake token.";
    static final String RELIST = "Re-list as all users";
    static final String RELIST_TOOLTIP = "List tools and resources again as every compared user";
    static final String RELIST_WHILE_RUNNING = "Wait for Check access to finish before listing again";

    private final JButton refresh = SwingHtmlGuard.button(RELIST);
    private final JButton checkAccess;
    private final BaselineSelector baseline;
    private final NoComparisonHint noComparisonHint;
    private Optional<JComponent> comparison = Optional.empty();

    AccessToolbar(CheckAccessControl checkAccess, Runnable refreshListings, BaselineSelector baseline) {
        super(new WrapLayout(FlowLayout.LEADING, 8, 4));
        this.checkAccess = checkAccess.button();
        this.baseline = baseline;
        this.noComparisonHint = checkAccess.noComparisonHint();
        Tooltips.set(refresh, RELIST_TOOLTIP);
        refresh.addActionListener(event -> refreshListings.run());
        JLabel explanation = SwingHtmlGuard.label(EXPLANATION);
        explanation.setForeground(ThemeColors.muted());
        add(this.checkAccess);
        add(SwingHtmlGuard.label("Baseline"));
        add(baseline);
        add(refresh);
        add(explanation);
        add(noComparisonHint);
    }

    void show(AccessSnapshot snapshot, boolean running) {
        refresh.setEnabled(snapshot.connected() && !running);
        Tooltips.set(refresh, running ? RELIST_WHILE_RUNNING : RELIST_TOOLTIP);
        baseline.show(snapshot, running);
        comparison.ifPresent(control -> control.setEnabled(!running));
    }

    void showComparison(JComponent control) {
        comparison.ifPresent(this::remove);
        comparison = Optional.of(control);
        add(control, getComponentZOrder(baseline) + 1);
        revalidate();
    }

    JButton checkButton() {
        return checkAccess;
    }

    BaselineSelector baselineSelector() {
        return baseline;
    }

    NoComparisonHint noComparisonHint() {
        return noComparisonHint;
    }

    JButton refreshButton() {
        return refresh;
    }
}
