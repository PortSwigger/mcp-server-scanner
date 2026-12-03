package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.Tooltips;

import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import java.util.List;
import java.util.Optional;

final class AccessRowMenu {

    private final AccessMatrix matrix;
    private final PairSender pairs;
    private final CheckAccessControl checkAccess;

    AccessRowMenu(AccessMatrix matrix, PairSender pairs, CheckAccessControl checkAccess) {
        this.matrix = matrix;
        this.pairs = pairs;
        this.checkAccess = checkAccess;
    }

    JPopupMenu menuFor(AccessSnapshot snapshot, AccessRow row, Optional<Principal> clicked) {
        JPopupMenu menu = new JPopupMenu();
        menu.add(item(AccessDetailText.NOT_A_PROBLEM,
                () -> matrix.setExpectation(row.item().key(), AccessExpectation.SHARED_BY_DESIGN),
                row.expectation() == AccessExpectation.SHARED_BY_DESIGN
                        ? Optional.of("Already marked as fine for everyone") : Optional.empty()));
        pairTargets(snapshot, row, clicked).forEach(principal -> menu.add(item(
                "Send " + row.owner().name() + " / " + principal.name() + " pair to Repeater",
                () -> pairs.send(row, principal), pairs.blocker(snapshot.connected()))));
        menu.addSeparator();
        menu.add(item("Check this item", () -> checkAccess.start(List.of(row)), checkAccess.blocker()));
        return menu;
    }

    private static List<Principal> pairTargets(AccessSnapshot snapshot, AccessRow row, Optional<Principal> clicked) {
        return clicked.filter(principal -> !row.ownedBy(principal)).map(List::of)
                .orElseGet(() -> snapshot.principals().stream().filter(principal -> !row.ownedBy(principal)).toList());
    }

    private static JMenuItem item(String label, Runnable action, Optional<String> blocker) {
        JMenuItem item = SwingHtmlGuard.literal(new JMenuItem(), label);
        item.addActionListener(event -> action.run());
        item.setEnabled(blocker.isEmpty());
        blocker.ifPresent(tip -> Tooltips.set(item, tip));
        return item;
    }
}
