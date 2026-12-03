package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.AccessItemKey;
import com.mcpscanner.checks.api.Principal;

import javax.swing.BoxLayout;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JTable;
import java.awt.BorderLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

final class AccessMatrixView extends JPanel {

    private final AccessTableModel model;
    private final MatrixTables tables;
    private final AccessColumnWidths widths;
    private final AccessToolbar toolbar;
    private final CheckAccessControl checkAccess;
    private final AccessRowMenu rowMenu;
    private final SignInBanner signInBanner = new SignInBanner();
    private final AccessCountsLine counts = new AccessCountsLine(this::refilter);
    private final SymbolKey symbolKey = new SymbolKey();
    private final CellDetailPane detail;
    private AccessColumns columns = AccessColumns.plain();
    private List<SignInFailure> signInFailures = List.of();

    AccessMatrixView(CheckAccessControl checkAccess, AccessRowMenu rowMenu, CellDetailPane detail,
                     AccessToolbar toolbar) {
        super(new BorderLayout());
        this.model = new AccessTableModel(checkAccess.ticks());
        this.tables = new MatrixTables(model);
        this.widths = new AccessColumnWidths(tables, model);
        this.checkAccess = checkAccess;
        this.rowMenu = rowMenu;
        this.detail = detail;
        this.toolbar = toolbar;
        configureTable();
        add(stacked(toolbar, signInBanner, counts), BorderLayout.NORTH);
        add(tables.scrollPane(), BorderLayout.CENTER);
        add(stacked(symbolKey, detail), BorderLayout.SOUTH);
    }

    @Override
    public void doLayout() {
        super.doLayout();
        widths.fitToWidth();
    }

    JTable table() {
        return tables.scrolling();
    }

    MatrixTables tables() {
        return tables;
    }

    AccessTableModel model() {
        return model;
    }

    CheckAccessControl checkAccess() {
        return checkAccess;
    }

    AccessToolbar toolbar() {
        return toolbar;
    }

    AccessCountsLine counts() {
        return counts;
    }

    SymbolKey symbolKey() {
        return symbolKey;
    }

    CellDetailPane detail() {
        return detail;
    }

    SignInBanner signInBanner() {
        return signInBanner;
    }

    AngledHeader header() {
        return tables.header();
    }

    AccessColumnWidths widths() {
        return widths;
    }

    void show(AccessSnapshot next, Set<String> withoutIds, List<SignInFailure> failures) {
        signInFailures = List.copyOf(failures);
        columns = new AccessColumns(withoutIds, failures.stream().map(SignInFailure::identityId)
                .collect(Collectors.toUnmodifiableSet()));
        Optional<AccessItemKey> selectedItem = selectedRow().map(row -> row.item().key());
        Optional<Integer> selectedColumn = tables.selectedModelColumn();
        model.show(next, counts.filter(), columns);
        widths.apply();
        restoreSelection(selectedItem, selectedColumn);
        checkAccess.show(next);
        tables.tickAll().refresh();
        toolbar.show(next, checkAccess.running());
        signInBanner.show(signInFailures);
        counts.show(next);
        symbolKey.showBaseline(next.baseline().map(Principal::name).orElse("the baseline"));
        showDetail();
    }

    void setIdentityShortcuts(IdentityShortcuts shortcuts) {
        signInBanner.setShortcuts(shortcuts);
    }

    private void refilter() {
        show(model.snapshot(), columns.usersWithoutIds(), signInFailures);
    }

    private void configureTable() {
        tables.onSelectionChange(this::showDetail);
        tables.addMouseListener(new PopupTrigger());
    }

    private void showDetail() {
        detail.show(model.snapshot(), selectedRow(), selectedColumn());
        revalidate();
    }

    private Optional<AccessRow> selectedRow() {
        int row = tables.selectedRow();
        return row < 0 || row >= model.getRowCount() ? Optional.empty()
                : Optional.of(model.rowAt(tables.scrolling().convertRowIndexToModel(row)));
    }

    private AccessColumn selectedColumn() {
        return tables.selectedModelColumn().map(model::columnAt).orElse(new AccessColumn.Item());
    }

    private void restoreSelection(Optional<AccessItemKey> item, Optional<Integer> column) {
        int modelColumn = column.filter(index -> index < model.getColumnCount()).orElse(0);
        item.ifPresent(key -> {
            for (int index = 0; index < model.getRowCount(); index++) {
                if (model.rowAt(index).item().key().equals(key)) {
                    tables.select(index, modelColumn);
                    return;
                }
            }
        });
    }

    private static JPanel stacked(JComponent... parts) {
        JPanel stack = new JPanel();
        stack.setLayout(new BoxLayout(stack, BoxLayout.Y_AXIS));
        for (JComponent part : parts) {
            part.setAlignmentX(LEFT_ALIGNMENT);
            stack.add(part);
        }
        return stack;
    }

    private final class PopupTrigger extends MouseAdapter {
        @Override
        public void mousePressed(MouseEvent event) {
            showIfPopup(event);
        }

        @Override
        public void mouseReleased(MouseEvent event) {
            showIfPopup(event);
        }

        private void showIfPopup(MouseEvent event) {
            JTable table = (JTable) event.getComponent();
            int row = table.rowAtPoint(event.getPoint());
            int column = table.columnAtPoint(event.getPoint());
            if (!event.isPopupTrigger() || row < 0) {
                return;
            }
            table.changeSelection(row, Math.max(column, 0), false, false);
            JPopupMenu menu = rowMenu.menuFor(model.snapshot(), model.rowAt(table.convertRowIndexToModel(row)),
                    principalAt(table, column));
            menu.show(table, event.getX(), event.getY());
        }

        private Optional<Principal> principalAt(JTable table, int column) {
            return column < 0 ? Optional.empty()
                    : Optional.of(model.columnAt(table.convertColumnIndexToModel(column)))
                    .filter(AccessColumn.Identity.class::isInstance)
                    .map(identity -> ((AccessColumn.Identity) identity).principal());
        }
    }
}
