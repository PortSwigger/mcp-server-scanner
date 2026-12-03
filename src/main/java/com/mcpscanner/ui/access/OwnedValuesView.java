package com.mcpscanner.ui.access;

import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.OwnedValue;
import com.mcpscanner.identity.OwnedValueStore;
import com.mcpscanner.ui.widgets.Edt;
import com.mcpscanner.ui.widgets.SectionHeading;
import com.mcpscanner.ui.widgets.SelectionSizedComboBox;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.WholeRowScrollPane;
import com.mcpscanner.ui.widgets.WrapLayout;
import com.mcpscanner.ui.widgets.WrappingText;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagLayout;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.stream.IntStream;

final class OwnedValuesView extends JPanel {

    static final String NOTHING_SELECTED = "Select an ID to see how it was found.";
    private static final int GAP = 8;

    private final OwnedValueStore store;
    private final OwnedValueEdits edits;
    private final Supplier<List<Identity>> users;
    private final MiningDialogs dialogs;
    private final JComboBox<UserChoice> user = new SelectionSizedComboBox<>();
    private final List<JLabel> counts = List.of(new JLabel(), new JLabel(), new JLabel());
    private final OwnedValuesTableModel model = new OwnedValuesTableModel();
    private final JTable table = new OwnedValuesTable(model);
    private final OwnedValuesColumnWidths widths = new OwnedValuesColumnWidths(table);
    private final WrappingText path = new WrappingText(NOTHING_SELECTED);
    private final JPanel howFound = howFound();
    private final JButton add = SwingHtmlGuard.button("Add…");
    private final JButton edit = SwingHtmlGuard.button("Edit…");
    private final JButton delete = SwingHtmlGuard.button("Delete");
    private final JButton clear = SwingHtmlGuard.button("Clear collected IDs…");
    private final Runnable storeChanged = () -> Edt.run(this::refresh);

    OwnedValuesView(OwnedValueStore store, Supplier<List<Identity>> users, MiningDialogs dialogs) {
        super(new BorderLayout(0, GAP));
        this.store = store;
        this.edits = new OwnedValueEdits(store);
        this.users = users;
        this.dialogs = dialogs;
        setBorder(BorderFactory.createEmptyBorder(0, GAP, GAP, GAP));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        SwingHtmlGuard.guardTextColumns(table);
        table.getSelectionModel().addListSelectionListener(event -> selectionChanged());
        user.addActionListener(event -> showSelectedUser());
        add.addActionListener(event -> addValue());
        edit.addActionListener(event -> editValue());
        delete.addActionListener(event -> deleteValue());
        clear.addActionListener(event -> clearMined());
        add(actionsRow(), BorderLayout.NORTH);
        add(new WholeRowScrollPane(table), BorderLayout.CENTER);
        add(howFound, BorderLayout.SOUTH);
        store.addListener(storeChanged);
        refresh();
    }

    void dispose() {
        store.removeListener(storeChanged);
    }

    void refresh() {
        List<Identity> current = users.get();
        CollectedCounts total = CollectedCounts.of(current);
        for (int index = 0; index < counts.size(); index++) {
            counts.get(index).setText(total.parts().get(index));
        }
        showUsers(current);
    }

    JComboBox<UserChoice> userCombo() {
        return user;
    }

    List<JLabel> countLabels() {
        return counts;
    }

    JTable table() {
        return table;
    }

    WrappingText path() {
        return path;
    }

    JButton addButton() {
        return add;
    }

    JButton editButton() {
        return edit;
    }

    JButton deleteButton() {
        return delete;
    }

    JButton clearButton() {
        return clear;
    }

    private void showUsers(List<Identity> current) {
        Optional<String> selected = selectedUser().map(UserChoice::id);
        List<UserChoice> choices = current.stream().map(UserChoice::of).toList();
        user.removeAllItems();
        choices.forEach(user::addItem);
        choices.stream().filter(choice -> selected.filter(choice.id()::equals).isPresent()).findFirst()
                .ifPresent(user::setSelectedItem);
        showSelectedUser();
    }

    JPanel howFoundPanel() {
        return howFound;
    }

    private JPanel actionsRow() {
        JPanel totals = new JPanel(new FlowLayout(FlowLayout.LEADING, 0, 0));
        counts.forEach(count -> {
            if (totals.getComponentCount() > 0) {
                totals.add(Box.createHorizontalStrut(GAP * 2));
            }
            totals.add(count);
        });
        JPanel actions = new JPanel(new WrapLayout(FlowLayout.TRAILING, GAP, 0));
        JLabel label = SwingHtmlGuard.label("IDs for");
        label.setLabelFor(user);
        actions.add(label);
        actions.add(user);
        actions.add(add);
        actions.add(edit);
        actions.add(delete);
        actions.add(clear);
        JPanel centred = new JPanel(new GridBagLayout());
        centred.add(totals);
        JPanel row = new JPanel(new BorderLayout(GAP, 0));
        row.add(centred, BorderLayout.WEST);
        row.add(actions, BorderLayout.CENTER);
        return row;
    }

    private JPanel howFound() {
        JPanel panel = new JPanel(new BorderLayout(0, 4));
        panel.add(new SectionHeading("How this ID was found"), BorderLayout.NORTH);
        panel.add(path, BorderLayout.CENTER);
        panel.setVisible(false);
        return panel;
    }

    private void showSelectedUser() {
        model.show(selectedUser().map(choice -> store.valuesOf(choice.id()).all()).orElse(List.of()));
        widths.apply();
        add.setEnabled(selectedUser().isPresent());
        clear.setEnabled(selectedUser().isPresent());
        selectionChanged();
    }

    private void selectionChanged() {
        Optional<OwnedValue> row = selectedValue();
        edit.setEnabled(row.filter(EnteredValue.class::isInstance).isPresent());
        delete.setEnabled(row.isPresent());
        path.setText(row.flatMap(this::howFound).orElse(NOTHING_SELECTED));
        howFound.setVisible(row.isPresent());
        revalidate();
    }

    private Optional<String> howFound(OwnedValue value) {
        return selectedUser().map(choice -> CollectedIdPath.describe(choice.name(), value,
                store.valuesOf(choice.id()).mined()));
    }

    private void addValue() {
        selectedUser().ifPresent(choice -> dialogs.enterValue(this, choice.name(), Optional.empty())
                .ifPresent(value -> edits.add(choice.id(), value)));
    }

    private void editValue() {
        Optional<UserChoice> choice = selectedUser();
        Optional<EnteredValue> current = selectedValue().filter(EnteredValue.class::isInstance)
                .map(EnteredValue.class::cast);
        if (choice.isPresent() && current.isPresent()) {
            dialogs.enterValue(this, choice.get().name(), current)
                    .ifPresent(replacement -> edits.replace(choice.get().id(), current.get(), replacement));
        }
    }

    private void deleteValue() {
        Optional<UserChoice> choice = selectedUser();
        selectedValue().ifPresent(value -> choice.ifPresent(owner -> edits.delete(owner.id(), value)));
    }

    private void clearMined() {
        selectedUser().ifPresent(choice -> {
            switch (dialogs.clearMined(this, new ClearCounts(choice.name(), choice.collected(), collectedByAll()))) {
                case THIS_USER -> store.clearMined(choice.id());
                case ALL_USERS -> store.clearAllMined();
                case CANCEL -> { }
            }
        });
    }

    private int collectedByAll() {
        return IntStream.range(0, user.getItemCount()).map(index -> user.getItemAt(index).collected()).sum();
    }

    private Optional<UserChoice> selectedUser() {
        return Optional.ofNullable((UserChoice) user.getSelectedItem()).filter(Objects::nonNull);
    }

    private Optional<OwnedValue> selectedValue() {
        int row = table.getSelectedRow();
        return row < 0 ? Optional.empty() : model.at(table.convertRowIndexToModel(row));
    }
}
