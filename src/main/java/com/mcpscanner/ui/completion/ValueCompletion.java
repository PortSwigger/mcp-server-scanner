package com.mcpscanner.ui.completion;

import com.mcpscanner.ui.widgets.DialogOwner;
import com.mcpscanner.client.McpClientManager;
import com.mcpscanner.ui.detail.RowMenu;
import com.mcpscanner.ui.detail.SystemClipboard;

import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.Tooltips;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import java.awt.Component;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

public final class ValueCompletion implements CompletionMenus {

    public static final String MENU_LABEL = "Ask server for values";

    private final CompletionGateway gateway;
    private final BackgroundValues background;
    private final Consumer<String> clipboard;
    private final CompletionDialogs dialogs;

    ValueCompletion(CompletionGateway gateway, BackgroundValues background, CompletionDialogs dialogs,
                    Consumer<String> clipboard) {
        this.gateway = Objects.requireNonNull(gateway, "gateway");
        this.background = Objects.requireNonNull(background, "background");
        this.dialogs = Objects.requireNonNull(dialogs, "dialogs");
        this.clipboard = Objects.requireNonNull(clipboard, "clipboard");
    }

    public static ValueCompletion forClient(McpClientManager clientManager, BooleanSupplier connectedInUi,
                                            DialogOwner owner) {
        return new ValueCompletion(new ClientCompletionGateway(clientManager, connectedInUi),
                new SwingWorkerBackgroundValues(), new AskValuesDialog(owner), SystemClipboard::copy);
    }

    @Override
    public RowMenu forPromptArguments(String promptName) {
        return argument -> Optional.of(menu(CompletionTarget.forPrompt(promptName, argument)));
    }

    @Override
    public RowMenu forTemplateVariables(String uriTemplate) {
        return variable -> Optional.of(menu(CompletionTarget.forTemplate(uriTemplate, variable)));
    }

    private JPopupMenu menu(Optional<CompletionTarget> target) {
        JPopupMenu menu = new JPopupMenu();
        menu.add(target.map(found -> askItem(menu, found))
                .orElseGet(() -> item(CompletionAvailability.MALFORMED_ITEM)));
        return menu;
    }

    private JMenuItem askItem(JPopupMenu menu, CompletionTarget target) {
        JMenuItem item = item(gateway.availability());
        item.addActionListener(event -> ask(menu.getInvoker(), target));
        return item;
    }

    private static JMenuItem item(CompletionAvailability availability) {
        JMenuItem item = SwingHtmlGuard.literal(new JMenuItem(), MENU_LABEL);
        item.setEnabled(availability.isAvailable());
        Tooltips.set(item, availability.unavailableReason());
        return item;
    }

    private void ask(Component parent, CompletionTarget target) {
        dialogs.askForValues(parent, target.argumentName(),
                (typedSoFar, showOnEdt) -> background.run(() -> values(target, typedSoFar), showOnEdt))
                .ifPresent(clipboard);
    }

    private ServerValues values(CompletionTarget target, String typedSoFar) {
        try {
            return ServerValues.of(gateway.complete(target.withCurrentValue(typedSoFar)));
        } catch (RuntimeException failure) {
            return ServerValues.failure(failure);
        }
    }
}
