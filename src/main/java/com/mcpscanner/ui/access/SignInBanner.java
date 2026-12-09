package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.WarningBanner;

import java.util.List;
import java.util.Optional;

final class SignInBanner extends WarningBanner {

    static final String OPEN_USERS = "Open Users";

    private Optional<IdentityShortcuts> shortcuts = Optional.empty();

    SignInBanner() {
        super("", SwingHtmlGuard.button(OPEN_USERS));
        actionButton().addActionListener(event -> shortcuts.ifPresent(IdentityShortcuts::openIdentities));
        actionButton().setEnabled(false);
        setVisible(false);
    }

    void setShortcuts(IdentityShortcuts value) {
        shortcuts = Optional.of(value);
        actionButton().setEnabled(true);
    }

    void show(List<SignInFailure> failures) {
        Optional<String> text = SignInBannerText.of(failures);
        text.ifPresent(this::setMessage);
        setVisible(text.isPresent());
    }
}
