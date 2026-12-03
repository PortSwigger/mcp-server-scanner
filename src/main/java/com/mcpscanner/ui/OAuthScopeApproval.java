package com.mcpscanner.ui;

import com.mcpscanner.auth.oauth.OAuthException;
import com.mcpscanner.core.oauth.AuthorizationApproval;
import com.mcpscanner.ui.widgets.DialogOwner;
import com.mcpscanner.ui.widgets.Edt;

import javax.swing.SwingUtilities;
import java.awt.Component;
import java.lang.reflect.InvocationTargetException;
import java.net.URI;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;

final class OAuthScopeApproval {
    private final URI issuer;
    private final URI resource;
    private final String clientId;
    private final Function<ScopeRequest, Boolean> dialog;
    private final Consumer<String> declineLog;

    OAuthScopeApproval(DialogOwner owner, Component parent, URI issuer, URI resource, String clientId,
                       Consumer<String> declineLog) {
        this(issuer, resource, clientId, request -> ScopeIncreaseDialog.shell(request).ask(owner, parent),
                declineLog);
    }

    OAuthScopeApproval(URI issuer, URI resource, String clientId, Function<ScopeRequest, Boolean> dialog) {
        this(issuer, resource, clientId, dialog, message -> { });
    }

    OAuthScopeApproval(URI issuer, URI resource, String clientId, Function<ScopeRequest, Boolean> dialog,
                       Consumer<String> declineLog) {
        this.issuer = issuer;
        this.resource = resource;
        this.clientId = clientId;
        this.dialog = dialog;
        this.declineLog = declineLog;
    }

    AuthorizationApproval approve(Set<String> scopes) {
        if (SwingUtilities.isEventDispatchThread()) {
            throw new OAuthException("OAuth scope authorization requires a background task; reconnect to continue");
        }
        boolean approved;
        try {
            approved = Edt.await(() -> Boolean.TRUE.equals(
                    dialog.apply(new ScopeRequest(scopes, issuer, resource, clientId))));
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            throw new OAuthException("OAuth scope approval interrupted; reconnect to continue", failure);
        } catch (InvocationTargetException failure) {
            throw new OAuthException("Cannot display OAuth scope approval; reconnect to continue", failure);
        }
        if (approved) {
            return AuthorizationApproval.APPROVED;
        }
        declineLog.accept("OAuth scope increase declined (" + scopes.stream().sorted().collect(Collectors.joining(", "))
                + "); requests that need these scopes will be rejected");
        return AuthorizationApproval.DENIED;
    }
}
