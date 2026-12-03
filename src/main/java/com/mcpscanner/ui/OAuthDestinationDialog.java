package com.mcpscanner.ui;

import com.mcpscanner.auth.oauth.OAuthUrlValidator;
import com.mcpscanner.auth.oauth.safety.SuspiciousDestinationGate.Reason;
import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import com.mcpscanner.ui.widgets.dialog.FactList;
import com.mcpscanner.ui.widgets.dialog.FactList.Fact;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

final class OAuthDestinationDialog {

    static final String TITLE = "Fetch this OAuth URL?";
    static final String SENTENCE = "The server pointed the extension at a URL that looks unsafe to fetch. Nothing is "
            + "sent until you choose.";
    static final String PLAIN_HTTP_WARNING = "Plain HTTP: someone on the network path could read or change the "
            + "OAuth flow, including tokens.";
    static final String DONT_FETCH = "Don't fetch";
    static final String FETCH = "Fetch anyway";
    private static final Map<String, String> FLAGS = Map.ofEntries(
            Map.entry(OAuthUrlValidator.CLASSIFICATION_LOOPBACK, "Loopback address"),
            Map.entry(OAuthUrlValidator.CLASSIFICATION_PRIVATE, "Private network address"),
            Map.entry(OAuthUrlValidator.CLASSIFICATION_LINK_LOCAL, "Link-local address"),
            Map.entry(OAuthUrlValidator.CLASSIFICATION_CLOUD_METADATA, "Cloud metadata address"),
            Map.entry(OAuthUrlValidator.CLASSIFICATION_MULTICAST, "Multicast address"),
            Map.entry(OAuthUrlValidator.CLASSIFICATION_UNSPECIFIED, "Unspecified address"),
            Map.entry(OAuthUrlValidator.CLASSIFICATION_CROSS_ORIGIN, "Different origin from the MCP server"),
            Map.entry(OAuthUrlValidator.CLASSIFICATION_PLAIN_HTTP_NON_LOOPBACK, "Plain HTTP"),
            Map.entry(OAuthUrlValidator.CLASSIFICATION_HTTP_DOWNGRADE, "Downgrade from HTTPS to HTTP"));

    private OAuthDestinationDialog() {
    }

    static DialogShell<Boolean> shell(Reason reason) {
        return DialogShell.asking(TITLE, false)
                .saying(SENTENCE)
                .showing(new FactList(facts(reason)))
                .warning(plainHttp(reason) ? PLAIN_HTTP_WARNING : null)
                .enterAction(DialogAction.answering(DONT_FETCH, false))
                .action(DialogAction.answering(FETCH, true));
    }

    static List<Fact> facts(Reason reason) {
        List<Fact> facts = new ArrayList<>(List.of(new Fact("URL", String.valueOf(reason.destination())),
                new Fact("Purpose", reason.purpose().label())));
        if (reason.resolvedAddress() != null) {
            facts.add(new Fact("Resolves to", reason.resolvedAddress()));
        }
        facts.add(new Fact("Why flagged", whyFlagged(reason.classifications())));
        if (reason.purpose().sourceUrl() != null) {
            facts.add(new Fact("Referenced by", reason.purpose().sourceUrl().toString()));
        }
        return facts;
    }

    static String whyFlagged(List<String> classifications) {
        return classifications.stream().map(flag -> FLAGS.getOrDefault(flag, flag))
                .collect(Collectors.joining(", "));
    }

    private static boolean plainHttp(Reason reason) {
        return reason.classifications().contains(OAuthUrlValidator.CLASSIFICATION_PLAIN_HTTP_NON_LOOPBACK);
    }
}
