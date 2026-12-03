package com.mcpscanner.ui.access;

import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.checks.api.crossidentity.SyntheticLabel;

import java.util.List;
import java.util.Optional;

sealed interface AccessColumn {

    String SEPARATOR = " · ";

    String title();

    default String headerText() {
        return title();
    }

    default boolean angled() {
        return false;
    }

    default boolean flagged() {
        return false;
    }

    default boolean frozen() {
        return false;
    }

    default Optional<String> note() {
        return Optional.empty();
    }

    record Tick() implements AccessColumn {
        @Override
        public String title() {
            return "Check";
        }

        @Override
        public boolean frozen() {
            return true;
        }
    }

    record Result() implements AccessColumn {
        @Override
        public String title() {
            return "Result";
        }

        @Override
        public boolean frozen() {
            return true;
        }
    }

    record Item() implements AccessColumn {
        @Override
        public String title() {
            return "Item";
        }

        @Override
        public boolean frozen() {
            return true;
        }
    }

    record Identity(Principal principal, boolean baseline, PrincipalRole baselineRole, List<String> problems)
            implements AccessColumn {

        static final String NO_IDS = "no IDs";
        static final String WITHOUT_IDS_NOTE = "No IDs collected for this user, so other users' IDs look private. "
                + "Give this user some data.";

        public Identity {
            problems = List.copyOf(problems);
        }

        Identity(Principal principal, boolean baseline, List<String> problems) {
            this(principal, baseline, PrincipalRole.PRIMARY, problems);
        }

        Identity(Principal principal) {
            this(principal, false, List.of());
        }

        boolean withoutIds() {
            return problems.contains(NO_IDS);
        }

        boolean notSignedIn() {
            return problems.contains(AccessColumns.NOT_SIGNED_IN);
        }

        @Override
        public String headerText() {
            return PrincipalLabels.columnTag(principal, baseline, baselineRole).map(tag -> principal.name() + SEPARATOR + tag)
                    .orElse(principal.name());
        }

        @Override
        public String title() {
            StringBuilder title = new StringBuilder(headerText());
            problems.forEach(problem -> title.append(SEPARATOR).append(problem));
            return title.toString();
        }

        @Override
        public boolean angled() {
            return true;
        }

        @Override
        public boolean flagged() {
            return !problems.isEmpty();
        }

        @Override
        public Optional<String> note() {
            return withoutIds() ? Optional.of(WITHOUT_IDS_NOTE) : Optional.empty();
        }
    }

    sealed interface Synthetic extends AccessColumn {

        SyntheticLabel label();

        @Override
        default String title() {
            return label().label();
        }

        @Override
        default boolean angled() {
            return true;
        }

        @Override
        default Optional<String> note() {
            return Optional.of(label().explanation());
        }

        default String principalId() {
            return label().principalId();
        }

        default String withThe() {
            return label().withThe();
        }
    }

    record Anonymous() implements Synthetic {
        @Override
        public SyntheticLabel label() {
            return SyntheticLabel.NO_CREDENTIAL;
        }
    }

    record FakeToken() implements Synthetic {
        @Override
        public SyntheticLabel label() {
            return SyntheticLabel.FAKE_TOKEN;
        }
    }

    record Spacer() implements AccessColumn {
        @Override
        public String title() {
            return "";
        }
    }
}
