package com.mcpscanner.checks.catalog.downstreamrouteescape;

import com.mcpscanner.checks.shared.text.LiteralGate;

import java.util.regex.Pattern;

final class RejectionWording {

    private static final LiteralGate REJECTION = LiteralGate.startingWith(Pattern.compile(
            "\\b(?:invalid|not (?:allowed|permitted|a valid)|cannot (?:contain|be)|must not|denied|forbidden"
                    + "|illegal|rejected|unauthori[sz]ed|bad request|disallowed|prohibited|traversal)\\b",
            Pattern.CASE_INSENSITIVE),
            "invalid", "not ", "cannot ", "must not", "denied", "forbidden", "illegal", "rejected", "unauthori",
            "bad request", "disallowed", "prohibited", "traversal");

    boolean statedIn(String text) {
        return REJECTION.foundIn(text);
    }
}
