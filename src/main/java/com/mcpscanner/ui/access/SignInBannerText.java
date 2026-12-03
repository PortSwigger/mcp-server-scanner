package com.mcpscanner.ui.access;

import java.util.List;
import java.util.Optional;

final class SignInBannerText {

    private SignInBannerText() {
    }

    static Optional<String> of(List<SignInFailure> failures) {
        if (failures.isEmpty()) {
            return Optional.empty();
        }
        if (failures.size() == 1) {
            SignInFailure failure = failures.get(0);
            return Optional.of(failure.name() + " could not sign in (" + failure.reason() + "), so nothing can be "
                    + "replayed as " + failure.name() + ". Fix its credentials on the Users tab.");
        }
        return Optional.of(names(failures) + " could not sign in, so nothing can be replayed as them. Fix their "
                + "credentials on the Users tab.");
    }

    private static String names(List<SignInFailure> failures) {
        return NameList.joined(failures.stream().map(SignInFailure::name).toList());
    }
}
