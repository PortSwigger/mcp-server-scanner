package com.mcpscanner.ui.access;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SignInBannerTextTest {

    private static final SignInFailure BOB = new SignInFailure("bob", "bob", "token expired");
    private static final SignInFailure CAROL = new SignInFailure("carol", "carol", "401");
    private static final SignInFailure DAVE = new SignInFailure("dave", "dave", "no reply");

    @Test
    void showsNothingWhenEveryoneSignedIn() {
        assertThat(SignInBannerText.of(List.of())).isEmpty();
    }

    @Test
    void namesOneUserAndWhyItCouldNotSignIn() {
        assertThat(SignInBannerText.of(List.of(BOB))).contains("bob could not sign in (token expired), so nothing "
                + "can be replayed as bob. Fix its credentials on the Users tab.");
    }

    @Test
    void namesSeveralUsersInOneSentence() {
        assertThat(SignInBannerText.of(List.of(BOB, CAROL, DAVE))).contains("bob, carol and dave could not sign in, "
                + "so nothing can be replayed as them. Fix their credentials on the Users tab.");
    }
}
