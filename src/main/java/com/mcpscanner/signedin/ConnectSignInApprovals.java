package com.mcpscanner.signedin;

import com.mcpscanner.auth.oauth.OAuthSignIn;
import com.mcpscanner.auth.oauth.SignInListener;
import com.mcpscanner.config.SignInServerApprovals;

public final class ConnectSignInApprovals implements SignInListener {

    private final SignInServerApprovals approvals;

    public ConnectSignInApprovals(SignInServerApprovals approvals) {
        this.approvals = approvals;
    }

    @Override
    public void signedIn(OAuthSignIn signIn) {
        approvals.approve(signIn.authorizationEndpoint().getHost());
    }
}
