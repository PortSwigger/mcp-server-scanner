package com.mcpscanner.access.comparison;

import com.mcpscanner.access.SyntheticCall;
import com.mcpscanner.checks.api.ReplayPermission;
import com.mcpscanner.checks.api.crossidentity.OperationReply;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;

final class GuestViewConfirmation {

    private final OperationSeed seed;
    private final boolean readOnlyItem;
    private final SyntheticResend resend;

    GuestViewConfirmation(OperationSeed seed, boolean readOnlyItem, SyntheticResend resend) {
        this.seed = seed;
        this.readOnlyItem = readOnlyItem;
        this.resend = resend;
    }

    static GuestViewConfirmation of(OperationSeed seed, ReplayPermission permission, SyntheticResend resend) {
        return new GuestViewConfirmation(seed, permission.replaysReadOnly(seed.item()), resend);
    }

    boolean confirms(OperationReply ownerReply, SyntheticCall noCredential, SyntheticCall fakeToken) {
        return readOnlyItem && fakeTokenStillGetsOwnersResult(ownerReply, fakeToken)
                && noCredentialStillGetsItsGuestView(ownerReply, noCredential);
    }

    private boolean fakeTokenStillGetsOwnersResult(OperationReply ownerReply, SyntheticCall fakeToken) {
        return ownerReply.sameResult(resend.resend(fakeToken.principal(), seed));
    }

    private boolean noCredentialStillGetsItsGuestView(OperationReply ownerReply, SyntheticCall noCredential) {
        OperationReply again = resend.resend(noCredential.principal(), seed);
        return noCredential.reply().sameResult(again) && !ownerReply.sameResult(again);
    }
}
