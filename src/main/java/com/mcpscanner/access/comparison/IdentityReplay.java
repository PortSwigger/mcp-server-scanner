package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.checks.api.crossidentity.OperationReply;
import com.mcpscanner.checks.api.crossidentity.ProtocolVariant;
import com.mcpscanner.checks.shared.auth.oracle.PreDispatchRefusal;

import java.util.Optional;

final class IdentityReplay {

    private static final String PROBE = "peer_replay";

    private final PrincipalProbe probe;
    private final Replay replay;
    private final boolean resendable;

    IdentityReplay(PrincipalProbe probe, Replay replay, boolean resendable) {
        this.probe = probe;
        this.replay = replay;
        this.resendable = resendable;
    }

    IdentityReach reach() {
        ProtocolVariant captured = ProtocolVariant.asCaptured();
        if (replay.request().isEmpty()) {
            return IdentityReach.unreached(replay.reply(), captured);
        }
        if (probe.ownerResultReturned(PROBE, replay.reply())) {
            return IdentityReach.reached(replay.reply(), replay.request().get(), captured);
        }
        return replay.reply().success() ? IdentityReach.unreached(replay.reply(), captured) : downgraded();
    }

    IdentityReach atOlderVersions() {
        if (replay.request().isEmpty() || replay.reply().success()) {
            return IdentityReach.unreached(replay.reply(), ProtocolVariant.asCaptured());
        }
        return downgraded();
    }

    private IdentityReach downgraded() {
        IdentityReach reach = IdentityReach.unreached(replay.reply(), ProtocolVariant.asCaptured());
        for (ProtocolVariant variant : ProtocolVariant.downgradesFor(probe.kit().seed())) {
            if (!resendable && !PreDispatchRefusal.provenBy(reach.finalReply().exchange())) {
                probe.decide(PROBE + ":write_not_retried:refusal_does_not_prove_it_did_not_run");
                return reach;
            }
            Optional<HttpRequest> request = probe.kit().sessions().fresh(variant.apply(probe.asPrincipal()));
            if (request.isEmpty()) {
                probe.decide(PROBE + ":session_unavailable");
                return reach;
            }
            OperationReply reply = probe.reply(request.get());
            if (probe.ownerResultReturned(PROBE, reply)) {
                return accepted(IdentityReach.reached(reply, request.get(), variant));
            }
            reach = IdentityReach.unreached(reply, variant);
            if (reply.success()) {
                return reach;
            }
        }
        return reach;
    }

    private IdentityReach accepted(IdentityReach reach) {
        probe.decide(PROBE + ":accepted_at_protocol_" + reach.variant().label());
        return anonymousOpenAt(reach.variant()) ? reach.withdrawn() : reach;
    }

    private boolean anonymousOpenAt(ProtocolVariant variant) {
        if (!resendable && !PreDispatchRefusal.provenBy(probe.anonymous().reply().exchange())) {
            probe.decide(PROBE + ":anonymous_write_not_retried_at_protocol_" + variant.label());
            return true;
        }
        HttpRequest anonymous = variant.apply(probe.kit().anonymousSessionless());
        HttpRequest request = probe.kit().sessions().fresh(anonymous).orElse(anonymous);
        if (!probe.owner().sameResult(probe.reply(request))) {
            return false;
        }
        probe.decide(PROBE + ":anonymous_owner_result_at_protocol_" + variant.label());
        return true;
    }
}
