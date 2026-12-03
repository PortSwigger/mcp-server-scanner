package com.mcpscanner.access.comparison;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import com.mcpscanner.access.SyntheticCall;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.crossidentity.OperationReply;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;
import com.mcpscanner.mcp.Leaf;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

final class FailOpenFindings {

    static final String NO_CREDENTIAL_REPLAY = "no-credential-replay";
    static final String FAKE_TOKEN_REPLAY = "fake-token-replay";

    private final OperationSeed seed;
    private final Principal owner;
    private final List<String> ownedValuesInCall;
    private final GuestViewConfirmation guestView;

    FailOpenFindings(OperationSeed seed, Principal owner, Map<String, String> ownerReferences,
                     GuestViewConfirmation guestView) {
        this.seed = seed;
        this.owner = owner;
        this.guestView = guestView;
        this.ownedValuesInCall = SelectorControl.ownedSelectors(seed, ownerReferences).map(Leaf::text).distinct().toList();
    }

    List<FailOpenTrial> trials(OperationReply ownerReply, SyntheticReplies replies, AccessExpectation expectation) {
        if (!ownerReply.substantive() || expectation == AccessExpectation.SHARED_BY_DESIGN) {
            return List.of();
        }
        return replies.noCredentialCall()
                .map(call -> trials(ownerReply, call, replies.fakeTokenCall()))
                .orElse(List.of());
    }

    private List<FailOpenTrial> trials(OperationReply ownerReply, SyntheticCall noCredential,
                                       Optional<SyntheticCall> fakeToken) {
        NoCredentialAnswer answer = NoCredentialAnswer.of(ownerReply, noCredential.reply());
        return Stream.concat(noCredentialTrial(ownerReply, noCredential, answer).stream(),
                fakeTokenTrial(ownerReply, noCredential, answer, fakeToken).stream()).toList();
    }

    private Optional<FailOpenTrial> noCredentialTrial(OperationReply ownerReply, SyntheticCall noCredential,
                                                      NoCredentialAnswer answer) {
        if (!carriesOwnedValues() || !answer.usable()) {
            return Optional.empty();
        }
        Optional<Finding> finding = answer == NoCredentialAnswer.OWNERS_RESULT
                ? Optional.of(noCredentialFinding(ownerReply, noCredential)) : Optional.empty();
        return Optional.of(new FailOpenTrial(FailOpenCaller.NO_CREDENTIAL, finding));
    }

    private Optional<FailOpenTrial> fakeTokenTrial(OperationReply ownerReply, SyntheticCall noCredential,
                                                   NoCredentialAnswer answer, Optional<SyntheticCall> fakeToken) {
        if (!answer.distinctFromOwner()) {
            return Optional.empty();
        }
        return fakeToken.filter(call -> NoCredentialAnswer.of(ownerReply, call.reply()).usable())
                .map(call -> new FailOpenTrial(FailOpenCaller.FAKE_TOKEN,
                        fakeTokenFailedOpen(ownerReply, noCredential, answer, call)
                                ? Optional.of(fakeTokenFinding(ownerReply, noCredential, answer, call))
                                : Optional.empty()));
    }

    private boolean fakeTokenFailedOpen(OperationReply ownerReply, SyntheticCall noCredential,
                                        NoCredentialAnswer answer, SyntheticCall fakeToken) {
        return ownerReply.sameResult(fakeToken.reply())
                && (!answer.needsConfirmation() || guestView.confirms(ownerReply, noCredential, fakeToken));
    }

    private boolean carriesOwnedValues() {
        return !ownedValuesInCall.isEmpty();
    }

    private Finding noCredentialFinding(OperationReply ownerReply, SyntheticCall call) {
        return new Finding(FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA, NO_CREDENTIAL_REPLAY,
                AuditIssueConfidence.FIRM, "Calling " + seed.label() + " with no credential returned "
                        + owner.name() + "'s exact result" + ownedValuesNote() + ".",
                call.principal(), List.of(ownerReply.exchange(), call.reply().exchange()));
    }

    private Finding fakeTokenFinding(OperationReply ownerReply, SyntheticCall noCredential,
                                     NoCredentialAnswer answer, SyntheticCall call) {
        FindingKind kind = carriesOwnedValues() ? FindingKind.FAKE_TOKEN_REACHES_OWNED_DATA
                : FindingKind.FAKE_TOKEN_ACCEPTED;
        return new Finding(kind, FAKE_TOKEN_REPLAY, AuditIssueConfidence.FIRM, "Calling " + seed.label()
                + " with no credential " + answer.description() + ", but a fabricated token returned "
                + owner.name() + "'s exact result" + ownedValuesNote() + ".", call.principal(),
                List.of(ownerReply.exchange(), noCredential.reply().exchange(), call.reply().exchange()));
    }

    private String ownedValuesNote() {
        return carriesOwnedValues() ? " for " + owner.name() + "'s " + String.join(", ", ownedValuesInCall) : "";
    }
}
