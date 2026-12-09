package com.mcpscanner.access.mining;

import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.identity.MinedPass;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

final class IdentityMiner {

    private final Principal identity;
    private final MiningSettings settings;
    private final MiningKit kit;
    private final RequestAllowance allowance;
    private final StableExchange exchange;
    private final IdentitySightings sightings;
    private final Set<String> sentCalls = ConcurrentHashMap.newKeySet();
    private MiningStop stop = MiningStop.COMPLETED;
    private boolean finished;

    IdentityMiner(Principal identity, MiningSettings settings, MiningKit kit) {
        this.identity = identity;
        this.settings = settings;
        this.kit = kit;
        this.allowance = RequestAllowance.of(settings, kit.planner().mostRequests(settings));
        this.exchange = new StableExchange(kit.sender(), identity, allowance);
        this.sightings = new IdentitySightings(settings.valuesPerArgument());
    }

    boolean active() {
        return !finished;
    }

    String name() {
        return identity.name();
    }

    List<MiningCall> planned(int pass) {
        List<MiningCall> planned = pass == 1 ? kit.planner().firstPass() : kit.planner().fedPass(sightings);
        return planned.stream().filter(call -> !sentCalls.contains(key(call))).filter(new DistinctCalls()::firstSeen)
                .toList();
    }

    List<Supplier<CallOutcome>> sends(int pass, List<MiningCall> approved) {
        List<Supplier<CallOutcome>> sends = new ArrayList<>();
        for (MiningCall call : approved) {
            if (!allowance.reserve(StableExchange.sendsFor(call))) {
                break;
            }
            sentCalls.add(key(call));
            sends.add(() -> send(pass, call));
        }
        return sends;
    }

    void absorb(List<CallOutcome> outcomes) {
        int found = 0;
        for (CallOutcome outcome : outcomes) {
            found += sightings.add(outcome.sightings());
            stop = stop.completed() ? outcome.stop() : stop;
        }
        finished = !stop.completed() || found == 0 || allowance.exhausted();
    }

    IdentityRun run() {
        return new IdentityRun(identity.id(), sightings, allowance.sent(), allowance.warning(identity.id()), stop);
    }

    private CallOutcome send(int pass, MiningCall first) {
        List<Sighting> sightings = new ArrayList<>();
        Optional<MiningCall> next = Optional.of(first);
        while (next.isPresent()) {
            MiningCall call = next.get();
            Optional<MiningStop> halted = kit.halt().stop();
            if (halted.isPresent()) {
                return new CallOutcome(sightings, halted.get());
            }
            Optional<StableExchange.Replies> replies = exchange.send(call);
            if (replies.isEmpty()) {
                kit.halt().rateLimited();
                return new CallOutcome(sightings, MiningStop.RATE_LIMITED);
            }
            MinedPass found = new MinedPass(pass, call.sent());
            sightings.addAll(kit.replySightings().stable(call, replies.get().first(), replies.get().second(),
                    OwnerEvidence.of(identity)).stream().map(sighting -> sighting.foundOn(found)).toList());
            kit.control().progress().progressed(new MiningStep(identity.id(), pass, allowance.sent()));
            next = nextPage(call, replies.get().first());
        }
        return new CallOutcome(sightings, MiningStop.COMPLETED);
    }

    private Optional<MiningCall> nextPage(MiningCall call, MiningReply reply) {
        return call instanceof MiningCall.ResourceListing listing && reply.usable()
                ? listing.next(reply.result(), settings.listPages()).map(MiningCall.class::cast)
                        .filter(page -> sentCalls.add(key(page)))
                        .filter(page -> allowance.reserve(StableExchange.sendsFor(page)))
                : Optional.empty();
    }

    private static String key(MiningCall call) {
        return call.method() + call.params();
    }

    private static final class DistinctCalls {
        private final Set<String> seen = new HashSet<>();

        boolean firstSeen(MiningCall call) {
            return seen.add(key(call));
        }
    }
}
