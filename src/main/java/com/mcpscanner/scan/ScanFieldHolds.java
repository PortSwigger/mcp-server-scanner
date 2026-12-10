package com.mcpscanner.scan;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.scan.field.AddedArgumentRegistry;
import com.mcpscanner.scan.request.ScanMessage;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

public final class ScanFieldHolds {

    private final AddedArgumentRegistry addedArguments;
    private final MetaEnvelopeCarriers metaEnvelopeCarriers;

    public ScanFieldHolds(AddedArgumentRegistry addedArguments, MetaEnvelopeCarriers metaEnvelopeCarriers) {
        this.addedArguments = Objects.requireNonNull(addedArguments);
        this.metaEnvelopeCarriers = Objects.requireNonNull(metaEnvelopeCarriers);
    }

    public Runnable hold(List<ScanMessage> messages, List<HttpRequest> requests) {
        List<String> addedArgumentBodies = new ArrayList<>();
        Runnable releaseAddedArguments = () -> addedArgumentBodies.forEach(addedArguments::release);
        try {
            holdAddedArguments(messages, requests, addedArgumentBodies);
            Runnable releaseEnvelopes = metaEnvelopeCarriers.hold(messages, requests);
            return () -> {
                releaseAddedArguments.run();
                releaseEnvelopes.run();
            };
        } catch (RuntimeException failure) {
            releaseAddedArguments.run();
            throw failure;
        }
    }

    private void holdAddedArguments(List<ScanMessage> messages, List<HttpRequest> requests, List<String> held) {
        for (int i = 0; i < messages.size(); i++) {
            Optional<ArgumentPath> added = messages.get(i).addedArgument();
            if (added.isPresent()) {
                String body = requests.get(i).bodyToString();
                addedArguments.record(body, added.get());
                held.add(body);
            }
        }
    }
}
