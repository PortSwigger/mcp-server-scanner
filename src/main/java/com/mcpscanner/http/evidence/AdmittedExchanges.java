package com.mcpscanner.http.evidence;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.http.EmptyResponse;
import com.mcpscanner.http.ReceivedExchanges;

import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.Predicate;

public final class AdmittedExchanges implements ReceivedExchanges {

    private final ReceivedExchanges admitted;
    private final Predicate<HttpRequest> answeredLocally;
    private final ReportedEvidence evidence;
    private final Consumer<RuntimeException> unadmitted;

    public AdmittedExchanges(ReceivedExchanges admitted, Predicate<HttpRequest> answeredLocally,
                             ReportedEvidence evidence, Consumer<RuntimeException> unadmitted) {
        this.admitted = Objects.requireNonNull(admitted);
        this.answeredLocally = Objects.requireNonNull(answeredLocally);
        this.evidence = Objects.requireNonNull(evidence);
        this.unadmitted = Objects.requireNonNull(unadmitted);
    }

    @Override
    public void received(HttpRequestResponse exchange) {
        try {
            admit(exchange);
        } catch (RuntimeException unreadable) {
            unadmitted.accept(unreadable);
        }
    }

    @Override
    public boolean accepting() {
        return admitted.accepting();
    }

    @Override
    public long exchangeLimit() {
        return admitted.exchangeLimit();
    }

    @Override
    public void oversized() {
        admitted.oversized();
    }

    @Override
    public void unbuilt(RuntimeException failure) {
        unadmitted.accept(failure);
    }

    private void admit(HttpRequestResponse exchange) {
        if (fromTheTarget(exchange)) {
            admitted.received(evidence.sentinelFree(exchange));
        }
    }

    private boolean fromTheTarget(HttpRequestResponse exchange) {
        return exchange != null && exchange.request() != null && exchange.response() != null
                && !EmptyResponse.is(exchange.response()) && !answeredLocally.test(exchange.request());
    }
}
