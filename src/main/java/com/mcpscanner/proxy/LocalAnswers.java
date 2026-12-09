package com.mcpscanner.proxy;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.function.Supplier;

public final class LocalAnswers implements Predicate<HttpRequest> {

    private final ProxyRouting routing;
    private final Supplier<Optional<HttpService>> proxyService;

    public LocalAnswers(ProxyRouting routing, Supplier<Optional<HttpService>> proxyService) {
        this.routing = Objects.requireNonNull(routing);
        this.proxyService = Objects.requireNonNull(proxyService);
    }

    @Override
    public boolean test(HttpRequest request) {
        return routing.answersLocally(request) || addressesTheProxy(request.httpService());
    }

    private boolean addressesTheProxy(HttpService service) {
        return proxyService.get()
                .filter(proxy -> proxy.host().equals(service.host()) && proxy.port() == service.port())
                .isPresent();
    }
}
