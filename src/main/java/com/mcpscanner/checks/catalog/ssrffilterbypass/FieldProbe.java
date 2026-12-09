package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import com.mcpscanner.checks.api.RateLimitedSends;

import java.util.concurrent.atomic.AtomicReference;

final class FieldProbe {

    private final HttpRequestResponse base;
    private final AuditInsertionPoint point;
    private final FetchField field;
    private final RateLimitedSends sends;
    private final String subject;
    private final AtomicReference<TargetPage> targetPage = new AtomicReference<>();

    FieldProbe(HttpRequestResponse base, AuditInsertionPoint point, FetchField field, RateLimitedSends sends,
               String subject) {
        this.base = base;
        this.point = point;
        this.field = field;
        this.sends = sends;
        this.subject = subject;
    }

    HttpRequestResponse base() {
        return base;
    }

    FetchField field() {
        return field;
    }

    String subject() {
        return subject;
    }

    int targetPort() {
        return base.httpService().port();
    }

    FieldSender prober() {
        return new FieldSender(point, sends.probes());
    }

    FieldSender confirmer() {
        return new FieldSender(point, sends.confirmations());
    }

    TargetPage targetPage() {
        return targetPage.updateAndGet(fetched -> fetched != null ? fetched
                : TargetPage.fetch(sends.confirmations(), base.request()));
    }
}
