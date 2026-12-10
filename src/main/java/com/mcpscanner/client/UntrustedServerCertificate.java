package com.mcpscanner.client;

import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.util.List;

public final class UntrustedServerCertificate {

    static final String HINT = "The server's TLS certificate is not trusted (for example, it is self-signed): requests"
            + " that do not go through Burp only accept certificates Java trusts. Turn on \""
            + BurpNetworkingSetting.NAME + "\" and connect with Streamable HTTP or modern HTTP, so Burp accepts the"
            + " server's certificate.";

    private static final List<Class<? extends Exception>> TRUST_FAILURES = List.of(
            CertificateException.class, CertPathBuilderException.class, CertPathValidatorException.class);

    private UntrustedServerCertificate() {
    }

    public static boolean caused(Throwable failure) {
        return FailureChain.of(failure).stream()
                .anyMatch(cause -> TRUST_FAILURES.stream().anyMatch(type -> type.isInstance(cause)));
    }
}
