package com.mcpscanner.checks.catalog.ssrffilterbypass;

import java.util.Optional;
import java.util.regex.Pattern;

final class PortDependence {

    private static final Pattern REFUSED_CONNECTION = Pattern.compile(
            "(?i)ECONNREFUSED|connection refused|CONNECTION_REFUSED");

    private PortDependence() {
    }

    static boolean shown(FieldSender sender, Lead lead, int targetPort) {
        Optional<String> reply = lead.loopback().sentHostSignature();
        return reply.isPresent() && send(sender, lead, ProbeUrl.CLOSED_PORT)
                .filter(closed -> connectionShown(closed, reply.get(), targetPort)).isPresent()
                && reply.equals(send(sender, lead, targetPort));
    }

    private static boolean connectionShown(String closedPortReply, String targetPortReply, int targetPort) {
        return !closedPortReply.equals(targetPortReply) && (REFUSED_CONNECTION.matcher(closedPortReply).find()
                || !portsMasked(closedPortReply, targetPort).equals(portsMasked(targetPortReply, targetPort)));
    }

    private static String portsMasked(String reply, int targetPort) {
        return reply.replaceAll(portPattern(targetPort), "§port").replaceAll(portPattern(ProbeUrl.CLOSED_PORT), "§port");
    }

    private static String portPattern(int port) {
        return "(?<!\\d)" + port + "(?!\\d)";
    }

    private static Optional<String> send(FieldSender sender, Lead lead, int port) {
        return sender.send(lead.loopback().probe().onPort(port)).sentHostSignature();
    }
}
