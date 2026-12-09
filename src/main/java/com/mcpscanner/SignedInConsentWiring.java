package com.mcpscanner;

import burp.api.montoya.MontoyaApi;
import com.mcpscanner.auth.oauth.BrowserLauncher;
import com.mcpscanner.auth.oauth.OAuthSignIn;
import com.mcpscanner.auth.oauth.SignInListener;
import com.mcpscanner.checks.api.SignedInConsent;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;
import com.mcpscanner.checks.shared.oauth.ProbeClientRegistrar;
import com.mcpscanner.config.SignedInConsentSetting;
import com.mcpscanner.signedin.BrowserConsentFallback;
import com.mcpscanner.signedin.BrowserConsentObservations;
import com.mcpscanner.signedin.BrowserConsentProbes;
import com.mcpscanner.signedin.BrowserConsentWalk;
import com.mcpscanner.signedin.BurpSignedInConsent;
import com.mcpscanner.signedin.ConnectSignInApprovals;
import com.mcpscanner.signedin.ConnectSignIns;
import com.mcpscanner.signedin.CookieJarSessions;
import com.mcpscanner.signedin.ProxyHistoryCookieOrigins;
import com.mcpscanner.signedin.ProbeWorker;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;

record SignedInConsentWiring(SignedInConsentSetting setting,
                             BrowserConsentObservations browserObservations,
                             SignedInConsent consent,
                             SignInListener connectSignIns,
                             ProbeWorker browserProbeWorker) {

    private static final Duration PROBE_CLEANUP_WAIT = Duration.ofSeconds(10);

    static SignedInConsentWiring create(MontoyaApi api, ExtensionFoundation foundation, ConnectionWiring connection,
                                        OAuthWiring oauth) {
        SignedInConsentSetting setting = new SignedInConsentSetting(foundation.configStore());
        BrowserConsentObservations observations = new BrowserConsentObservations();
        ConnectSignIns signIns = new ConnectSignIns();
        ProbeWorker browserProbeWorker = ProbeWorker.daemon(foundation.eventLog());
        listenToConnectSignIns(foundation, connection, oauth, signIns, List.of(new ConnectSignInApprovals(
                setting.approvals()), browserConsentFallback(foundation, connection, oauth, setting, observations,
                browserProbeWorker)));
        connection.resetOnDisconnect(List.of(observations::clear));
        foundation.configStore().addEndpointChangeListener(observations::clear);
        CookieJarSessions cookieJar = new CookieJarSessions(() -> api.http().cookieJar().cookies(),
                new ProxyHistoryCookieOrigins(filter -> api.proxy().history(filter)), Clock.systemUTC());
        return new SignedInConsentWiring(setting, observations,
                new BurpSignedInConsent(setting, signIns, cookieJar, observations),
                signIns, browserProbeWorker);
    }

    void addShutdownHooks(ShutdownHooks shutdown) {
        shutdown.add("Browser consent check", () -> browserProbeWorker.stop(PROBE_CLEANUP_WAIT));
    }

    private static void listenToConnectSignIns(ExtensionFoundation foundation, ConnectionWiring connection,
                                               OAuthWiring oauth, ConnectSignIns signIns,
                                               List<SignInListener> followers) {
        oauth.authorizationFlow().addSignInListener(new AllSignInListeners(
                Stream.concat(Stream.of(signIns), followers.stream()).toList()));
        connection.clientManager().addConnectAttemptListener(signIns::connectAttemptStarted);
        connection.clientManager().addConnectListener(signIns::connected);
        connection.resetOnDisconnect(List.of(signIns::disconnected));
        foundation.configStore().addEndpointChangeListener(signIns::forget);
    }

    private static BrowserConsentFallback browserConsentFallback(ExtensionFoundation foundation,
                                                                 ConnectionWiring connection, OAuthWiring oauth,
                                                                 SignedInConsentSetting setting,
                                                                 BrowserConsentObservations observations,
                                                                 ProbeWorker worker) {
        BrowserLauncher browser = BrowserLauncher.validated(BrowserLauncher.desktop(foundation.eventLog()),
                oauth.authorizationGate());
        BrowserConsentWalk walk = new BrowserConsentWalk(oauth.callbackListeners(), browser, Clock.systemUTC(),
                BrowserConsentWalk.CODE_WAIT, observations);
        BrowserConsentProbes probes = new BrowserConsentProbes(
                endpoint -> new ProbeClientRegistrar(new OAuthHttp(connection.burpHttp()), endpoint), walk,
                foundation.eventLog());
        return new BrowserConsentFallback(setting, worker, probes);
    }

    private record AllSignInListeners(List<SignInListener> listeners) implements SignInListener {

        @Override
        public void signedIn(OAuthSignIn signIn) {
            listeners.forEach(listener -> listener.signedIn(signIn));
        }

        @Override
        public void scopesWidened(OAuthSignIn signIn) {
            listeners.forEach(listener -> listener.scopesWidened(signIn));
        }
    }
}
