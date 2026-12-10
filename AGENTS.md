# AGENTS.md

A Burp Suite extension that security-tests MCP (Model Context Protocol) servers: it discovers tools, resources, templates and prompts, builds JSON-RPC requests with insertion points and scans them with its own checks (optionally alongside Burp's). In Burp Suite Community it connects, browses, asks the server for values and sends to Repeater and Organizer; scanning, Check access and Collect IDs need **Burp Suite Professional** (and Collaborator for the out-of-band checks).

Architecture overview: [ARCHITECTURE.md](./ARCHITECTURE.md). Java 17.

## Commands

```bash
./gradlew build                                   # compile + unit tests + ArchUnit guards + request budgets
./gradlew test --tests McpRequestDetectorTest     # one test class
./gradlew shadowJar                               # fat JAR Burp loads: build/libs/mcp-server-scanner-extension-<version>-all.jar
./gradlew harnessJar                              # the same JAR plus the test automation (-harness.jar), loaded by cveTargetsBurp and burpCanary
./gradlew dependencies --write-locks              # after changing a dependency (gradle.lockfile mismatch)
./gradlew cveTargets [-Pcheck=<id>] [-Ptarget=<id>] [-Psmoke]   # CVE harness, needs Docker, not part of build
./gradlew cveTargetsBurp [-PburpConfig=extensions-only|with-builtins]  # same arms through headless Burp Pro
./gradlew cveTargetsBurp -Psmoke -PburpConfig=extensions-only -PcveParallel=3   # consolidated run: one real pair per check through Burp, 3 arms at once
./gradlew cveTargetsLifecycle                     # harness self-test
./gradlew burpCanary                              # Burp send-latency canary (Burp Pro jar via -PburpJar or BURP_JAR)
./gradlew slowLinkTest                            # 100 ms-per-hop latency test; run `uv sync` in test-server/ once first
./gradlew editionUiTest                           # Swing tab built as Community and as Professional (tag edition-ui), not part of build
./gradlew uiRenders                               # paints the Access tab offscreen to build/ui-renders (700/1000/1600 px, light and dark), not part of build
```

- **Always run `./gradlew shadowJar` after a code change**: the fat JAR is what gets loaded into Burp.
- Commit `gradle.lockfile` whenever you regenerate it.
- Run `editionUiTest` after changing what either edition shows in the tab, and `uiRenders` after changing the Access tab's layout, then look at the PNGs.
- `build` does not run the latency or CVE suites (localhost hides serialised sends and locks held across a send): run `slowLinkTest` after changing send paths, locking or concurrency, `burpCanary` after changing connection reuse, and `cveTargets -Pcheck=<id>` after changing a check.
- Raise a declared concurrency in `SlowLinkIT` only when the code really sends that many requests at once, never to make it pass.

## Adding a check

Every check is exactly one of three kinds: `INSERTION_POINT` (once per fuzzed field), `REQUEST` (once per scanned request) or `HOST` (once per host trial, retried until conclusive by `HostAudits`). To add one, change no shared code:

1. Create `src/main/java/com/mcpscanner/checks/catalog/<check>/` with the check, a `<Check>Descriptor` constant, a `<Check>Issues` class and a `CheckFactory` that builds it from `CheckServices`.
2. Add the factory's class name as one line in `src/main/resources/META-INF/services/com.mcpscanner.checks.api.CheckFactory` (test-only `fixture*` checks register in the same file under `src/test/resources`).

Rules a check must follow (most are enforced by tests):

- A catalog check never depends on another catalog check, and shared code never names one (`CatalogIsolationTest`). A check may use only `checks/api`, `checks/issue`, `checks/shared/**`, `mcp`, `logging`, the `core/` libraries, Montoya, Jackson and the JDK.
- No passive checks (`CheckDisciplineTest`). Retired checks stay retired (`DeletedTypesTest`).
- Every invocation that does not run, or stops early, logs why through `CheckLog.notRun` (`SkipLoggingGuardTest`). HOST checks never log or dedup their own claims; `HostAudits` does.
- A check reading the reply overrides `requiresReply()` so notifications are skipped for it.
- A check that calls the scanned item more than once per run overrides `McpCheck.seedCallsPerRun()` with that count (measured on test-server), or Scan's write-tool confirmation underestimates the calls a write tool receives.
- No check thread waits on Collaborator: register payloads with `CollaboratorWatch` and report through `CheckServices.lateIssues()`.
- Open probe sessions only through `checks/shared/session`; never DELETE or disturb the scanner's live session.
- When Burp refuses a `text/event-stream` reply, recover with a `StreamingFallback` from the shared `CheckServices.streamingFallbacks()` (never a check's own) and report what went outside Burp through `OutsideBurpSends`. Burp refuses only after the server has the request, so a refused probe that may write (`mcp/ResendableRequests`) is never sent again: it goes unanswered and the adapter logs it through `CheckLog.notRun`. Every check and the connection share which routes stream, so a probe on a known-streaming route goes straight outside Burp, once.
- OAuth checks send every authorization-server request through `checks/shared/oauth/OAuthHttp`, which sends it outside Burp's scan queue (`http/OutsideScanQueue`) so the server's `RateLimit-*` headers cannot make Burp throttle the whole scan (see ARCHITECTURE.md); they revoke every token they obtain and delete every client they register. A host that cannot be resolved or connected to (Burp throws a RuntimeException wrapping `UnknownHostException` or `ConnectException`) is no answer from that host (`OAuthHttp.NoAnswer.UNREACHABLE`, `http/UnreachableHost`), never a check crash. Issue evidence is always the raw exchange; never redact or mask it (`DeletedTypesTest`).
- If a change legitimately alters how many requests an operation sends, update its row in `performance/RequestBudgets` in the same change and say why.

## Traps

- **Do not replace the local proxy with a synchronous intercept in `HttpHandler`** (`RequestToBeSentAction.continueWith(...)` with a synthesised response). The hook fires too late in Burp's scanner pipeline and the request is already on the wire. The proxy is mandatory for SSE. The one exception is `Http1LoopbackRelay`, which uses `RequestToBeSentAction.spoof`.
- **Pro-only features are built only in the Pro wiring** (`ProfessionalFeatures`, created only when `BurpEdition` is Professional) and never constructed in Community: no scanner, Collaborator, site map, scan engine, Check access, Collect IDs, compared-user discovery or connect-time capability probes (`UnadvertisedCapabilityDiscovery`) from the always-built wiring. Guarded by `architecture/ProfessionalOnlyWiringTest`, `McpScannerExtensionCommunityTest`, and by `McpScannerTabCommunityTest` and `McpScannerTabProfessionalTest` in `editionUiTest` (not part of `build`); a new Pro-only method in `McpScannerExtension` must be added to the guard's list.
- **Never read Burp's site map or `Audit.issues()` on the EDT**: it can deadlock Burp. Go through `ui/widgets/UiReads` / `OffEdtFeed` (Burp's user options export too: `ui/sendto/LiveSendToShortcuts`).
- **Server text never becomes Swing HTML.** `JLabel(text)` and `AbstractButton(text)` build the HTML view, and start fetching `<img>` URLs, inside the constructor, before `html.disable` can be set. Build labels and buttons only through `ui/widgets/SwingHtmlGuard` (`label`, `button`, `literal`), guard tables with `guardTextColumns`, and set tooltips through `Tooltips`. `CodeHygieneTest` forbids text-taking Swing label and button constructors and requires every label, button and renderer subclass to disable HTML in its constructor.
- **UI threads end on unload.** A one-shot background task from the tab (Send pair, token renewal, opening a link) runs on the tab's `ui/widgets/OneShotTasks`, which `McpScannerTab.shutdown` stops; the UI starts no thread that unload does not stop.
- Burp refuses streamed (`text/event-stream`) replies to extensions. Recognise that only through `mcp/BurpStreamingRefusal`, never by Burp's obfuscated exception class names, which change between releases.
- **"Send requests through Burp"** (`ExtensionConfigStore.useBurpNetworking`) chooses Burp or the JDK client for the MCP connection's traffic and the OAuth auth probe's event-stream GET; read it per send through one selector (`SelectableProtocolTransport`, `NetworkingSelectedChallengeSender`), never scattered if/else. Other sends (OAuth flow and metadata, Check access, Collect IDs, checks) always use Burp. Sends outside Burp while it is on are the accepted exception for streamed replies: the JDK SSE client, the `StreamingFallback` JDK/raw-socket recoveries and stream probes, because Burp refuses `text/event-stream` replies to extensions (decision 2026-11-18, no workaround; see ARCHITECTURE.md). A Burp send that times out returns an empty reply (status 0, no bytes, `http/EmptyResponse`), not null: treat it as no answer.
- **Every exchange the extension receives goes to Burp's passive scan** (Professional, `passive/PassiveScanAudit`) from two hooks only: `http/HandingOverHttp` around `api.http()` and the Burp audit's Http, and `client/HandingOverTransport` around the JDK transport (legacy SSE: `proxy/SseScanSession`, `client/HandingOverSseExchanges`). A new send path must sit beneath one of them (or report through `OutsideBurpSends`); never hand over from a caller, and never block a send on it.
- **Issue evidence comes only from `http/evidence/WireRecord`** (Burp's own exchange, the JDK rendering, the socket tap) and passes through `http/evidence/ReportedEvidence`; never rebuild a response from our own status, headers or body (`architecture/EvidenceFidelityTest`). Known limits of the JDK path: response header names are lowercased and sorted, the reason phrase is the standard one for the status, and a complete body is shaped as Burp stores a reply it received (`BurpShapedReply`, measured in headless Burp 2026.11): a `gzip` or `deflate` body is the server's bytes decoded, `Content-Encoding` and `Transfer-Encoding` are dropped and `Content-Length` gives the body's length. A body that fails to decode, uses another coding or decodes past 8 MB keeps its bytes and `Content-Encoding` as read (Burp itself shows such a body as empty); a body cut by the cap keeps its head and bytes exactly as read.
- Checks compare or search reply bodies through `checks/shared/jsonrpc/ReplyBody` or `McpReply`, not `bodyToString()`: outside-Burp replies keep their SSE framing, and Burp's own replies their chunk framing.
- Read every untrusted response body through `mcp/BoundedBodyReader` (size cap).
- Build URL requests only with `http/BareRequests.fromUrl` (`CodeHygieneTest`): Montoya's `httpRequestFromUrl` starts from Burp's browser template and would send its headers to the target.
- Scanner sentinel headers (`X-Mcp-Scanner-*`, `ScannerSentinels`) route requests through the proxy and must never reach the target; anything forwarded upstream goes through sentinel stripping, or `McpHttpHandler` loops it back to the proxy.
- Never resend a request that may write: only handshakes, list and read methods, and tools/calls to a tool `ToolSafety.readsOnly` accepts (annotated read-only, or unannotated with a read-like name) are resent (`mcp/ResendableRequests`, `AccessItem.resendable`). Every other tool is sent once and never retried.
- A Scan never sends a `tools/call`, `resources/read`, `prompts/get`, `completion/complete` or `resources/subscribe` to an item the user did not select. A check calls only its seed's own item, or a tool from `CheckServices.scanSelections()` (the tool calls launched in the same scan as its seed, `mcp/LaunchedSelections`, registered by `McpScanLauncher` and the MCP-only scan); never a tool it found in its own `tools/list`. Guarded by `checks/selection/ScanCallsOnlySelectedItemsTest`.
- Never send a `tools/call` to a tool that needs opt-in without the user's confirmation: decide only through `mcp/ToolSafety`. Check access, Collect IDs and the Access ticks draw one line, `ToolSafety.readsOnly` (`AccessItem.writes`, `access/mining/ToolGate.writes`): a tool it accepts starts ticked and runs without a prompt; any other ticked tool is confirmed first (`CheckAccessRunner`'s `WriteReplayApproval`, `ui/MiningWriteConfirmation`). Scan confirms by the stricter `ToolSafety.mayWrite` (`ui/DestructiveScanGate`).
- Check access and Collect IDs call only what is ticked in the Access table (`ui/access/AccessTicks`, also the `MiningSelection` Collect IDs reads). Never add a second list of chosen tools; Scan's ticks in the tool view stay separate.
- The connected server's and compared users' credentials go only to the connected server's origin: a check attaches one only through `AuthStrategy.toward(target)` (or `PrincipalRequests`), and a check that cannot run without it implements `NeedsHeldCredentials` so the adapter skips other origins (`architecture/CredentialOriginTest`, `checks/selection/CredentialsStayOnTheirOriginTest`).
- Never persist a credential (token, secret, credential header value): settings and the identities document are saved without secrets, which live in memory only.
- MCP framing, negotiation and SSE semantics live only in the core libraries (`core/`, packages `com.mcpscanner.core.protocol`, `.oauth` and `.connection`). Do not reimplement them in the extension.
- Persisted setting keys keep old names (`mcp.mining.*`, `connectAs`, provenance `MINED`) so saved projects load; do not rename them. User-facing text says "Collect IDs" / "collected", never "mine".
- NanoHTTPD stays despite CVE-2022-21230 audit flags; mitigations live in `proxy/`.
- `engine` and `http` are low-level packages with strict allowed dependencies (`LayeringTest`, `CycleFreedomTest`).

## Testing

- JUnit 5, Mockito, AssertJ, ArchUnit. Call `MontoyaTestFactory.install()` in `@BeforeEach` so Montoya's static factories work outside Burp.
- An ArchUnit guard failure (`src/test/java/com/mcpscanner/architecture/`, `DeletedTypesTest` and friends) is a regression signal. Fix the code; do not delete or loosen the test.
- Fixtures and test servers must simulate a *real* bug, not just a permissive configuration, or the check under test is a false positive.
- `test-server/` is a deliberately vulnerable Python MCP server (uv, Python 3.11+, Streamable HTTP, optional TLS and mTLS).
- `CheckRunner` runs any catalog check against a live target without Burp (see ARCHITECTURE.md).
- Timing a GUI Burp on macOS: with the screen locked or Burp hidden, App Nap runs Burp's whole process at background priority (`ps -M -p <pid>` shows `4T` instead of `31T`), so scans take about five times as long, and any dialog speeds Burp up again for about 30 s. Before launching a Burp you time, run `defaults write <its bundle id> NSAppSleepDisabled -bool YES` (`lsappinfo list` shows the bundle id), then delete the key.

### CVE target harness

`cve-targets/<check-id>/<target-id>/` holds real vulnerable/fixed Docker pairs, each with a `compose.yaml` and a `target.json` manifest; the harness asserts each arm's declared fire/silent outcome and always tears it down. Full reference: [cve-targets/README.md](./cve-targets/README.md).

- Compose files must join the external `mcp-cve-targets` network and never create their own.
- Name helper services per target: the harness refuses to start an arm while another project on the network uses one of its helper service names, and within one run serialises arms that share a helper.
- `-Psmoke` keeps only targets marked `"smoke": true` (one fast real pair per check).
- A `silent` arm fails unless at least one check probe reached the target, except for a declared `knownMiss`.

## Package map (`src/main/java/com/mcpscanner/`)

- `McpScannerExtension`, `*Wiring`, `ExtensionFoundation` — entry point and object graph.
- `mcp` — protocol-level domain types shared by checks and scanning (request detection, bounded reads, SSE parsing, tool safety); `mcp/capability` holds which capability gates which method, answer shapes, well-formed probe params and the unknown-method control, shared by the `unadvertised-capability` check and the connect-time probe.
- `config` — persisted settings.
- `logging` — the in-process event log shown in the Logger tab.
- `http` — Burp HTTP plumbing leaf: request building, connection reuse, request counting, upstream evidence; `http/wire` is a raw-socket HTTP/1.1 sender.
- `client` — connecting to an MCP server: discovery, the scanner session, Burp and JDK transports, redirects, stale-connection resends; `CapabilityProbe` runs after discovery (`NONE` unless the Pro wiring installs `UnadvertisedCapabilityDiscovery`, which probes unadvertised completion only, so Scan covers it when it answered; Connect never sends anything that changes server state, so no `logging/setLevel` or `resources/subscribe`).
- `proxy` — local loopback proxy that sits between Burp's scanner and the target (SSE unwrapping, JSON-RPC id rewriting, credentials, evidence capture).
- `auth` — authentication strategies; `auth/oauth` OAuth 2.1 with PKCE, DCR and metadata discovery.
- `identity` — users (primary and compared), their credentials and owned values.
- `access` — Check access (cross-identity comparison), `access/listing` (the No credential and Fake token listing issues) and `access/mining` (collecting IDs).
- `checks` — `api` (kernel and kinds), `registry` (Montoya adapters), `issue` (issue rendering), `shared` (toolkits), `catalog/<check>` (one package per check).
- `scan` — request generator (`scan/request`), field and insertion-point generator (`scan/field`), launcher and scan modes.
- `signedin` — Professional-only Burp side of the OAuth consent check's signed-in trial (`SignedInConsent` port): the project opt-in, Burp's cookie jar, the Connect OAuth sign-in and browser consent observations. The tester's cookies go only to an authorization server on the MCP endpoint's own host or one approved by name (`config/SignInServerApprovals`); never relax that.
- `engine` — the extension's own scan engine (extension checks without Burp's built-in ones).
- `automation` (in `src/automation/java`, not `src/main`) — loopback-only test automation API used by the headless Burp harness. It ships only in the harness JAR (`./gradlew harnessJar`), found through `ExtensionAutomation` and `META-INF/services`; `check` fails if it reaches the release JAR.
- `ui` — Swing UI; `ui/state` holds the connection state machine.
