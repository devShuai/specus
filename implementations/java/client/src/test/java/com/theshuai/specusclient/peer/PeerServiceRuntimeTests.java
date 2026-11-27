package com.theshuai.specusclient.peer;

import com.fasterxml.jackson.databind.JsonNode;
import com.theshuai.common.clientauth.ClientAuthLoginResponse;
import com.theshuai.common.peermesh.LocalPeerService;
import com.theshuai.common.peermesh.PeerAdvertisedService;
import com.theshuai.common.peermesh.PeerControlMessage;
import com.theshuai.common.peermesh.PeerServiceDiscovery;
import com.theshuai.common.peermesh.PeerServiceSharingStatus;
import com.theshuai.common.util.JsonUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;

import static org.assertj.core.api.Assertions.assertThat;

class PeerServiceRuntimeTests {
    private final List<String> sent = new CopyOnWriteArrayList<>();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
    private PeerServiceRuntime runtime;

    @AfterEach
    void tearDown() {
        if (runtime != null) {
            runtime.close();
        }
        scheduler.shutdownNow();
    }

    @Test
    void doesNotProbeOrReportWhenSharingIsOff() throws Exception {
        int port = freePort();
        try (ServerSocket ignored = listen(port)) {
            runtime = newRuntime();
            runtime.setHasAuthorizedOnlinePeer(true);
            runtime.applyConfig(config(false, localService(port, true)));
            Thread.sleep(50);
            assertThat(sent).isEmpty();
            assertThat(runtime.remoteServices()).isEmpty();
        }
    }

    @Test
    void doesNotProbeWithoutAuthorizedOnlinePeer() throws Exception {
        int port = freePort();
        try (ServerSocket ignored = listen(port)) {
            runtime = newRuntime();
            runtime.setHasAuthorizedOnlinePeer(false);
            runtime.applyConfig(config(true, localService(port, true)));
            Thread.sleep(50);
            assertThat(sent).isEmpty();
        }
    }

    @Test
    void reportsReachableEnabledServiceAndBuildsSafeCatalogUrl() throws Exception {
        int port = freePort();
        try (ServerSocket ignored = listen(port)) {
            runtime = newRuntime();
            runtime.setRosterLookup(id -> new PeerServiceRuntime.RosterHint("100.96.0.2", true));
            runtime.setHasAuthorizedOnlinePeer(true);
            runtime.applyConfig(config(true, localService(port, true)));
            waitUntil(() -> !sent.isEmpty());
            assertThat(sent.getFirst()).contains("service-report");
            assertThat(sent.getFirst()).contains("svc-http01");
            assertThat(sent.getFirst()).doesNotContain("targetHost");

            PeerControlMessage catalog = catalogMessage();
            runtime.applyCatalog(catalog);
            List<PeerServiceRuntime.RemoteServiceView> views = runtime.remoteServices();
            assertThat(views).hasSize(1);
            assertThat(views.getFirst().openable()).isTrue();
            assertThat(views.getFirst().accessTarget()).isEqualTo("http://100.96.0.2:8080/app");
            assertThat(views.getFirst().accessTarget()).doesNotContain("evil");
        }
    }

    @Test
    void localPauseStopsReportingWithoutChangingServerConfig() throws Exception {
        int port = freePort();
        try (ServerSocket ignored = listen(port)) {
            runtime = newRuntime();
            runtime.setHasAuthorizedOnlinePeer(true);
            runtime.applyConfig(config(true, localService(port, true)));
            waitUntil(() -> !sent.isEmpty());
            sent.clear();
            runtime.setLocalPublished("svc-http01", false);
            waitUntil(() -> sent.stream().anyMatch(body -> body.contains("\"enabled\":false")
                    || body.contains("\"services\":[]")
                    || body.contains("\"services\": []")));
            assertThat(runtime.isLocallyPublished("svc-http01")).isFalse();
        }
    }

    @Test
    void turningSharingOffWithdrawsPreviousReport() throws Exception {
        int port = freePort();
        try (ServerSocket ignored = listen(port)) {
            runtime = newRuntime();
            runtime.setHasAuthorizedOnlinePeer(true);
            runtime.applyConfig(config(true, localService(port, true)));
            waitUntil(() -> !sent.isEmpty());
            sent.clear();
            runtime.applyConfig(config(false, localService(port, true)));
            waitUntil(() -> sent.stream().anyMatch(body -> body.contains("\"enabled\":false")));
            assertThat(sent.getLast()).contains("service-report");
            assertThat(sent.getLast()).contains("\"enabled\":false");
        }
    }

    @Test
    void onlineConfigCreatesReplacesAndClosesBridgeWithinFiveSeconds() throws Exception {
        int firstPublishedPort = freePort();
        int secondPublishedPort = freePort();
        try (ServerSocket firstTarget = listen(freePort());
             ServerSocket secondTarget = listen(freePort())) {
            firstTarget.setSoTimeout(5_000);
            secondTarget.setSoTimeout(5_000);
            runtime = newRuntime();
            runtime.setHasAuthorizedOnlinePeer(true);

            LocalPeerService first = localService(firstTarget.getLocalPort(), true);
            first.setPublishedPort(firstPublishedPort);
            first.setAllowedPeerVirtualIps(List.of("127.0.0.1"));
            Instant started = Instant.now();
            runtime.applyConfig(config(true, first));
            try (Socket firstCaller = new Socket("127.0.0.1", firstPublishedPort);
                 Socket firstForwarded = firstTarget.accept()) {
                assertThat(Duration.between(started, Instant.now())).isLessThan(Duration.ofSeconds(5));

                LocalPeerService replacement = localService(secondTarget.getLocalPort(), true);
                replacement.setPublishedPort(secondPublishedPort);
                replacement.setAllowedPeerVirtualIps(List.of("127.0.0.1"));
                runtime.applyConfig(config(true, replacement));
                firstCaller.setSoTimeout(1_000);
                assertThat(readClosed(firstCaller)).isTrue();
                // The runtime probes a target before bridging it; drop those queued connections
                // so the next accept can only see a flow made after the revocation.
                drainQueued(firstTarget);
                assertLateConnectNeverReachesTarget("127.0.0.1", firstPublishedPort, firstTarget);

                try (Socket secondCaller = new Socket("127.0.0.1", secondPublishedPort);
                     Socket secondForwarded = secondTarget.accept()) {
                    assertThat(secondForwarded.isConnected()).isTrue();
                    replacement.setEnabled(false);
                    runtime.applyConfig(config(true, replacement));
                    secondCaller.setSoTimeout(1_000);
                    assertThat(readClosed(secondCaller)).isTrue();
                }
                drainQueued(secondTarget);
                assertLateConnectNeverReachesTarget("127.0.0.1", secondPublishedPort, secondTarget);
            }
        }
    }

    @Test
    void emptyCatalogWithdrawsAndOfflinePublisherDisablesOpen() {
        runtime = newRuntime();
        runtime.applyConfig(config(true, localService(1, false)));
        runtime.setRosterLookup(id -> new PeerServiceRuntime.RosterHint("100.96.0.2", false));
        runtime.applyCatalog(catalogMessage());
        assertThat(runtime.remoteServices().getFirst().openable()).isFalse();
        assertThat(runtime.remoteServices().getFirst().unavailableReason()).contains("离线");

        PeerControlMessage empty = catalogMessage();
        empty.setRevision(2L);
        empty.setServices(List.of());
        runtime.applyCatalog(empty);
        assertThat(runtime.remoteServices()).isEmpty();
    }

    @Test
    void sharedCatalogFaultVectorsRejectRollbackAndLateRevival() throws IOException {
        JsonNode cases = readVector("peer-service-catalog-faults.json").get("cases");
        assertThat(cases).isNotNull().isNotEmpty();

        for (JsonNode testCase : cases) {
            if (runtime != null) {
                runtime.close();
            }
            runtime = newRuntime();
            runtime.applyConfig(config(true, localService(1, false)));
            runtime.setRosterLookup(id -> new PeerServiceRuntime.RosterHint("100.96.0.2", true));
            runtime.setHasAuthorizedOnlinePeer(true);

            for (JsonNode event : testCase.get("events")) {
                PeerControlMessage catalog = catalogMessage();
                catalog.setRevision(event.get("revision").asLong());
                if (!event.get("servicePresent").asBoolean()) {
                    catalog.setServices(List.of());
                }
                runtime.applyCatalog(catalog);
            }

            assertThat(runtime.remoteServices())
                    .as(testCase.get("name").asText())
                    .hasSize(testCase.get("expectedServiceCount").asInt());
        }
    }

    @Test
    void reconnectClearsCatalogRevisionHighWaterAndAcceptsCurrentSnapshot() {
        runtime = newRuntime();
        runtime.applyConfig(config(true, localService(1, false)));
        runtime.setRosterLookup(id -> new PeerServiceRuntime.RosterHint("100.96.0.2", true));
        runtime.setHasAuthorizedOnlinePeer(true);
        PeerControlMessage current = catalogMessage();
        current.setRevision(7L);
        runtime.applyCatalog(current);
        assertThat(runtime.remoteServices()).hasSize(1);

        runtime.setHasAuthorizedOnlinePeer(false);
        assertThat(runtime.remoteServices()).isEmpty();
        runtime.setHasAuthorizedOnlinePeer(true);
        runtime.applyCatalog(current);

        assertThat(runtime.remoteServices()).hasSize(1);
    }

    @Test
    void unchangedServicesAreRenewedAcrossMultipleCatalogTtls() throws Exception {
        int port = freePort();
        try (ServerSocket ignored = listen(port)) {
            runtime = newRuntime();
            runtime.setHasAuthorizedOnlinePeer(true);
            runtime.applyConfig(config(true, localService(port, true)));
            waitUntil(() -> !sent.isEmpty());
            sent.clear();
            for (int elapsedTtls = 1; elapsedTtls <= 3; elapsedTtls++) {
                runtime.lastReportAt = Instant.now()
                        .minus(PeerServiceRuntime.REPORT_REFRESH_INTERVAL)
                        .minusSeconds(1);
                runtime.probeAndReport();
                assertThat(sent).hasSize(elapsedTtls);
            }
        }
    }

    @Test
    void probeTcpDetectsOpenAndClosedPorts() throws Exception {
        // A freed port can be taken by any listener before the probe runs; a socket that is
        // bound but never listens keeps it closed for the whole check.
        try (Socket closed = new Socket()) {
            closed.bind(new InetSocketAddress("127.0.0.1", 0));
            assertThat(PeerServiceDiscovery.probeTcp("127.0.0.1", closed.getLocalPort(), 200)).isFalse();
        }
        try (ServerSocket open = new ServerSocket(0)) {
            assertThat(PeerServiceDiscovery.probeTcp("127.0.0.1", open.getLocalPort(), 400)).isTrue();
        }
    }

    @Test
    void processAndSourceResourceBudgetsFailClosedAndRecover() throws Exception {
        // Real bridge workers from the preceding tests release leases asynchronously.
        // Wait for teardown, but still fail on a leak instead of resetting the shared budget.
        waitUntil(() -> !PeerServiceResourceLimiter.hasActiveLeases());
        List<PeerServiceResourceLimiter.Lease> tcp = new ArrayList<>();
        for (int i = 0; i < PeerServiceDiscovery.MAX_TCP_CONNECTIONS_PER_SOURCE; i++) {
            PeerServiceResourceLimiter.Lease lease =
                    PeerServiceResourceLimiter.tryAcquireTcp(InetAddress.getLoopbackAddress());
            assertThat(lease).isNotNull();
            tcp.add(lease);
        }
        assertThat(PeerServiceResourceLimiter.tryAcquireTcp(InetAddress.getLoopbackAddress())).isNull();
        tcp.forEach(PeerServiceResourceLimiter.Lease::close);
        try (PeerServiceResourceLimiter.Lease recovered =
                     PeerServiceResourceLimiter.tryAcquireTcp(InetAddress.getLoopbackAddress())) {
            assertThat(recovered).isNotNull();
        }

        List<PeerServiceResourceLimiter.Lease> udp = new ArrayList<>();
        for (int i = 0; i < PeerServiceDiscovery.MAX_UDP_PEERS_PER_SOURCE; i++) {
            udp.add(PeerServiceResourceLimiter.tryAcquireUdp(InetAddress.getLoopbackAddress()));
        }
        assertThat(PeerServiceResourceLimiter.tryAcquireUdp(InetAddress.getLoopbackAddress())).isNull();
        udp.forEach(PeerServiceResourceLimiter.Lease::close);

        List<PeerServiceResourceLimiter.Lease> globalTcp = new ArrayList<>();
        for (int source = 1; source <= PeerServiceDiscovery.MAX_TCP_CONNECTIONS_GLOBAL
                / PeerServiceDiscovery.MAX_TCP_CONNECTIONS_PER_SOURCE; source++) {
            InetAddress address = InetAddress.getByName("127.0.1." + source);
            for (int slot = 0; slot < PeerServiceDiscovery.MAX_TCP_CONNECTIONS_PER_SOURCE; slot++) {
                globalTcp.add(PeerServiceResourceLimiter.tryAcquireTcp(address));
            }
        }
        assertThat(globalTcp).doesNotContainNull();
        assertThat(PeerServiceResourceLimiter.tryAcquireTcp(InetAddress.getByName("127.0.2.1"))).isNull();
        globalTcp.forEach(PeerServiceResourceLimiter.Lease::close);

        List<PeerServiceResourceLimiter.Lease> globalUdp = new ArrayList<>();
        for (int source = 1; source <= PeerServiceDiscovery.MAX_UDP_PEERS_GLOBAL
                / PeerServiceDiscovery.MAX_UDP_PEERS_PER_SOURCE; source++) {
            InetAddress address = InetAddress.getByName("127.0.3." + source);
            for (int slot = 0; slot < PeerServiceDiscovery.MAX_UDP_PEERS_PER_SOURCE; slot++) {
                globalUdp.add(PeerServiceResourceLimiter.tryAcquireUdp(address));
            }
        }
        assertThat(globalUdp).doesNotContainNull();
        assertThat(PeerServiceResourceLimiter.tryAcquireUdp(InetAddress.getByName("127.0.4.1"))).isNull();
        globalUdp.forEach(PeerServiceResourceLimiter.Lease::close);
    }

    @Test
    void tcpBridgeRejectsSourceOutsideServerAuthoredAcl() throws Exception {
        int targetPort = freePort();
        int publishedPort = freePort();
        LocalPeerService local = localService(targetPort, true);
        local.setPublishedPort(publishedPort);
        local.setAllowedPeerVirtualIps(List.of("127.0.0.2"));
        try (ServerSocket target = listen(targetPort);
             PeerServiceBridge bridge = PeerServiceBridge.bind("127.0.0.1", local);
             Socket caller = new Socket("127.0.0.1", publishedPort)) {
            target.setSoTimeout(250);
            assertThat(org.assertj.core.api.Assertions.catchThrowable(target::accept))
                    .isInstanceOf(SocketTimeoutException.class);
            assertThat(caller.getInputStream().read()).isEqualTo(-1);
        }
    }

    @Test
    void tcpBridgeAllowsServerAuthorizedSource() throws Exception {
        int targetPort = freePort();
        int publishedPort = freePort();
        LocalPeerService local = localService(targetPort, true);
        local.setPublishedPort(publishedPort);
        local.setAllowedPeerVirtualIps(List.of("127.0.0.1"));
        try (ServerSocket target = listen(targetPort);
             PeerServiceBridge bridge = PeerServiceBridge.bind("127.0.0.1", local);
             Socket caller = new Socket("127.0.0.1", publishedPort);
             Socket forwarded = target.accept()) {
            assertThat(forwarded.isConnected()).isTrue();
        }
    }

    // macOS assigns these two IPv6 addresses to lo0 without privileged IPv4 aliases.
    private record Loopbacks(String bridge, String allowed, String denied) {
        static Loopbacks local() {
            return System.getProperty("os.name").startsWith("Mac")
                    ? new Loopbacks("::1", "::1", "fe80::1%lo0")
                    : new Loopbacks("127.0.0.1", "127.0.0.2", "127.0.0.3");
        }
    }

    @Test
    void tcpBridgeSeparatesThreePeersAndRevocationClosesTheActiveFlow() throws Exception {
        Loopbacks ips = Loopbacks.local();
        int targetPort = freePort();
        int publishedPort = freePort();
        LocalPeerService local = localService(targetPort, true);
        local.setPublishedPort(publishedPort);
        local.setAllowedPeerVirtualIps(List.of(ips.allowed()));
        try (ServerSocket target = listen(targetPort);
             PeerServiceBridge bridge = PeerServiceBridge.bind(ips.bridge(), local);
             Socket denied = connectFrom(ips.denied(), ips.bridge(), publishedPort)) {
            target.setSoTimeout(250);
            assertThat(org.assertj.core.api.Assertions.catchThrowable(target::accept))
                    .isInstanceOf(SocketTimeoutException.class);

            try (Socket allowed = connectFrom(ips.allowed(), ips.bridge(), publishedPort)) {
                target.setSoTimeout(1_000);
                try (Socket forwarded = target.accept()) {
                    assertThat(forwarded.isConnected()).isTrue();
                    allowed.setSoTimeout(1_000);
                    bridge.close();
                    int result;
                    try {
                        result = allowed.getInputStream().read();
                    } catch (java.net.SocketException closed) {
                        assertThat(closed.getMessage()).containsIgnoringCase("reset");
                        result = -1;
                    }
                    assertThat(result).isEqualTo(-1);
                }
            }
            assertLateConnectNeverReachesTarget(ips.allowed(), ips.bridge(), publishedPort, target);
        }
    }

    @Test
    void udpBridgeAppliesTheSameAclAndRevocationBoundary() throws Exception {
        Loopbacks ips = Loopbacks.local();
        byte[] payload = {1, 2, 3};
        try (DatagramSocket target = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
             DatagramSocket denied = new DatagramSocket(new InetSocketAddress(ips.denied(), 0));
             DatagramSocket allowed = new DatagramSocket(new InetSocketAddress(ips.allowed(), 0))) {
            int publishedPort = freeUdpPort();
            LocalPeerService local = localService(target.getLocalPort(), true);
            local.setTransport("udp");
            local.setApplication("udp");
            local.setPublishedPort(publishedPort);
            local.setAllowedPeerVirtualIps(List.of(ips.allowed()));
            try (PeerServiceUdpBridge bridge = PeerServiceUdpBridge.bind(ips.bridge(), local)) {
                denied.send(new DatagramPacket(payload, payload.length,
                        new InetSocketAddress(ips.bridge(), publishedPort)));
                target.setSoTimeout(250);
                assertThat(org.assertj.core.api.Assertions.catchThrowable(
                        () -> target.receive(new DatagramPacket(new byte[8], 8))))
                        .isInstanceOf(SocketTimeoutException.class);

                allowed.send(new DatagramPacket(payload, payload.length,
                        new InetSocketAddress(ips.bridge(), publishedPort)));
                target.setSoTimeout(1_000);
                DatagramPacket forwarded = new DatagramPacket(new byte[8], 8);
                target.receive(forwarded);
                assertThat(forwarded.getLength()).isEqualTo(payload.length);

                bridge.close();
                allowed.send(new DatagramPacket(payload, payload.length,
                        new InetSocketAddress(ips.bridge(), publishedPort)));
                target.setSoTimeout(250);
                assertThat(org.assertj.core.api.Assertions.catchThrowable(
                        () -> target.receive(new DatagramPacket(new byte[8], 8))))
                        .isInstanceOf(SocketTimeoutException.class);
            }
        }
    }

    private static Socket connectFrom(String sourceIp, String destination, int targetPort) throws IOException {
        Socket socket = new Socket();
        try {
            socket.bind(new InetSocketAddress(InetAddress.getByName(sourceIp), 0));
            socket.connect(new InetSocketAddress(destination, targetPort));
            return socket;
        } catch (IOException failure) {
            socket.close();
            throw failure;
        }
    }

    /**
     * Revocation promises that no new flow reaches the target, not that the published port
     * refuses at once. A ServerSocket closed while its accept loop is blocked stays listening in
     * the kernel until that thread wakes, and may hand it one more connection; once released, any
     * other listener can take the port. So the late connect may succeed or fail, but the target
     * must never see it.
     */
    private static void assertLateConnectNeverReachesTarget(String sourceIp, int publishedPort,
                                                            ServerSocket target) throws IOException {
        assertLateConnectNeverReachesTarget(sourceIp, "127.0.0.1", publishedPort, target);
    }

    private static void assertLateConnectNeverReachesTarget(String sourceIp, String destination, int publishedPort,
                                                            ServerSocket target) throws IOException {
        target.setSoTimeout(250);
        Socket late = null;
        try {
            late = connectFrom(sourceIp, destination, publishedPort);
        } catch (IOException refused) {
            // Nothing listens on the published port any more.
        }
        try (Socket ignored = late) {
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> target.accept().close()))
                    .as("a connection made after revocation reached the target")
                    .isInstanceOf(SocketTimeoutException.class);
        }
    }

    private static void drainQueued(ServerSocket target) throws IOException {
        target.setSoTimeout(250);
        for (int i = 0; i < 16; i++) {
            try {
                target.accept().close();
            } catch (SocketTimeoutException drained) {
                return;
            }
        }
        throw new AssertionError("target keeps accepting connections");
    }

    private static int freeUdpPort() throws IOException {
        try (DatagramSocket socket = new DatagramSocket(0)) {
            return socket.getLocalPort();
        }
    }

    private static boolean readClosed(Socket socket) {
        try {
            return socket.getInputStream().read() == -1;
        } catch (IOException closed) {
            return true;
        }
    }

    private PeerServiceRuntime newRuntime() {
        return new PeerServiceRuntime((to, message) -> sent.add(message), scheduler);
    }

    private static ClientAuthLoginResponse.PeerMeshConfig config(boolean sharing, LocalPeerService local) {
        ClientAuthLoginResponse.PeerMeshConfig config = new ClientAuthLoginResponse.PeerMeshConfig();
        config.setEnabled(true);
        config.setVirtualIp("127.0.0.1");
        config.setServiceSharing(PeerServiceSharingStatus.of(true, sharing, true));
        config.setLocalServices(List.of(local));
        return config;
    }

    private static LocalPeerService localService(int targetPort, boolean enabled) {
        LocalPeerService local = new LocalPeerService();
        local.setServiceId("svc-http01");
        local.setName("web");
        local.setTransport("tcp");
        local.setApplication("http");
        local.setTargetHost("127.0.0.1");
        local.setTargetPort(targetPort);
        local.setPublishedPort(18080);
        local.setPath("/app");
        local.setEnabled(enabled);
        return local;
    }

    private static PeerControlMessage catalogMessage() {
        PeerAdvertisedService service = new PeerAdvertisedService();
        service.setServiceId("svc-http01");
        service.setName("web");
        service.setTransport("tcp");
        service.setApplication("http");
        service.setPublishedPort(8080);
        service.setPath("/app");
        PeerControlMessage catalog = new PeerControlMessage();
        catalog.setType(PeerControlMessage.TYPE_SERVICE_CATALOG);
        catalog.setPublisherClientId(2L);
        catalog.setPublisherClientName("client-b");
        catalog.setPublisherSessionId(9L);
        catalog.setRevision(1L);
        catalog.setExpiresAt(Instant.now().plusSeconds(60).toString());
        catalog.setServices(List.of(service));
        return catalog;
    }

    private static JsonNode readVector(String name) throws IOException {
        Path current = Path.of("").toAbsolutePath();
        for (int depth = 0; current != null && depth < 8; depth++, current = current.getParent()) {
            Path candidate = current.resolve("protocol/test-vectors").resolve(name);
            if (Files.isRegularFile(candidate)) {
                return JsonUtil.readString(Files.readString(candidate));
            }
        }
        throw new IllegalStateException("cannot locate protocol vector: " + name);
    }

    private static int freePort() throws Exception {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    private static ServerSocket listen(int port) throws Exception {
        ServerSocket socket = new ServerSocket(port);
        socket.setReuseAddress(true);
        return socket;
    }

    private static void waitUntil(java.util.concurrent.Callable<Boolean> condition) throws Exception {
        for (int i = 0; i < 50; i++) {
            if (Boolean.TRUE.equals(condition.call())) {
                return;
            }
            Thread.sleep(20);
        }
        throw new AssertionError("condition not met");
    }
}
