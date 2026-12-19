import Foundation
import Darwin
import CryptoKit
import Security

public struct PollResult {
    public var lines: [String] = []
    public var events: [LogEvent] = []
    public var exitMessage: String?
    public var received: UInt64 = 0
    public var sent: UInt64 = 0
}

public actor VPNEngine {
    private static let ioQueue = DispatchQueue(label: "com.itstone.fortivpntray.engine-io", qos: .userInitiated, attributes: .concurrent)
    private let helper: HelperClient
    private var pid: Int32?
    private var file: FileHandle?
    private var logURL: URL?
    private var parser = LogParser()
    private var buffer = LogBuffer()
    private var gateway: String?
    private var serverIP: String?
    private var fallbackDNS: [String] = []
    private var lastProcessCheck = Date.distantPast
    private var isConnected = false
    private var secret: String?

    public var hasSession: Bool { pid != nil }

    public init(helper: HelperClient = HelperClient()) { self.helper = helper }

    public func start(profile: VPNProfile, password: String?, settings: AppSettings) async throws {
        guard pid == nil else { throw VPNError("Disconnect the current session before reconnecting.") }
        guard VPNDependencyStatus.inspect().engineInstalled else {
            throw VPNError("openfortivpn is required. Open Settings → VPN Engine to install it, or run: brew install openfortivpn.")
        }
        let helperClient = self.helper
        let version = try await Self.runBlocking { try helperClient.version() }
        guard version == AppIdentity.helperVersion else { throw VPNError("The helper version is \(version). Install the bundled version in Settings.") }
        var profile = try profile.validated()
        if profile.ignoreCertErrors {
            let digest = try await GatewayCertificate.digest(host: profile.host, port: profile.port)
            if !profile.trustedCerts.contains(digest) { profile.trustedCerts.append(digest) }
        }
        try Task.checkCancellation()
        let args = try profile.arguments(password: password)
        secret = password
        parser = LogParser()
        buffer = LogBuffer()
        isConnected = false
        let host = profile.host
        let captureDNS = settings.dnsFallback
        let (detectedGateway, resolvedIP, detectedDNS) = await Self.runBlockingNonThrowing {
            (Self.defaultGateway(), Self.resolveIPv4(host), captureDNS ? Self.currentDNS() : [])
        }
        try Task.checkCancellation()
        gateway = detectedGateway
        serverIP = resolvedIP
        fallbackDNS = detectedDNS
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("fortivpntray-\(UUID().uuidString).log")
        // The helper explicitly accepts only direct /tmp/fortivpntray-*.log files.
        let helperURL = URL(fileURLWithPath: "/tmp/\(url.lastPathComponent)")
        let fd = open(helperURL.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, S_IRUSR | S_IWUSR)
        guard fd >= 0 else { throw VPNError("Could not create the private VPN log.") }
        close(fd)
        logURL = helperURL
        do {
            file = try FileHandle(forReadingFrom: helperURL)
            let spawnPassword = profile.authType == .password ? password : nil
            let targetServer = serverIP
            let response = try await Self.runBlocking {
                var request: [String: Any] = ["cmd": "spawn-vpn", "args": args, "log_path": helperURL.path]
                if let spawnPassword { request["password"] = spawnPassword }
                if let targetServer { request["vpn_server"] = targetServer }
                return try helperClient.request(request)
            }
            guard let newPID = response.pid, newPID > 1 else { throw VPNError("Helper did not return a valid VPN process ID.") }
            pid = newPID
            lastProcessCheck = Date()
        } catch {
            clearLog()
            throw error
        }
    }

    public func poll() async throws -> PollResult {
        var result = PollResult()
        guard let pid, let file else { return result }
        let bytes = try file.read(upToCount: 131072) ?? Data()
        for raw in buffer.append(bytes) {
            let safe = secret.flatMap { $0.isEmpty ? nil : raw.replacingOccurrences(of: $0, with: "[redacted]") } ?? raw
            result.lines.append(LogParser.redacted(safe))
            for event in parser.consume(raw) {
                switch event {
                case .connected:
                    let servers = parser.effectiveDNS(fallback: fallbackDNS)
                    if !servers.isEmpty {
                        let helperClient = self.helper
                        let suffixes = parser.dnsSuffixes
                        _ = try await Self.runBlocking {
                            try helperClient.request(["cmd": "setup-dns", "servers": servers, "suffixes": suffixes])
                        }
                    }
                    isConnected = true
                case .disconnected:
                    isConnected = false
                default: break
                }
                result.events.append(event)
            }
        }
        if isConnected, let ip = parser.localIP {
            let stats = Self.interfaceStats(ip: ip)
            result.received = stats.received
            result.sent = stats.sent
        }
        if Date().timeIntervalSince(lastProcessCheck) >= 2 {
            lastProcessCheck = Date()
            if !Self.processAlive(pid) {
                // Run full network cleanup (pppd, stale /32 route, DNS) on unexpected exits too.
                let helperClient = self.helper
                let savedGateway = self.gateway
                let savedServer = self.serverIP
                _ = try? await Self.runBlocking {
                    var request: [String: Any] = ["cmd": "cleanup-network"]
                    if let savedGateway { request["gateway"] = savedGateway }
                    if let savedServer { request["vpn_server"] = savedServer }
                    return try helperClient.request(request)
                }
                result.exitMessage = parser.lastError ?? (isConnected ? "The VPN connection ended." : "openfortivpn exited before the tunnel was established.")
                self.pid = nil
                clearLog()
                isConnected = false
            }
        }
        return result
    }

    /// Checks whether both the openfortivpn process and its PPP tunnel interface are still up.
    /// Useful after macOS sleep/wake when a process may linger after the tunnel has collapsed.
    public func isTunnelInterfaceAlive() -> Bool {
        guard let pid, Self.processAlive(pid) else { return false }
        guard isConnected, let ip = parser.localIP else { return true }
        return Self.interfaceStats(ip: ip).isUp
    }

    public func stop() async throws {
        guard let pid else { return }
        let helperClient = self.helper
        let savedGateway = self.gateway
        let savedServer = self.serverIP
        let alive = Self.processAlive(pid)
        _ = try await Self.runBlocking {
            if alive {
                var request: [String: Any] = ["cmd": "kill-vpn", "pid": pid]
                if let savedGateway { request["gateway"] = savedGateway }
                if let savedServer { request["vpn_server"] = savedServer }
                return try helperClient.request(request)
            } else {
                var request: [String: Any] = ["cmd": "cleanup-network"]
                if let savedGateway { request["gateway"] = savedGateway }
                if let savedServer { request["vpn_server"] = savedServer }
                return try helperClient.request(request)
            }
        }
        self.pid = nil
        isConnected = false
        clearLog()
    }

    private func clearLog() {
        try? file?.close()
        file = nil
        if let logURL { try? FileManager.default.removeItem(at: logURL) }
        logURL = nil
        secret = nil
    }

    private static func runBlocking<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            ioQueue.async {
                do { continuation.resume(returning: try work()) }
                catch { continuation.resume(throwing: error) }
            }
        }
    }

    private static func runBlockingNonThrowing<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            ioQueue.async { continuation.resume(returning: work()) }
        }
    }

    /// Zero-fork process liveness check. Helper v0.2.0 reaps child processes immediately so
    /// exited processes do not linger as zombies; EPERM confirms the root process still exists.
    private static func processAlive(_ pid: Int32) -> Bool {
        guard pid > 1 else { return false }
        if Darwin.kill(pid, 0) == 0 { return true }
        return errno == EPERM
    }

    private static func defaultGateway() -> String? {
        guard let result = try? Commands.run("/sbin/route", ["-n", "get", "default"]) else { return nil }
        let value = LogParser.capture(#"gateway:\s+([0-9.]+)"#, result.text)
        return value.flatMap { Validation.ipv4($0) ? $0 : nil }
    }

    private static func currentDNS() -> [String] {
        guard let result = try? Commands.run("/usr/sbin/scutil", ["--dns"]) else { return [] }
        let globalDNS = (try? Commands.run("/usr/sbin/scutil", [], input: Data("show State:/Network/Global/DNS\nquit\n".utf8)))?.text ?? ""
        let globalIsOurs = globalDNS.contains("FortiVPNTray")
        return parseSystemDNS(scutilDNS: result.text, skipPrimaryIfFortiVPN: globalIsOurs)
    }

    internal static func parseSystemDNS(scutilDNS: String, skipPrimaryIfFortiVPN: Bool) -> [String] {
        var values: [String] = []
        if !skipPrimaryIfFortiVPN {
            for line in scutilDNS.components(separatedBy: .newlines) {
                if line.hasPrefix("resolver #2") || line.contains("for scoped queries") { break }
                if let ip = LogParser.capture(#"nameserver\[\d+\]\s*:\s*([0-9.]+)"#, line), Validation.ipv4(ip), !values.contains(ip) {
                    values.append(ip)
                }
            }
            if !values.isEmpty { return values }
        }
        // Fallback: read the first non-PPP scoped resolver so a stale FortiVPNTray/DNS
        // state cannot pollute fallbackDNS.
        var inScoped = false
        var blockIPs: [String] = []
        var blockIsPPP = false
        for line in scutilDNS.components(separatedBy: .newlines) {
            if line.contains("for scoped queries") {
                inScoped = true
                continue
            }
            guard inScoped else { continue }
            if line.hasPrefix("resolver #") {
                if !blockIPs.isEmpty && !blockIsPPP { return blockIPs }
                blockIPs = []
                blockIsPPP = false
                continue
            }
            if let ip = LogParser.capture(#"nameserver\[\d+\]\s*:\s*([0-9.]+)"#, line), Validation.ipv4(ip), !blockIPs.contains(ip) {
                blockIPs.append(ip)
            }
            if line.contains("(ppp") { blockIsPPP = true }
        }
        if !blockIPs.isEmpty && !blockIsPPP { return blockIPs }
        return values
    }

    private static func resolveIPv4(_ host: String) -> String? {
        if Validation.ipv4(host) { return host }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else { return nil }
        defer { freeaddrinfo(first) }
        var address = first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
        var output = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &output, socklen_t(output.count)) != nil else { return nil }
        return String(cString: output)
    }

    private struct InterfaceStats {
        let received: UInt64
        let sent: UInt64
        let isUp: Bool
    }

    /// Reads 64-bit interface byte counters via `NET_RT_IFLIST2` (`if_msghdr2`/`if_data64`)
    /// so long VPN sessions do not wrap around at 4 GiB like `getifaddrs`'s 32-bit `if_data`.
    private static func interfaceStats(ip: String) -> InterfaceStats {
        var start: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&start) == 0, let first = start else {
            return InterfaceStats(received: 0, sent: 0, isUp: false)
        }
        defer { freeifaddrs(first) }
        var matchedName: String?
        var matchedFlags: UInt32 = 0
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let pointer = cursor {
            let info = pointer.pointee
            if let address = info.ifa_addr, Int32(address.pointee.sa_family) == AF_INET {
                var value = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &value, &text, socklen_t(text.count)) != nil, String(cString: text) == ip {
                    let ifaceName = String(cString: info.ifa_name)
                    if ifaceName.hasPrefix("ppp") {
                        matchedName = ifaceName
                        matchedFlags = info.ifa_flags
                        break
                    }
                }
            }
            cursor = info.ifa_next
        }
        guard let name = matchedName else {
            return InterfaceStats(received: 0, sent: 0, isUp: false)
        }
        let requiredFlags = UInt32(IFF_UP | IFF_RUNNING)
        let isUp = (matchedFlags & requiredFlags) == requiredFlags

        let ifIndex = if_nametoindex(name)
        if ifIndex != 0, let counters64 = readInterfaceBytes64(index: Int32(ifIndex)) {
            return InterfaceStats(received: counters64.0, sent: counters64.1, isUp: isUp)
        }

        // Fallback to 32-bit getifaddrs stats if sysctl fails.
        cursor = first
        while let pointer = cursor {
            let info = pointer.pointee
            if String(cString: info.ifa_name) == name, let address = info.ifa_addr,
               Int32(address.pointee.sa_family) == AF_LINK, let data = info.ifa_data {
                let stats = data.assumingMemoryBound(to: if_data.self).pointee
                return InterfaceStats(received: UInt64(stats.ifi_ibytes), sent: UInt64(stats.ifi_obytes), isUp: isUp)
            }
            cursor = info.ifa_next
        }
        return InterfaceStats(received: 0, sent: 0, isUp: isUp)
    }

    private static func readInterfaceBytes64(index: Int32) -> (UInt64, UInt64)? {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, index]
        var length = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &length, nil, 0) == 0, length > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: length)
        guard sysctl(&mib, UInt32(mib.count), &buffer, &length, nil, 0) == 0 else { return nil }
        return buffer.withUnsafeBytes { raw -> (UInt64, UInt64)? in
            var offset = 0
            while offset + MemoryLayout<if_msghdr>.size <= length {
                let header = raw.loadUnaligned(fromByteOffset: offset, as: if_msghdr.self)
                let msgLen = Int(header.ifm_msglen)
                guard msgLen > 0, offset + msgLen <= length else { break }
                if Int32(header.ifm_type) == RTM_IFINFO2, offset + MemoryLayout<if_msghdr2>.size <= length {
                    let msg2 = raw.loadUnaligned(fromByteOffset: offset, as: if_msghdr2.self)
                    if Int32(msg2.ifm_index) == index {
                        return (msg2.ifm_data.ifi_ibytes, msg2.ifm_data.ifi_obytes)
                    }
                }
                offset += msgLen
            }
            return nil
        }
    }
}

private final class GatewayCertificate: NSObject, URLSessionDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var fingerprint: String?
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust,
           let cert = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first {
            let digest = SHA256.hash(data: SecCertificateCopyData(cert) as Data).map { String(format: "%02x", $0) }.joined()
            lock.lock(); fingerprint = digest; lock.unlock()
        }
        // Inspect only; never transmit credentials or accept a connection in this probe.
        completionHandler(.cancelAuthenticationChallenge, nil)
    }
    private func result() -> String? { lock.lock(); defer { lock.unlock() }; return fingerprint }
    static func digest(host: String, port: Int) async throws -> String {
        let delegate = GatewayCertificate()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 10
        configuration.timeoutIntervalForResource = 10
        configuration.connectionProxyDictionary = [:]
        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        guard let url = URL(string: "https://\(host):\(port)/") else { throw VPNError("Invalid gateway URL.") }
        _ = try? await session.data(from: url)
        guard let result = delegate.result() else { throw VPNError("Could not obtain the gateway certificate. Check the host and network connection.") }
        return result
    }
}
