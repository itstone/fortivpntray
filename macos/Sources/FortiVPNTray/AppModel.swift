import AppKit
import SwiftUI
import ServiceManagement
import FortiVPNCore

@MainActor
final class AppModel: ObservableObject {
    enum Phase: String { case disconnected = "Disconnected", connecting = "Connecting…", waiting = "Waiting for SSO…", connected = "Connected", disconnecting = "Disconnecting…", failed = "Connection error" }
    struct CertificatePrompt: Identifiable { let id = UUID(); let profileID: String; let digest: String }
    @Published var profiles: [VPNProfile] = []
    @Published var selectedID: String? {
        didSet {
            guard !isInitializing, !smokeTest, storageAvailable, settings.lastProfileID != selectedID else { return }
            settings.lastProfileID = selectedID
            saveSettings()
        }
    }
    @Published var phase: Phase = .disconnected
    @Published var activeID: String?
    @Published var ip = ""
    @Published var since: Date?
    @Published var logs: [String] = []
    @Published var error: String?
    @Published var mainWindowVisible = false
    @Published var trayPopoverVisible = false
    @Published var settings = AppSettings()
    @Published var launchAtLogin = false
    @Published var launchAtLoginNeedsApproval = false
    @Published var launchAtLoginFeedback: String?
    @Published var helperStatus: HelperInstallationStatus?
    @Published var helperRefreshing = false
    @Published var helperOperation = ""
    @Published var helperFeedback: String?
    @Published var helperFeedbackIsError = false
    @Published var helperBusy = false
    @Published var vpnDependency = VPNDependencyStatus(engineInstalled: false, homebrewInstalled: false)
    @Published var dependencyFeedback: String?
    @Published var settingsVisible = false
    @Published var licensesVisible = false
    @Published var tab = "connection"
    @Published var certificate: CertificatePrompt?
    @Published var samlURL: URL?
    @Published var received: UInt64 = 0
    @Published var sent: UInt64 = 0
    @Published var downloadRate: Double = 0
    @Published var uploadRate: Double = 0
    struct TrafficSample { let download: Double; let upload: Double }
    @Published var trafficHistory: [TrafficSample] = []
    private var lastHistorySample = Date.distantPast
    @Published var storageAvailable = true
    private let store: ConfigurationStore
    private let engine = VPNEngine()
    private var generation = UUID()
    private var operation: Task<Void, Never>?
    private var wakeCheckTask: Task<Void, Never>?
    private var wakeObserver: NSObjectProtocol?
    private var previousSample: (Date, UInt64, UInt64)?
    private var sessionBaseReceived: UInt64 = 0
    private var sessionBaseSent: UInt64 = 0
    private var isInitializing = true
    let smokeTest: Bool
    var onSessionConnected: (() -> Void)?
    var localizer: AppLocalizer { AppLocalizer(language: settings.language) }
    func t(_ key: String) -> String { localizer.text(key) }
    func f(_ key: String, _ arguments: String...) -> String {
        String(format: t(key), locale: Locale(identifier: settings.language.rawValue), arguments: arguments)
    }
    func message(_ source: String) -> String { localizer.message(source) }
    var colorScheme: ColorScheme? {
        switch settings.theme {
        case .system: return nil
        case .dark: return .dark
        case .light: return .light
        }
    }
    var appearanceName: NSAppearance.Name? {
        switch settings.theme {
        case .system: return nil
        case .dark: return .darkAqua
        case .light: return .aqua
        }
    }
    var nsAppearance: NSAppearance? { appearanceName.flatMap(NSAppearance.init(named:)) }
    var selected: VPNProfile? { profiles.first { $0.id == selectedID } }
    var hasSession: Bool { activeID != nil }
    var mayEdit: Bool { !hasSession && storageAvailable }
    var mayCreateProfile: Bool { storageAvailable }
    func maySave(_ profile: VPNProfile) -> Bool {
        profiles.contains { $0.id == profile.id } ? mayEdit : mayCreateProfile
    }

    init(smokeTest: Bool = false) {
        self.smokeTest = smokeTest
        vpnDependency = smokeTest ? VPNDependencyStatus(engineInstalled: false, homebrewInstalled: true) : .inspect()
        store = ConfigurationStore(directory: smokeTest ? FileManager.default.temporaryDirectory.appendingPathComponent("fortivpntray-smoke-\(UUID().uuidString)") : nil)
        do {
            profiles = try store.profiles()
            settings = try store.settings()
            if let lastID = settings.lastProfileID, profiles.contains(where: { $0.id == lastID }) {
                selectedID = lastID
            } else {
                selectedID = profiles.first?.id
            }
        } catch {
            storageAvailable = false
            self.error = "Cannot read existing configuration. The files have been preserved. \(error.localizedDescription)"
        }
        isInitializing = false
        if !smokeTest {
            refreshHelper()
            refreshLaunchAtLogin()
            wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
                forName: NSWorkspace.didWakeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor in self?.handleSystemWake() }
            }
        }
    }

    deinit {
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
        }
    }

    func refreshLaunchAtLogin() {
        guard !smokeTest else { return }
        let status = SMAppService.mainApp.status
        launchAtLogin = (status == .enabled || status == .requiresApproval)
        launchAtLoginNeedsApproval = (status == .requiresApproval)
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        launchAtLoginFeedback = nil
        guard !smokeTest else {
            launchAtLogin = enabled
            launchAtLoginNeedsApproval = false
            return
        }
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
            refreshLaunchAtLogin()
        } catch {
            refreshLaunchAtLogin()
            launchAtLoginFeedback = "Could not update Launch at Login: \(error.localizedDescription)"
        }
    }

    func save(_ profile: VPNProfile, password: String) throws {
        guard maySave(profile) else { throw VPNError("Cannot save this profile while connected or configuration storage is unavailable.") }
        let profile = try profile.validated()
        let previous = profiles
        var updated = profiles
        if let index = updated.firstIndex(where: { $0.id == profile.id }) { updated[index] = profile }
        else { updated.append(profile) }
        try store.save(profiles: updated)
        do {
            if !password.isEmpty { try Keychain.save(password, for: profile.id) }
        } catch {
            try store.save(profiles: previous)
            throw error
        }
        profiles = updated
        if !hasSession { selectedID = profile.id }
    }
    func delete(_ profile: VPNProfile) {
        guard mayEdit else { return }
        do {
            let updated = profiles.filter { $0.id != profile.id }
            try store.save(profiles: updated)
            profiles = updated
            selectedID = profiles.first?.id
            try Keychain.delete(profile.id)
        } catch { self.error = error.localizedDescription }
    }
    func saveSettings() {
        guard storageAvailable else { return }
        do { try store.save(settings: settings) }
        catch { self.error = error.localizedDescription }
    }
    func connect() {
        guard !hasSession, !helperBusy, storageAvailable, let profile = selected else { return }
        wakeCheckTask?.cancel()
        wakeCheckTask = nil
        let token = UUID()
        generation = token
        activeID = profile.id
        phase = .connecting
        logs = []; ip = ""; since = nil; error = nil; samlURL = nil
        received = 0; sent = 0; downloadRate = 0; uploadRate = 0
        previousSample = nil; sessionBaseReceived = 0; sessionBaseSent = 0
        trafficHistory = []; lastHistorySample = .distantPast
        let initialSettings = self.settings
        operation = Task {
            do {
                let password = profile.authType == .password ? try Keychain.password(for: profile.id) : nil
                try await engine.start(profile: profile, password: password, settings: initialSettings)
                guard generation == token else { return }
                while !Task.isCancelled && generation == token {
                    let result = try await engine.poll()
                    guard generation == token else { return }
                    let debugEnabled = self.settings.debugMode
                    for line in result.lines where debugEnabled || !line.contains("DEBUG:") { appendLog(line) }
                    for event in result.events {
                        switch event {
                        case .connected(let address):
                            handleConnected(address: address)
                        case .disconnected:
                            if phase == .connected { phase = .connecting }
                            downloadRate = 0; uploadRate = 0; previousSample = nil
                            appendLog("The tunnel is down; waiting for process cleanup.")
                        case .saml(let url):
                            phase = .waiting; samlURL = url
                            NSWorkspace.shared.open(url)
                        case .certificate(let digest):
                            certificate = CertificatePrompt(profileID: profile.id, digest: digest)
                        }
                    }
                    updateBandwidth(result)
                    if let message = result.exitMessage {
                        phase = .failed; activeID = nil; self.error = message
                        downloadRate = 0; uploadRate = 0; since = nil; ip = ""; samlURL = nil
                        appendLog(message)
                        return
                    }
                    // Poll briskly when UI is visible or handshaking; relax in background to save wakeups.
                    let needsFastPoll = mainWindowVisible || trayPopoverVisible || phase != .connected
                    try await Task.sleep(nanoseconds: needsFastPoll ? 400_000_000 : 1_500_000_000)
                }
            } catch is CancellationError { }
            catch {
                guard generation == token else { return }
                // A monitor failure may leave a VPN running. Keep Disconnect available.
                let running = await engine.hasSession
                activeID = running ? profile.id : nil
                phase = .failed
                downloadRate = 0; uploadRate = 0
                if !running { samlURL = nil }
                self.error = error.localizedDescription
                appendLog(error.localizedDescription)
            }
        }
    }
    func handleConnected(address: String) {
        let wasConnected = (phase == .connected)
        phase = .connected
        ip = address
        since = since ?? Date()
        samlURL = nil
        if !wasConnected {
            onSessionConnected?()
        }
    }
    func disconnect() {
        guard hasSession, phase != .disconnecting else { return }
        Task {
            do { try await shutdown() }
            catch { self.error = error.localizedDescription; phase = .failed }
        }
    }
    func shutdown() async throws {
        wakeCheckTask?.cancel()
        wakeCheckTask = nil
        generation = UUID()
        let starting = operation
        starting?.cancel()
        // Wait for an in-flight spawn to finish before asking the helper to stop it.
        // This prevents a late spawn from surviving a close/quit request.
        phase = .disconnecting
        await starting?.value
        try await engine.stop()
        activeID = nil; phase = .disconnected; since = nil; samlURL = nil
        ip = ""; downloadRate = 0; uploadRate = 0
        previousSample = nil; sessionBaseReceived = 0; sessionBaseSent = 0
        operation = nil
    }
    func cancelCertificatePrompt() {
        certificate = nil
        error = nil
        if hasSession { disconnect() }
    }
    func trustCertificate(_ prompt: CertificatePrompt) {
        certificate = nil
        error = nil
        Task {
            do {
                try await shutdown()
                guard var profile = profiles.first(where: { $0.id == prompt.profileID }) else { return }
                if !profile.trustedCerts.contains(prompt.digest) { profile.trustedCerts.append(prompt.digest) }
                try save(profile, password: "")
                connect()
            } catch { self.error = error.localizedDescription }
        }
    }
    private func handleSystemWake() {
        guard hasSession, phase == .connected || phase == .connecting || phase == .waiting else { return }
        wakeCheckTask?.cancel()
        let token = generation
        wakeCheckTask = Task {
            // Allow macOS Wi-Fi/Ethernet a moment to re-associate after wake before judging tunnel health.
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            guard !Task.isCancelled, generation == token, hasSession else { return }
            let alive = await engine.isTunnelInterfaceAlive()
            guard !Task.isCancelled, generation == token, hasSession else { return }
            if !alive {
                appendLog(t("Tunnel lost after sleep; cleaning up session."))
                do {
                    try await shutdown()
                    phase = .failed
                    error = "VPN disconnected after sleep. Click Connect to reconnect."
                } catch {
                    self.error = error.localizedDescription
                    phase = .failed
                }
            }
        }
    }
    func refreshDependencies() {
        guard !smokeTest else { return }
        vpnDependency = .inspect()
        dependencyFeedback = nil
    }
    func installVPNDependency() {
        guard !smokeTest, !hasSession else { return }
        refreshDependencies()
        guard !vpnDependency.engineInstalled else { return }
        guard vpnDependency.homebrewInstalled else {
            dependencyFeedback = "Install Homebrew from brew.sh first, then click Refresh."
            return
        }
        guard let script = Bundle.main.url(forResource: "install-openfortivpn", withExtension: "command"),
              FileManager.default.isExecutableFile(atPath: script.path),
              let terminal = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") else {
            dependencyFeedback = "The installer or Terminal is unavailable. Run brew install openfortivpn in Terminal."
            return
        }
        Task {
            do {
                _ = try await NSWorkspace.shared.open([script], withApplicationAt: terminal, configuration: NSWorkspace.OpenConfiguration())
                dependencyFeedback = "Finish the installation in Terminal, then click Refresh here to verify it."
            } catch {
                dependencyFeedback = "Could not open Terminal: \(error.localizedDescription) Run brew install openfortivpn manually."
            }
        }
    }
    func refreshHelper() {
        guard !helperBusy, !helperRefreshing else { return }
        helperRefreshing = true
        Task {
            helperStatus = await Task.detached { HelperInstallationStatus.inspect() }.value
            helperRefreshing = false
        }
    }
    func manageHelper(install: Bool) {
        guard !hasSession, !helperBusy, !helperRefreshing else { return }
        helperBusy = true
        helperOperation = install ? "Installing helper…" : "Uninstalling helper…"
        helperFeedback = nil
        helperFeedbackIsError = false
        let resources = Bundle.main.resourceURL
        Task {
            do {
                try await Task.detached {
                    if install {
                        guard let resources else { throw VPNError("App bundle resources were not found.") }
                        try HelperInstaller.install(resourceDirectory: resources)
                    } else { try HelperInstaller.uninstall() }
                }.value
                helperOperation = "Verifying helper…"
                var status = await Task.detached { HelperInstallationStatus.inspect() }.value
                // launchd can take a moment to start the newly installed service.
                for _ in 0..<4 where install && status.state != .ready {
                    try await Task.sleep(nanoseconds: 500_000_000)
                    status = await Task.detached { HelperInstallationStatus.inspect() }.value
                }
                helperStatus = status
                guard install ? status.state == .ready : status.state == .missing else {
                    throw VPNError(install ? "Installation finished, but the helper is not ready. \(status.detail)" : "Removal could not be verified. \(status.detail)")
                }
                helperFeedback = install ? "Helper installed successfully and ready to use." : "Helper uninstalled. Your profiles and saved passwords are preserved."
            } catch {
                helperFeedbackIsError = true
                helperFeedback = error.localizedDescription
                helperStatus = await Task.detached { HelperInstallationStatus.inspect() }.value
            }
            helperBusy = false
            helperOperation = ""
        }
    }
    private func appendLog(_ line: String) {
        logs.append(line)
        if logs.count > 1500 { logs.removeFirst(logs.count - 1500) }
    }
    private func updateBandwidth(_ result: PollResult) {
        guard phase == .connected else { return }
        let now = Date()
        var newDown = downloadRate
        var newUp = uploadRate
        if let (last, prevRx, prevTx) = previousSample {
            let elapsed = max(now.timeIntervalSince(last), 0.001)
            let rxDelta: UInt64
            if result.received >= prevRx {
                rxDelta = result.received - prevRx
            } else {
                // Interface recreated (e.g. --persistent reconnect): preserve cumulative totals.
                sessionBaseReceived &+= prevRx
                rxDelta = result.received
            }
            let txDelta: UInt64
            if result.sent >= prevTx {
                txDelta = result.sent - prevTx
            } else {
                sessionBaseSent &+= prevTx
                txDelta = result.sent
            }
            newDown = Double(rxDelta) / elapsed
            newUp = Double(txDelta) / elapsed
        }
        previousSample = (now, result.received, result.sent)
        let totalReceived = sessionBaseReceived &+ result.received
        let totalSent = sessionBaseSent &+ result.sent
        if downloadRate != newDown { downloadRate = newDown }
        if uploadRate != newUp { uploadRate = newUp }
        if received != totalReceived { received = totalReceived }
        if sent != totalSent { sent = totalSent }
        if now.timeIntervalSince(lastHistorySample) >= 2 {
            trafficHistory.append(TrafficSample(download: newDown, upload: newUp))
            if trafficHistory.count > 60 { trafficHistory.removeFirst(trafficHistory.count - 60) }
            lastHistorySample = now
        }
    }
}
