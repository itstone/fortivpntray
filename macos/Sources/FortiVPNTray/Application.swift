import AppKit
import SwiftUI
import Combine
import FortiVPNCore

@main
@MainActor
struct FortiVPNTrayApplication {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSPopoverDelegate {
    private struct PopoverLayoutSignature: Equatable {
        let phase: AppModel.Phase
        let hasSession: Bool
        let profileCount: Int
        let error: String?
        let hasCertificate: Bool
        let hasSAML: Bool
        let language: AppLanguage
        let theme: AppTheme
        let helperBusy: Bool
    }

    private let smokeTest = CommandLine.arguments.contains("--smoke-test")
    private lazy var model = AppModel(smokeTest: smokeTest)
    private var window: NSWindow!
    private var statusItem: NSStatusItem!
    private var subscription: AnyCancellable?
    private var quitting = false
    private var appliedLanguage: AppLanguage?
    private var appliedTheme: AppTheme?
    private var lastPopoverLayout: PopoverLayoutSignature?
    private var uiRefreshScheduled = false
    private let popover = NSPopover()
    private var pendingTrayOpen: Task<Void, Never>?
    private var trayController: NSHostingController<TrayView>!
    private var globalClickMonitor: Any?
    private var localEventMonitor: Any?

    func applicationDidFinishLaunching(_ notification: Notification) {
        if !smokeTest, let existing = NSRunningApplication.runningApplications(withBundleIdentifier: AppIdentity.identifier).first(where: { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }), let url = existing.bundleURL {
            // Both native and legacy variants use the same data/helper. Only one may run.
            NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration()) { _, _ in }
            NSApp.terminate(nil)
            return
        }
        let startHidden = !smokeTest && model.settings.startInMenuBar
        NSApp.setActivationPolicy(startHidden ? .accessory : .regular)
        configureApplicationMenu()
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 560), styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.title = AppIdentity.displayName
        window.isReleasedWhenClosed = false
        window.delegate = self
        let hostingView = NSHostingView(rootView: MainView(model: model))
        hostingView.sizingOptions = []
        window.contentView = hostingView
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isOpaque = false
        window.backgroundColor = .clear
        window.appearance = model.nsAppearance
        window.standardWindowButton(.zoomButton)?.isEnabled = false
        // fullSizeContentView includes the title bar; set the outer frame explicitly
        // so AppKit does not add title-bar height to the 400 x 560 design.
        window.setFrame(NSRect(x: 0, y: 0, width: 400, height: 560), display: false)
        window.center()
        if smokeTest {
            // Keep smoke-test windows non-interactive and invisible so automated checks
            // never steal focus or interrupt the user's desktop session.
            window.alphaValue = 0
            window.ignoresMouseEvents = true
        }
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        trayController = NSHostingController(rootView: TrayView(model: model,
            openWindow: { [weak self] in self?.showWindow() },
            openLogs: { [weak self] in self?.openLogs() },
            openSettings: { [weak self] in self?.openSettings() },
            quit: { NSApp.terminate(nil) }))
        popover.contentViewController = trayController
        popover.delegate = self
        // Use applicationDefined so clicking the status bar button does not dismiss
        // on mouseDown and immediately reopen on button action.
        popover.behavior = .applicationDefined
        // Immediate transitions keep rapid status-button/window actions deterministic.
        popover.animates = false
        popover.appearance = model.nsAppearance
        statusItem.button?.target = self
        statusItem.button?.action = #selector(togglePopover)
        statusItem.button?.sendAction(on: [.leftMouseDown])
        model.onSessionConnected = { [weak self] in
            self?.dismissPresentedUIOnConnect()
        }
        applyPresentationPreferences()
        refreshStatusIcon()
        subscription = model.objectWillChange.sink { [weak self] _ in
            guard let self, !self.uiRefreshScheduled else { return }
            self.uiRefreshScheduled = true
            DispatchQueue.main.async {
                self.uiRefreshScheduled = false
                self.applyPresentationPreferences()
                self.refreshStatusIcon()
                self.resizePopoverIfNeeded()
            }
        }
        if !startHidden { showWindow() }
        if smokeTest {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { Task { await self.runSmokeTest() } }
        }
    }
    private func currentPopoverLayoutSignature() -> PopoverLayoutSignature {
        PopoverLayoutSignature(
            phase: model.phase,
            hasSession: model.hasSession,
            profileCount: model.profiles.count,
            error: model.error,
            hasCertificate: model.certificate != nil,
            hasSAML: model.samlURL != nil,
            language: model.settings.language,
            theme: model.settings.theme,
            helperBusy: model.helperBusy
        )
    }
    private func applyPresentationPreferences() {
        if appliedLanguage != model.settings.language {
            appliedLanguage = model.settings.language
            configureApplicationMenu()
        }
        if appliedTheme != model.settings.theme {
            appliedTheme = model.settings.theme
            let appearance = model.nsAppearance
            NSApp.appearance = appearance
            window?.appearance = appearance
            popover.appearance = appearance
            trayController?.view.appearance = appearance
        }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showWindow()
        return true
    }
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        hideMainWindow()
        return false
    }
    func windowWillBeginSheet(_ notification: Notification) {
        guard smokeTest else { return }
        DispatchQueue.main.async { [weak self] in
            self?.window?.attachedSheet?.alphaValue = 0
            self?.window?.attachedSheet?.ignoresMouseEvents = true
        }
    }
    private func hideMainWindow() {
        guard let window else { return }
        model.mainWindowVisible = false
        window.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
    }
    private func dismissPresentedUIOnConnect() {
        pendingTrayOpen?.cancel()
        pendingTrayOpen = nil
        closePopover()
        if let window, window.isVisible || window.isMiniaturized {
            hideMainWindow()
        }
    }
    @objc func showWindow() {
        guard let window else { return }
        pendingTrayOpen?.cancel()
        pendingTrayOpen = nil
        closePopover()
        NSApp.setActivationPolicy(.regular)
        if window.isMiniaturized { window.deminiaturize(nil) }
        model.mainWindowVisible = true
        if smokeTest {
            window.orderBack(nil)
        } else {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        }
    }
    @objc private func openSettings() { showWindow(); model.licensesVisible = false; model.tab = "connection"; model.settingsVisible = true }
    @objc private func openLogs() { showWindow(); model.licensesVisible = false; model.settingsVisible = false; model.tab = "logs" }
    @objc private func showLicenses() { showWindow(); model.licensesVisible = true }
    func applicationDidResignActive(_ notification: Notification) {
        if popover.isShown && !isMouseInsideStatusButton() {
            closePopover()
        }
    }
    func applicationWillTerminate(_ notification: Notification) {
        removePopoverMonitors()
    }
    func popoverWillShow(_ notification: Notification) {
        // Keep the panel on the clicked desktop, including another app's full-screen Space.
        trayController.view.window?.collectionBehavior.formUnion([.moveToActiveSpace, .canJoinAllApplications])
        if smokeTest {
            trayController.view.window?.alphaValue = 0
            trayController.view.window?.ignoresMouseEvents = true
        }
        model.trayPopoverVisible = true
    }
    func popoverDidClose(_ notification: Notification) {
        removePopoverMonitors()
        model.trayPopoverVisible = false
    }
    private func isMouseInsideStatusButton() -> Bool {
        guard let button = statusItem?.button, let buttonWindow = button.window else { return false }
        let rectInWindow = button.convert(button.bounds, to: nil)
        let rectOnScreen = buttonWindow.convertToScreen(rectInWindow)
        return rectOnScreen.contains(NSEvent.mouseLocation)
    }
    private func installPopoverMonitors() {
        removePopoverMonitors()
        globalClickMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.popover.isShown, !self.isMouseInsideStatusButton() else { return }
                self.closePopover()
            }
        }
        localEventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown, .keyDown]) { [weak self] event in
            guard let self, self.popover.isShown else { return event }
            if event.type == .keyDown {
                if event.keyCode == 53 { // Escape
                    self.closePopover()
                    return nil
                }
                return event
            }
            if self.isMouseInsideStatusButton() {
                return event
            }
            let statusWindow = self.statusItem?.button?.window
            let popoverWindow = self.trayController?.view.window
            if let targetWindow = event.window {
                let isStatusButton = (targetWindow === statusWindow)
                let isPopoverOrMenu = (targetWindow === popoverWindow)
                    || (popoverWindow?.childWindows?.contains(targetWindow) == true)
                    || targetWindow.level.rawValue >= NSWindow.Level.popUpMenu.rawValue
                if !isStatusButton && !isPopoverOrMenu {
                    self.closePopover()
                }
            }
            return event
        }
    }
    private func removePopoverMonitors() {
        if let globalClickMonitor {
            NSEvent.removeMonitor(globalClickMonitor)
            self.globalClickMonitor = nil
        }
        if let localEventMonitor {
            NSEvent.removeMonitor(localEventMonitor)
            self.localEventMonitor = nil
        }
    }
    private func closePopover() {
        removePopoverMonitors()
        if popover.isShown {
            popover.close()
        }
        model.trayPopoverVisible = false
    }
    @objc private func togglePopover() {
        guard let button = statusItem.button else { return }
        if let pendingTrayOpen {
            pendingTrayOpen.cancel()
            self.pendingTrayOpen = nil
            return
        }
        if popover.isShown {
            // AppKit can still report a shown popover after its window was ordered out.
            let wasVisible = trayController.view.window.map { $0.isVisible && $0.isOnActiveSpace } ?? false
            closePopover()
            if wasVisible { return }
        }
        // AppKit ignores show() while the menu bar is still positioning the button.
        if button.visibleRect.isEmpty {
            pendingTrayOpen = Task {
                let deadline = ContinuousClock.now + .milliseconds(500)
                while button.visibleRect.isEmpty && ContinuousClock.now < deadline {
                    try? await Task.sleep(for: .milliseconds(16))
                }
                guard !Task.isCancelled else { return }
                pendingTrayOpen = nil
                if !button.visibleRect.isEmpty { showTray(at: button) }
            }
            return
        }
        showTray(at: button)
    }
    private func showTray(at button: NSStatusBarButton) {
        resizePopover()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        guard popover.isShown else { return }
        model.trayPopoverVisible = true
        if smokeTest {
            popover.contentViewController?.view.window?.alphaValue = 0
            popover.contentViewController?.view.window?.ignoresMouseEvents = true
        } else {
            installPopoverMonitors()
            // Accessory apps can interact with the popover without acquiring a Dock tile.
            NSApp.activate(ignoringOtherApps: true)
            popover.contentViewController?.view.window?.makeKey()
        }
    }
    private func resizePopoverIfNeeded() {
        guard popover.isShown else { return }
        let signature = currentPopoverLayoutSignature()
        guard signature != lastPopoverLayout else { return }
        resizePopover()
    }
    private func resizePopover() {
        guard let trayController else { return }
        lastPopoverLayout = currentPopoverLayoutSignature()
        trayController.view.layoutSubtreeIfNeeded()
        popover.contentSize = trayController.view.fittingSize
    }
    @objc private func showAbout() {
        showWindow()
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown"
        let creditText = model.f("Author: %@", AppIdentity.author) + "\nGitHub: " + AppIdentity.authorURL.absoluteString + "\n"
            + model.t("A native macOS VPN client powered by openfortivpn.") + "\n"
            + model.t("Third-party attribution and licenses: Open Source & Licenses in the application menu.")
        let credits = NSMutableAttributedString(string: creditText)
        credits.addAttribute(.link, value: AppIdentity.authorURL, range: (creditText as NSString).range(of: AppIdentity.authorURL.absoluteString))
        NSApp.orderFrontStandardAboutPanel(options: [.applicationName: AppIdentity.displayName, .applicationVersion: version,
            .credits: credits])
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if model.helperBusy {
            model.error = "Wait for the helper installation or removal to finish before quitting."
            showWindow()
            return .terminateCancel
        }
        guard model.hasSession else { return .terminateNow }
        guard !quitting else { return .terminateCancel }
        quitting = true
        Task {
            do { try await model.shutdown(); sender.reply(toApplicationShouldTerminate: true) }
            catch {
                quitting = false
                model.error = "Could not disconnect: \(error.localizedDescription)"
                showWindow()
                sender.reply(toApplicationShouldTerminate: false)
            }
        }
        return .terminateLater
    }
    private func refreshStatusIcon() {
        guard let button = statusItem?.button else { return }
        let statusText = "\(AppIdentity.displayName) · \(model.t(model.phase.rawValue))"
        guard button.image?.accessibilityDescription != statusText else { return }
        let symbol: String
        let color: NSColor?
        switch model.phase {
        case .connected: symbol = "checkmark.shield.fill"; color = .systemGreen
        case .connecting, .waiting, .disconnecting: symbol = "arrow.triangle.2.circlepath"; color = .systemOrange
        case .failed: symbol = "exclamationmark.shield.fill"; color = .systemRed
        case .disconnected: symbol = "shield"; color = nil
        }
        var image = NSImage(systemSymbolName: symbol, accessibilityDescription: statusText)
        if let color { image = image?.withSymbolConfiguration(NSImage.SymbolConfiguration(paletteColors: [color])) }
        image?.isTemplate = color == nil
        button.image = image
    }
    private func menuItem(_ title: String, action: Selector) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
        item.target = self
        return item
    }
    private func configureApplicationMenu() {
        let bar = NSMenu()
        let appItem = NSMenuItem()
        let appMenu = NSMenu(title: AppIdentity.displayName)
        appMenu.addItem(menuItem(model.f("About %@", AppIdentity.displayName), action: #selector(showAbout)))
        appMenu.addItem(menuItem(model.t("Open Source & Licenses…"), action: #selector(showLicenses)))
        appMenu.addItem(menuItem(model.t("Settings…"), action: #selector(openSettings)))
        appMenu.addItem(.separator())
        let quit = NSMenuItem(title: model.f("Quit %@", AppIdentity.displayName), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenu.addItem(quit)
        appItem.submenu = appMenu
        bar.addItem(appItem)
        let editItem = NSMenuItem(title: model.t("Edit"), action: nil, keyEquivalent: "")
        let edit = NSMenu(title: model.t("Edit"))
        for (title, action, key) in [("Undo", Selector(("undo:")), "z"), ("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"), ("Select All", #selector(NSText.selectAll(_:)), "a")] {
            edit.addItem(NSMenuItem(title: model.t(title), action: action, keyEquivalent: key))
        }
        editItem.submenu = edit
        bar.addItem(editItem)
        let windowItem = NSMenuItem(title: model.t("Window"), action: nil, keyEquivalent: "")
        let windows = NSMenu(title: model.t("Window"))
        windows.addItem(NSMenuItem(title: model.t("Close"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"))
        windows.addItem(NSMenuItem(title: model.t("Minimize"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"))
        windowItem.submenu = windows
        bar.addItem(windowItem)
        NSApp.mainMenu = bar
        NSApp.windowsMenu = windows
    }
    private func snapshot(_ view: NSView, name: String) -> Bool {
        view.layoutSubtreeIfNeeded()
        guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return false }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        guard let data = bitmap.representation(using: .png, properties: [:]) else { return false }
        do {
            try data.write(to: FileManager.default.temporaryDirectory.appendingPathComponent("fortivpntray-smoke-\(name).png"))
            return true
        } catch { return false }
    }
    private func hasTrayStatusWithoutTooltip(_ status: String) -> Bool {
        guard let button = statusItem.button else { return false }
        return button.toolTip == nil && button.image?.accessibilityDescription == "fortivpntray · \(status)"
    }
    private func checkTrayConnectionErrors() async -> [String: Bool] {
        var checks: [String: Bool] = [:]
        model.phase = .connecting
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["connectingStatusWithoutTooltip"] = hasTrayStatusWithoutTooltip("Connecting…")
        checks["connectingFromTrayKeepsWindowHidden"] = !window.isVisible && NSApp.activationPolicy() == .accessory
        let connectionError = "Synthetic connection failure (no VPN started)."
        model.phase = .failed
        model.error = connectionError
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["failedStatusWithoutTooltip"] = hasTrayStatusWithoutTooltip("Connection error")
        checks["trayConnectionErrorKeepsWindowHidden"] = !window.isVisible && NSApp.activationPolicy() == .accessory
        checks["hiddenConnectionErrorRetained"] = model.error == connectionError && trayController.rootView.model.error == connectionError
        trayController.rootView.openWindow()
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["explicitOpenPresentsPendingError"] = window.isVisible && window.attachedSheet != nil && model.error == connectionError
        model.error = nil
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["connectionErrorCanBeDismissed"] = window.attachedSheet == nil
        window.performClose(nil)
        model.phase = .disconnected
        statusItem.button?.performClick(nil)
        await pendingTrayOpen?.value
        try? await Task.sleep(nanoseconds: 250_000_000)
        return checks
    }
    private func runSmokeTest() async {
        // In-process integration check: uses real NSWindow / NSApplication objects,
        // but never starts VPNs, contacts the helper or reads user configuration.
        var checks: [String: Bool] = [:]
        func descendants(_ view: NSView) -> [NSView] {
            [view] + view.subviews.flatMap(descendants)
        }
        checks["nativeHostingView"] = window.contentView is NSHostingView<MainView>
        checks["startupVisible"] = window.isVisible && NSApp.activationPolicy() == .regular
        window.performClose(nil)
        checks["closeHidesWindowAndDock"] = !window.isVisible && NSApp.activationPolicy() == .accessory
        checks["statusItemRetained"] = statusItem.button != nil
        checks["disconnectedStatusWithoutTooltip"] = hasTrayStatusWithoutTooltip("Disconnected")
        showWindow()
        checks["reopenRestoresWindowAndDock"] = window.isVisible && NSApp.activationPolicy() == .regular
        checks["noSessionCreated"] = !model.hasSession && model.profiles.isEmpty
        checks["compactWindowSize"] = window.contentView?.bounds.size == NSSize(width: 400, height: 560)
        window.performClose(nil)
        statusItem.button?.performClick(nil)
        await pendingTrayOpen?.value
        checks["trayOpensWithoutDock"] = popover.isShown && NSApp.activationPolicy() == .accessory && !window.isVisible
        checks["trayUsesSharedModel"] = trayController.rootView.model === model
        checks["trayHasUsableSize"] = popover.contentSize.width == 400 && popover.contentSize.height > 100
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks.merge(await checkTrayConnectionErrors()) { _, new in new }
        let disconnectedIcon = statusItem.button?.image?.tiffRepresentation
        popover.close()
        // Simulate the empty menu bar frame observed during startup.
        if let button = statusItem.button {
            let frame = button.frame
            button.frame = frame.offsetBy(dx: -frame.maxX, dy: 0)
            button.sendAction(button.action, to: button.target)
            checks["trayWaitsForAnchor"] = pendingTrayOpen != nil && !popover.isShown
            button.sendAction(button.action, to: button.target)
            checks["secondClickCancelsPendingTray"] = pendingTrayOpen == nil && !popover.isShown
            button.sendAction(button.action, to: button.target)
            button.frame = frame
            checks["trayAnchorRestored"] = !button.visibleRect.isEmpty
            await pendingTrayOpen?.value
            checks["trayOpensWhenAnchorReady"] = popover.isShown && trayController.view.window?.isVisible == true
            popover.close()
        }
        var fixture = VPNProfile()
        fixture.name = "Example VPN"
        model.profiles = [fixture]; model.selectedID = fixture.id; model.activeID = fixture.id
        model.phase = .connected
        var additional = VPNProfile()
        additional.name = "Additional VPN"
        additional.host = "vpn.example.com"
        additional.authType = .saml
        checks["connectedAllowsNewProfile"] = model.maySave(additional) && !model.mayEdit
        do {
            try model.save(additional, password: "")
            checks["connectedProfileSaved"] = model.profiles.contains(additional)
            checks["savePreservesSessionAndSelection"] = model.activeID == fixture.id && model.selectedID == fixture.id && model.phase == .connected
            do {
                try model.save(additional, password: "")
                checks["connectedExistingProfileSaveBlocked"] = false
            } catch { checks["connectedExistingProfileSaveBlocked"] = true }
            model.delete(additional)
            checks["connectedDeleteBlocked"] = model.profiles.contains(additional)
            model.storageAvailable = false
            var blocked = VPNProfile()
            blocked.name = "Blocked VPN"; blocked.host = "blocked.example.com"
            do {
                try model.save(blocked, password: "")
                checks["unavailableStorageBlocksCreate"] = false
            } catch { checks["unavailableStorageBlocksCreate"] = !model.mayCreateProfile }
            model.storageAvailable = true
        } catch { checks["connectedProfileSaved"] = false }
        model.ip = "10.2.3.4"
        model.since = Date().addingTimeInterval(-65)
        model.downloadRate = 2048
        model.uploadRate = 1024
        model.received = 1_048_576
        model.sent = 524_288
        model.trafficHistory = (0..<60).map { (index: Int) -> AppModel.TrafficSample in
            .init(download: index % 7 == 0 ? Double(index * 180) : 0, upload: index % 9 == 0 ? Double(index * 70) : 0)
        }
        // Verify connecting auto-dismisses both the tray popover and main window.
        model.phase = .connecting
        statusItem.button?.performClick(nil)
        checks["connectingOpensTrayForAutoDismissCheck"] = popover.isShown && !window.isVisible
        model.handleConnected(address: "10.2.3.4")
        checks["connectedDismissesTrayPopover"] = !popover.isShown && !window.isVisible && NSApp.activationPolicy() == .accessory
        model.phase = .connecting
        showWindow()
        checks["connectingShowsWindowForAutoDismissCheck"] = window.isVisible && NSApp.activationPolicy() == .regular
        model.handleConnected(address: "10.2.3.4")
        checks["connectedDismissesMainWindow"] = !window.isVisible && !popover.isShown && NSApp.activationPolicy() == .accessory
        // Verify Escape dismisses an open tray popover and a second status click closes it.
        statusItem.button?.performClick(nil)
        checks["connectedClickShowsTray"] = popover.isShown && trayController.view.window?.isVisible == true
        statusItem.button?.performClick(nil)
        checks["secondClickHidesTray"] = !popover.isShown && trayController.view.window?.isVisible != true
        statusItem.button?.performClick(nil)
        checks["thirdClickReopensTray"] = popover.isShown && trayController.view.window?.isVisible == true
        // Reproduce a panel that was ordered offscreen without closing the popover.
        trayController.view.window?.orderOut(nil)
        checks["trayWindowOrderedOut"] = popover.isShown && trayController.view.window?.isVisible == false
        // Let AppKit finish processing the window's loss of key status before the next click.
        try? await Task.sleep(nanoseconds: 250_000_000)
        statusItem.button?.performClick(nil)
        checks["oneClickRestoresHiddenTray"] = popover.isShown && trayController.view.window?.isVisible == true
            && trayController.view.window?.isOnActiveSpace == true && !window.isVisible
        try? await Task.sleep(nanoseconds: 250_000_000)
        refreshStatusIcon()
        resizePopover()
        checks["connectedIconDiffers"] = statusItem.button?.image?.tiffRepresentation != disconnectedIcon && statusItem.button?.image?.isTemplate == false
        checks["connectedStatusWithoutTooltip"] = hasTrayStatusWithoutTooltip("Connected")
        checks["traySharesLiveTelemetry"] = trayController.rootView.model.ip == "10.2.3.4" && trayController.rootView.model.trafficHistory.count == 60
        var tooltipUpdates = 0
        let tooltipObservation = statusItem.button?.observe(\.toolTip) { _, _ in tooltipUpdates += 1 }
        let connectedIcon = statusItem.button?.image
        model.downloadRate = 4096
        for _ in 0..<3 {
            model.received += 1024
            model.sent += 512
            try? await Task.sleep(nanoseconds: 400_000_000)
        }
        tooltipObservation?.invalidate()
        checks["telemetryDoesNotResetStatusTooltip"] = tooltipObservation != nil && tooltipUpdates == 0
        checks["telemetryPreservesStatusIcon"] = connectedIcon != nil && statusItem.button?.image === connectedIcon
        checks["traySeesUpdatedTelemetry"] = trayController.rootView.model.downloadRate == 4096
        checks["connectedCardFitsPopover"] = popover.contentSize.height > 230 && popover.contentSize.height < 420
        checks["traySnapshot"] = snapshot(trayController.view, name: "tray")
        // A transient popover may already have dismissed on an external focus
        // change during rendering. Do not accidentally reopen it in a close check.
        if popover.isShown { togglePopover() }
        try? await Task.sleep(nanoseconds: 300_000_000)
        checks["trayClosesWithoutDock"] = !popover.isShown && NSApp.activationPolicy() == .accessory
        statusItem.button?.performClick(nil)
        try? await Task.sleep(nanoseconds: 300_000_000)
        showWindow()
        try? await Task.sleep(nanoseconds: 300_000_000)
        checks["openingWindowDismissesTray"] = !popover.isShown
        checks["openingFromTrayShowsWindow"] = window.isVisible
        checks["openingFromTrayRestoresDock"] = NSApp.activationPolicy() == .regular
        model.settingsVisible = true
        model.helperStatus = HelperInstallationStatus(executablePresent: true, launchDaemonPresent: true, version: AppIdentity.helperVersion)
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["settingsSnapshot"] = snapshot(window.contentView!, name: "settings")
        model.settingsVisible = false
        let profileView = NSHostingView(rootView: MainView(model: model, editing: additional))
        window.contentView = profileView
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["readOnlyProfileSnapshot"] = snapshot(profileView, name: "readonly-profile")
        model.activeID = nil
        model.phase = .disconnected
        let editView = NSHostingView(rootView: MainView(model: model, editing: additional))
        window.orderOut(nil)
        window.contentView = editView
        window.orderBack(nil)
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["editProfileSnapshot"] = snapshot(editView, name: "edit-profile")
        do {
            additional.name = "Updated VPN"
            try model.save(additional, password: "")
            checks["disconnectedEditingAndSelectionRestored"] = model.mayEdit && model.selectedID == additional.id && model.profiles.contains(additional)
        } catch { checks["disconnectedEditingAndSelectionRestored"] = false }
        checks["lowercaseApplicationName"] = window.title == "fortivpntray" && Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String == "fortivpntray"
        if let installer = Bundle.main.url(forResource: "install-openfortivpn", withExtension: "command") {
            checks["dependencyInstallerBundled"] = FileManager.default.isExecutableFile(atPath: installer.path)
        } else { checks["dependencyInstallerBundled"] = false }
        model.settingsVisible = true
        window.contentView = NSHostingView(rootView: MainView(model: model))
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["dependencySetupSnapshot"] = snapshot(window.contentView!, name: "dependency-setup")
        model.vpnDependency = VPNDependencyStatus(engineInstalled: false, homebrewInstalled: false)
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["homebrewMissingSnapshot"] = snapshot(window.contentView!, name: "homebrew-missing")
        model.settingsVisible = false
        window.contentView = NSHostingView(rootView: MainView(model: model, aboutVisible: true))
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["aboutSnapshot"] = snapshot(window.contentView!, name: "about")
        model.licensesVisible = true
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["openSourceSnapshot"] = snapshot(window.contentView!, name: "open-source")
        if let notices = Bundle.main.url(forResource: "THIRD_PARTY_NOTICES", withExtension: "md"),
           let text = try? String(contentsOf: notices, encoding: .utf8) {
            checks["thirdPartyNoticesBundled"] = text.contains("LICENSE-UNICODE") && text.contains("Wallacy Santos Ferreira") && text.contains("https://github.com/itstone")
        } else { checks["thirdPartyNoticesBundled"] = false }
        checks["rustRuntimeNoticesBundled"] = Bundle.main.url(forResource: "Rust-Standard-Library-Notices", withExtension: "html") != nil
        // Preference changes must update presentation without reopening a hidden
        // window or touching a connected session. All session data is synthetic.
        model.licensesVisible = false
        window.performClose(nil)
        model.settings.language = .simplifiedChinese
        model.settings.theme = .light
        model.saveSettings()
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["preferencesKeepHiddenWindowHidden"] = !window.isVisible && NSApp.activationPolicy() == .accessory
        model.activeID = additional.id
        model.phase = .connected
        let selectedBeforePreferences = model.selectedID
        let mainView = NSHostingView(rootView: MainView(model: model))
        mainView.sizingOptions = []
        window.contentView = mainView
        window.setFrame(NSRect(x: window.frame.minX, y: window.frame.minY, width: 400, height: 560), display: false)
        showWindow()
        for language in AppLanguage.allCases {
            for theme in AppTheme.allCases {
                let name = "\(language.rawValue)-\(theme.rawValue)"
                model.settings.language = language
                model.settings.theme = theme
                model.saveSettings()
                try? await Task.sleep(nanoseconds: 250_000_000)
                let menuTitle = language == .simplifiedChinese ? "设置…" : "Settings…"
                let expectedStatus = language == .simplifiedChinese ? "已连接" : "Connected"
                checks["\(name)-menuAndTrayLanguage"] = NSApp.mainMenu?.items.first?.submenu?.items.contains(where: { $0.title == menuTitle }) == true && hasTrayStatusWithoutTooltip(expectedStatus)
                if theme == .system {
                    checks["\(name)-nativeAppearance"] = window.appearance == nil && popover.appearance == nil
                } else {
                    let expectedAppearance: NSAppearance.Name = theme == .dark ? .darkAqua : .aqua
                    checks["\(name)-nativeAppearance"] = window.appearance?.bestMatch(from: [.darkAqua, .aqua]) == expectedAppearance && popover.appearance?.bestMatch(from: [.darkAqua, .aqua]) == expectedAppearance
                }
                checks["\(name)-sessionPreserved"] = model.activeID == additional.id && model.selectedID == selectedBeforePreferences && model.phase == .connected && model.ip == "10.2.3.4"
                checks["\(name)-mainSnapshot"] = snapshot(window.contentView!, name: "main-\(name)")
                resizePopover()
                checks["\(name)-traySnapshot"] = snapshot(trayController.view, name: "tray-\(name)")
                model.settingsVisible = true
                try? await Task.sleep(nanoseconds: 250_000_000)
                checks["\(name)-settingsSnapshot"] = snapshot(window.contentView!, name: "settings-\(name)")
                let settingsViews = descendants(window.contentView!)
                let segments = settingsViews.compactMap { $0 as? NSSegmentedControl }
                checks["\(name)-settingsSegmentedControls"] = segments.count == 2 && segments[0].segmentCount == 2 && segments[1].segmentCount == 3
                if let scroll = settingsViews.compactMap({ $0 as? NSScrollView }).first, let document = scroll.documentView {
                    scroll.scrollerStyle = .overlay
                    scroll.hasVerticalScroller = true
                    scroll.flashScrollers()
                    let scrollerWidth = max(scroll.verticalScroller?.frame.width ?? 15, 15)
                    checks["\(name)-settingsScrollerClearance"] = !segments.isEmpty && segments.allSatisfy {
                        let frame = scroll.convert($0.bounds, from: $0)
                        return scroll.contentView.frame.maxX - frame.maxX >= scrollerWidth
                    }
                    let previousOrigin = scroll.contentView.bounds.origin.y
                    let bottom = document.isFlipped ? max(0, document.bounds.height - scroll.contentView.bounds.height) : 0
                    scroll.contentView.scroll(to: NSPoint(x: 0, y: bottom))
                    scroll.reflectScrolledClipView(scroll.contentView)
                    scroll.flashScrollers()
                    try? await Task.sleep(nanoseconds: 250_000_000)
                    checks["\(name)-settingsCanScroll"] = abs(scroll.contentView.bounds.origin.y - previousOrigin) > 1
                    checks["\(name)-settingsBottomSnapshot"] = snapshot(window.contentView!, name: "settings-bottom-\(name)")
                } else {
                    checks["\(name)-settingsScrollerClearance"] = false
                    checks["\(name)-settingsCanScroll"] = false
                }
                model.settingsVisible = false
            }
        }
        window.contentView = NSHostingView(rootView: MainView(model: model, editing: additional))
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["chineseLightReadOnlyProfile"] = snapshot(window.contentView!, name: "profile-zh-Hans-light")
        window.contentView = NSHostingView(rootView: MainView(model: model, aboutVisible: true))
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["chineseLightAbout"] = snapshot(window.contentView!, name: "about-zh-Hans-light")
        model.licensesVisible = true
        try? await Task.sleep(nanoseconds: 250_000_000)
        checks["chineseLightLicenses"] = snapshot(window.contentView!, name: "licenses-zh-Hans-light")
        model.licensesVisible = false
        model.certificate = AppModel.CertificatePrompt(profileID: additional.id, digest: String(repeating: "a", count: 64))
        model.error = "ERROR: Gateway certificate validation failed."
        try? await Task.sleep(nanoseconds: 300_000_000)
        checks["chineseLightCertificateSheet"] = window.attachedSheet != nil && window.attachedSheet?.effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .aqua
        window.attachedSheet?.alphaValue = 0
        window.attachedSheet?.ignoresMouseEvents = true
        model.cancelCertificatePrompt()
        try? await Task.sleep(nanoseconds: 300_000_000)
        checks["cancelCertificateClearsPendingError"] = model.certificate == nil && model.error == nil && window.attachedSheet == nil
        model.error = "Helper unavailable. Install or repair it in Settings before connecting."
        try? await Task.sleep(nanoseconds: 300_000_000)
        checks["chineseLightErrorAlert"] = window.attachedSheet != nil && window.attachedSheet?.effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .aqua
        window.attachedSheet?.alphaValue = 0
        window.attachedSheet?.ignoresMouseEvents = true
        model.error = nil
        checks["smokeTestNeverStealsFocus"] = !NSApp.isActive
        let data = try! JSONSerialization.data(withJSONObject: checks, options: [.prettyPrinted, .sortedKeys])
        print(String(decoding: data, as: UTF8.self))
        fflush(stdout)
        Darwin.exit(checks.values.allSatisfy { $0 } ? 0 : 1)
    }
}
