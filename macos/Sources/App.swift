import AppKit
import SwiftUI

@main
@MainActor
final class LanewayApp: NSObject, NSApplicationDelegate {
  private let model = Connection()
  private let popover = NSPopover()
  private lazy var menu = NSHostingController(rootView: MenuPanel(model: model))
  private var item: NSStatusItem!
  private var awaitingAnchor = false
  private var timer: Timer?
  private var quitTimeout: Task<Void, Never>?

  static func main() {
    let app = NSApplication.shared
    let delegate = LanewayApp()
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    withExtendedLifetime(delegate) { app.run() }
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    item.button?.target = self
    item.button?.action = #selector(toggle)
    popover.behavior = .transient
    menu.sizingOptions = [.preferredContentSize]
    popover.contentViewController = menu
    NotificationCenter.default.addObserver(self, selector: #selector(anchorMoved),
      name: NSWindow.didMoveNotification, object: item.button?.window)
    let workspace = NSWorkspace.shared.notificationCenter
    workspace.addObserver(self, selector: #selector(sleepChanged(_:)),
      name: NSWorkspace.willSleepNotification, object: nil)
    workspace.addObserver(self, selector: #selector(sleepChanged(_:)),
      name: NSWorkspace.didWakeNotification, object: nil)
    model.onChange = { [weak self] in self?.refreshIcon() }
    refreshIcon()
    timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
      Task { @MainActor in self?.model.checkFreshness() }
    }
    Task {
      await model.load()
      if model.networks.isEmpty || model.invitation != nil { show() }
    }
  }

  @objc private func sleepChanged(_ note: Notification) {
    model.sleepChanged(note.name == NSWorkspace.willSleepNotification)
  }

  private func refreshIcon() {
    let symbol = model.phase == .active ? "checkmark.shield.fill" : "shield"
    item.button?.image = NSImage(
      systemSymbolName: symbol, accessibilityDescription: "Laneway, \(model.phase.rawValue)")
    item.button?.toolTip = "Laneway · \(model.phase.rawValue)"
  }

  @objc private func toggle() {
    if popover.isShown { popover.performClose(nil) } else { show() }
  }

  @objc private func anchorMoved() {
    if awaitingAnchor {
      DispatchQueue.main.async { [weak self] in
        if self?.awaitingAnchor == true { self?.show() }
      }
    } else if popover.isShown, let button = item.button {
      popover.positioningRect = button.bounds
    }
  }

  private func show() {
    guard let button = item?.button, let window = button.window else { return }
    // At launch the status item can still be waiting for its place in the menu bar.
    awaitingAnchor = window.screen == nil || window.frame.isEmpty
    guard !awaitingAnchor else { return }

    model.checkFreshness()
    NSApp.activate(ignoringOtherApps: true)
    guard !popover.isShown else { return }
    // AppKit positions the arrow before SwiftUI's first layout pass.
    popover.contentSize = menu.sizeThatFits(in: .zero)
    popover.animates = !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
    popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
  }

  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool
  {
    show()
    return true
  }

  func application(_ application: NSApplication, open urls: [URL]) {
    guard urls.count == 1, let url = urls.first else { return }
    model.acceptLink(url.absoluteString)
    show()
  }

  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    if model.phase == .idle { return .terminateNow }
    if model.phase == .joining {
      model.message = "Wait for Laneway to finish joining before quitting."
      show()
      return .terminateCancel
    }
    if model.onStopped != nil { return .terminateCancel }
    // Keep the main run loop processing the runtime's termination handler.
    model.onStopped = { [weak self] clean in
      self?.quitTimeout?.cancel()
      if clean { sender.terminate(nil) } else { self?.show() }
    }
    model.stop()
    quitTimeout = Task { [weak self] in
      do { try await Task.sleep(for: .seconds(15)) } catch { return }
      guard let self, model.onStopped != nil else { return }
      model.onStopped = nil
      model.message = "Disconnect is taking longer than expected. Check the connection before quitting."
      show()
    }
    return .terminateCancel
  }
}
