import AppKit
import ServiceManagement
import SwiftUI
import UserNotifications

@MainActor
final class Connection: ObservableObject {
  enum Phase: String {
    case idle = "Disconnected"
    case joining = "Joining…"
    case starting = "Connecting…"
    case active = "Connected"
    case recovering = "Reconnecting…"
    case stopping = "Disconnecting…"
  }
  @Published private(set) var phase = Phase.idle
  @Published private(set) var networks: [String] = []
  @Published private(set) var pairing: Pairing
  @Published private(set) var invitation: Pairing.Invitation?
  @Published var confirmedFingerprint: String?
  @Published var selected = "" {
    didSet { UserDefaults.standard.set(selected, forKey: "selected") }
  }
  @Published var message: String?
  @Published var pairingVisible = false
  @Published var copied = false
  @Published var login = SMAppService.mainApp.status == .enabled
  @Published private(set) var alerts = UserDefaults.standard.bool(forKey: "connectionAlerts")
  @Published private(set) var requestingAlerts = false
  @Published private(set) var heartbeat: Heartbeat?
  @Published var ready = false
  private var process: Process?
  private var owner: FileHandle?
  private var wake = Date.distantPast
  private var sleeping = false
  private var received = false
  private var monitor: Task<Void, Never>?
  private var interruption: Task<Void, Never>?
  private var reportedInterruption = false
  var onChange: (() -> Void)?
  var onStopped: ((Bool) -> Void)?

  init(pairing: Pairing = Pairing()) {
    self.pairing = pairing
  }

  func load() async {
    do {
      let bytes = try await Runtime.request(["desktop", "profiles"])
      networks = try JSONDecoder().decode([String].self, from: bytes)
      let name = UserDefaults.standard.string(forKey: "selected") ?? ""
      selected = networks.contains(name) ? name : networks.first ?? ""
      ready = true
      pairingVisible = networks.isEmpty || invitation != nil
    } catch {
      message =
        "Laneway could not load your saved networks. Reopen the app or check the installation."
    }
  }

  func copyCode() {
    let board = NSPasteboard.general
    board.clearContents()
    if board.setString(pairing.code, forType: .string) {
      copied = true
      message = nil
    } else {
      message = "Could not copy the pairing code. Try again."
    }
  }

  func acceptLink(_ link: String) {
    guard phase == .idle, invitation == nil else { return }
    pairingVisible = true
    message = nil
    do {
      let proposal = try pairing.open(link.trimmingCharacters(in: .whitespacesAndNewlines))
      guard !networks.contains(proposal.domain) else {
        message = "This network is already on your Mac."
        return
      }
      confirmedFingerprint = nil
      invitation = proposal
    } catch Pairing.Failure.expired {
      message = "Invitation expired. Ask for a new link."
    } catch {
      message =
        "This link does not match this Mac. Send your current pairing code and ask for a new link."
    }
  }

  func resetPairing() {
    invitation = nil
    confirmedFingerprint = nil
    pairing = Pairing()
    copied = false
    pairingVisible = networks.isEmpty
    message = nil
  }

  func join() {
    guard ready, phase == .idle, let proposal = invitation,
      confirmedFingerprint == proposal.fingerprint
    else { return }
    resetPairing()
    guard proposal.expiry > .now else {
      message = "Invitation expired. Ask for a new link."
      return
    }
    phase = .joining
    Task {
      do {
        _ = try await Runtime.request(["desktop", "join"], data: proposal.data)
        selected = proposal.domain
        networks.append(selected)
        pairingVisible = false
        phase = .idle
        connect()
      } catch {
        phase = .idle
        pairingVisible = true
        message =
          "Laneway could not verify the invitation. Check your connection and ask for a new link."
      }
    }
  }

  func connect() {
    guard ready, phase == .idle, networks.contains(selected) else { return }
    message = nil
    received = false
    wake = .distantPast
    phase = .starting
    do {
      let child = try Runtime.command(["desktop", "connect", selected])
      let input = Pipe()
      let output = Pipe()
      child.standardInput = input
      child.standardOutput = output
      child.terminationHandler = { [weak self] task in
        Task { @MainActor in self?.finished(task) }
      }
      try child.run()
      process = child
      owner = input.fileHandleForWriting
      monitor = Task { [weak self] in
        do {
          for try await line in output.fileHandleForReading.bytes.lines {
            guard let self, child === self.process, self.phase != .stopping else { break }
            self.update(try? JSONDecoder().decode(Heartbeat.self, from: Data(line.utf8)))
          }
        } catch { if self?.process === child && self?.phase != .stopping { self?.update(nil) } }
      }
    } catch {
      phase = .idle
      message = "Laneway could not start the network service. Check the installation."
    }
    onChange?()
  }

  private func update(_ report: Heartbeat?) {
    if !sleeping, let report, report.valid(at: .now, since: wake) {
      interruption?.cancel()
      interruption = nil
      if reportedInterruption { notify("The private connection is back.") }
      reportedInterruption = false
      received = true
      heartbeat = report
      phase = .active
    } else {
      heartbeat = nil
      phase = received ? .recovering : .starting
      if received && alerts && !sleeping && interruption == nil {
        interruption = Task { [weak self] in
          do { try await Task.sleep(for: .seconds(10)) } catch { return }
          guard let self, phase == .recovering, alerts, !sleeping else { return }
          reportedInterruption = true
          notify("Laneway is still trying to reconnect. Check your internet connection.")
        }
      }
    }
    onChange?()
  }

  func checkFreshness() {
    if phase == .active && heartbeat?.valid(at: .now, since: wake) != true {
      update(nil)
    }
  }

  func sleepChanged(_ asleep: Bool) {
    sleeping = asleep
    if asleep {
      interruption?.cancel()
      interruption = nil
    } else {
      wake = .now
    }
    if phase == .active { update(nil) }
  }

  func stop() {
    guard process != nil else { return }
    interruption?.cancel()
    interruption = nil
    phase = .stopping
    heartbeat = nil
    try? owner?.close()
    owner = nil
    onChange?()
  }

  private func finished(_ child: Process) {
    guard child === process else { return }
    let requested = phase == .stopping
    monitor?.cancel()
    monitor = nil
    interruption?.cancel()
    interruption = nil
    reportedInterruption = false
    process = nil
    owner = nil
    heartbeat = nil
    phase = .idle
    let clean = requested && child.terminationReason == .exit && child.terminationStatus == 0
    if clean {
      message = nil
    } else {
      notify(requested ? "Check that private routes were removed." : "The private connection ended.")
      message =
        requested
        ? "Laneway could not confirm that it removed the private routes. Ask your administrator to check."
        : "Connection ended. Check your internet connection and try again. If it keeps happening, ask your administrator to check access."
    }
    onChange?()
    let callback = onStopped
    onStopped = nil
    callback?(clean)
  }

  func setAlerts(_ enabled: Bool) {
    guard !requestingAlerts else { return }
    if !enabled {
      alerts = false
      UserDefaults.standard.set(false, forKey: "connectionAlerts")
      interruption?.cancel()
      interruption = nil
      reportedInterruption = false
      UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["connection"])
      return
    }
    requestingAlerts = true
    Task {
      defer { requestingAlerts = false }
      let center = UNUserNotificationCenter.current()
      alerts = (try? await center.requestAuthorization(options: [.alert])) == true
      UserDefaults.standard.set(alerts, forKey: "connectionAlerts")
      if !alerts { message = "Allow notifications for Laneway in System Settings to receive alerts." }
    }
  }

  private func notify(_ text: String) {
    guard alerts else { return }
    let content = UNMutableNotificationContent()
    content.title = "Laneway"
    content.body = text
    let request = UNNotificationRequest(identifier: "connection", content: content, trigger: nil)
    UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
  }

  func forget() {
    guard phase == .idle, networks.contains(selected) else { return }
    let alert = NSAlert()
    alert.messageText = "Forget \(selected)?"
    alert.informativeText =
      "This removes the login from your Mac. You will need a new invitation to reconnect. Ask your administrator to revoke the device."
    alert.addButton(withTitle: "Forget")
    alert.addButton(withTitle: "Cancel")
    guard alert.runModal() == .alertFirstButtonReturn else { return }
    ready = false
    message = nil
    Task {
      do {
        _ = try await Runtime.request(["logout", selected])
        await load()
      } catch {
        ready = true
        message = "Laneway could not remove this network. Try again."
      }
    }
  }

  func toggleLogin() {
    do {
      if login {
        try SMAppService.mainApp.unregister()
      } else {
        try SMAppService.mainApp.register()
      }
    } catch { message = "Open System Settings and check Login Items for Laneway." }
    login = SMAppService.mainApp.status == .enabled
    if SMAppService.mainApp.status == .requiresApproval {
      SMAppService.openSystemSettingsLoginItems()
    }
  }
}
