import AppKit
import ServiceManagement
import SwiftUI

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
  @Published private(set) var pairing = Pairing()
  @Published private(set) var invitation: Pairing.Invitation?
  @Published var selected = "" {
    didSet { UserDefaults.standard.set(selected, forKey: "selected") }
  }
  @Published var message: String?
  @Published var pairingVisible = false
  @Published var copied = false
  @Published var login = SMAppService.mainApp.status == .enabled
  @Published var heartbeat: Heartbeat?
  @Published var ready = false
  private var process: Process?
  private var owner: FileHandle?
  private var lastUpdate = Date.distantPast
  private var received = false
  private var monitor: Task<Void, Never>?
  var onChange: (() -> Void)?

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
    copied = board.setString(pairing.code, forType: .string)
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
    pairing = Pairing()
    copied = false
    pairingVisible = networks.isEmpty
    message = nil
  }

  func join() {
    guard ready, phase == .idle, let proposal = invitation else { return }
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
        } catch { if self?.process === child { self?.update(nil) } }
      }
    } catch {
      phase = .idle
      message = "Laneway could not start the network service. Check the installation."
    }
    onChange?()
  }

  private func update(_ report: Heartbeat?) {
    lastUpdate = .now
    if let report, report.valid(at: lastUpdate) {
      received = true
      heartbeat = report
      phase = .active
    } else {
      heartbeat = nil
      phase = received ? .recovering : .starting
    }
    onChange?()
  }

  func checkFreshness() {
    if phase == .active
      && (abs(lastUpdate.timeIntervalSinceNow) > 4 || heartbeat?.valid(at: .now) != true)
    {
      update(nil)
    }
  }

  func stop() {
    guard process != nil else { return }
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
    process = nil
    owner = nil
    heartbeat = nil
    phase = .idle
    if !requested || child.terminationStatus != 0 {
      message =
        requested
        ? "Laneway could not confirm that it removed the private routes. Ask your administrator to check."
        : "Connection ended. Check your internet connection and try again. If it keeps happening, ask your administrator to check access."
    }
    onChange?()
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
