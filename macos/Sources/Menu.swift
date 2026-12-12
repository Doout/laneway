import SwiftUI

struct MenuPanel: View {
  @ObservedObject var model: Connection
  private var busy: Bool { model.phase != .idle }
  private var active: Bool { model.phase == .active }

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack {
        Image(systemName: "lock.shield.fill")
          .font(.title2.weight(.semibold)).foregroundStyle(.teal)
        Text("Laneway").font(.headline)
        Spacer()
        Menu {
          Toggle(
            "Open at Login", isOn: Binding(get: { model.login }, set: { _ in model.toggleLogin() }))
          if !model.networks.isEmpty {
            Button("Add Network…") { model.pairingVisible = true }.disabled(busy)
            Button("Forget Network…", role: .destructive) { model.forget() }.disabled(busy)
          }
          Divider()
          Button("Quit Laneway") { NSApp.terminate(nil) }.keyboardShortcut("q")
        } label: {
          Image(systemName: "gearshape")
        }
        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .accessibilityLabel("Settings")
      }
      if !model.ready && model.message == nil {
        ProgressView().controlSize(.small)
      } else if model.pairingVisible && !busy {
        pairing
      } else if model.ready {
        connection
      }
      if let message = model.message {
        Label(message, systemImage: "exclamationmark.circle").foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
    .padding(20).frame(width: 352, alignment: .leading)
    .background(
      LinearGradient(
        colors: [.teal.opacity(active ? 0.14 : 0.07), .clear],
        startPoint: .topLeading, endPoint: .bottomTrailing)
    )
    .background(Color(nsColor: .windowBackgroundColor))
  }

  @ViewBuilder private var pairing: some View {
    if let invitation = model.invitation {
      Text("Join this network?").font(.title2.bold())
      Text(invitation.domain).font(.headline).textSelection(.enabled)
      Text(
        "Check these characters with your administrator by phone or in person. Only join if they match."
      )
      .fixedSize(horizontal: false, vertical: true)
      verification(invitation.fingerprint)
      Text("This network can route approved traffic on your Mac. macOS will ask for permission.")
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      action("Confirm and Join", model.join)
      Button("Cancel", action: model.resetPairing).buttonStyle(.link)
    } else {
      Text("Connect this Mac").font(.title2.bold())
      Text(
        "Share your pairing code with your administrator. Keep Laneway running until you receive your private invitation."
      )
      .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      action(model.copied ? "Pairing Code Copied" : "Copy Pairing Code", model.copyCode)
      Text("Read these characters to your administrator by phone or in person.")
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      verification(model.pairing.verification)
      Divider()
      Button {
        model.acceptLink(NSPasteboard.general.string(forType: .string) ?? "")
      } label: {
        Label("Paste Invitation", systemImage: "doc.on.clipboard")
      }
      .buttonStyle(.link)
      if !model.networks.isEmpty {
        Button("Back to Networks", action: model.resetPairing).buttonStyle(.link)
      }
    }
  }

  @ViewBuilder private var connection: some View {
    HStack(spacing: 12) {
      Image(systemName: active ? "checkmark.shield.fill" : "shield")
        .font(.system(size: 34)).foregroundStyle(active ? Color.teal : .secondary)
      VStack(alignment: .leading, spacing: 4) {
        Text(model.phase.rawValue).font(.title2.bold())
        if !model.selected.isEmpty { Text(model.selected).foregroundStyle(.secondary) }
      }
    }
    if !busy && model.networks.count > 1 {
      Picker("Network", selection: $model.selected) {
        ForEach(model.networks, id: \.self) { Text($0) }
      }
    }
    if let report = model.heartbeat {
      Text("Use your usual apps to reach the services your administrator has shared.")
        .fixedSize(horizontal: false, vertical: true)
      DisclosureGroup("Connection details") {
        LabeledContent("Path", value: report.path == "direct" ? "Direct" : "Relay")
        LabeledContent("Routes", value: String(report.routes ?? 0))
      }.foregroundStyle(.secondary)
    } else if model.phase == .starting {
      Text("Allow macOS to set up private network access when prompted.")
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
    if busy {
      Button(active ? "Disconnect" : "Cancel", action: model.stop)
        .controlSize(.large).disabled(model.phase == .joining || model.phase == .stopping)
    } else {
      action("Connect", model.connect)
    }
  }

  private func verification(_ code: String) -> some View {
    let groups = stride(from: 0, to: code.count, by: 4).map { String(code.dropFirst($0).prefix(4)) }
    return Text(groups.joined(separator: "  "))
      .font(.system(size: 20, weight: .medium, design: .monospaced))
      .tracking(1).frame(maxWidth: .infinity).padding(.vertical, 10)
      .background(.teal.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
      .accessibilityLabel(code.map(String.init).joined(separator: " "))
  }

  private func action(_ title: String, _ run: @escaping () -> Void) -> some View {
    Button(action: run) { Text(title).frame(maxWidth: .infinity) }
      .buttonStyle(.borderedProminent).controlSize(.large)
  }
}
