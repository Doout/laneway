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
            "Open at login", isOn: Binding(get: { model.login }, set: { _ in model.toggleLogin() }))
          Toggle(
            "Connection alerts", isOn: Binding(get: { model.alerts }, set: model.setAlerts))
            .disabled(model.requestingAlerts)
          if !model.networks.isEmpty {
            Button("Add network…") { model.pairingVisible = true }.disabled(busy)
            Button("Forget network…", role: .destructive) { model.forget() }.disabled(busy)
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
        "Compare this second code with your administrator by phone or in person. If it differs, cancel."
      )
      .fixedSize(horizontal: false, vertical: true)
      verification(invitation.fingerprint)
      Text("macOS will ask for permission to route private traffic through this network.")
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      action("Join network", model.join)
      Button("Cancel", action: model.resetPairing).buttonStyle(.link)
    } else {
      Text("Connect this Mac").font(.title2.bold())
      Text(
        "Send your pairing code to your administrator. Keep Laneway open until you join."
      )
      .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      action(model.copied ? "Pairing code copied" : "Copy pairing code", model.copyCode)
      Text("Read this code to your administrator by phone or in person.")
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      verification(model.pairing.verification)
      Divider()
      Button {
        model.acceptLink(NSPasteboard.general.string(forType: .string) ?? "")
      } label: {
        Label("Paste invitation", systemImage: "doc.on.clipboard")
      }
      .buttonStyle(.link)
      if !model.networks.isEmpty {
        Button("Back to networks", action: model.resetPairing).buttonStyle(.link)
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
      Text("Open a private service in your browser or another app to check access.")
        .fixedSize(horizontal: false, vertical: true)
      DisclosureGroup("Connection details") {
        ConnectionDetails(report: report)
      }.foregroundStyle(.secondary)
    } else if model.phase == .recovering {
      Text("Waiting for a fresh connection check. If this continues, check your internet connection, then disconnect and reconnect.")
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    } else if model.phase == .starting {
      Text("Approve the network request when macOS asks.")
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
    if busy {
      Button(active || model.phase == .recovering ? "Disconnect" : "Cancel", action: model.stop)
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

private struct ConnectionDetails: View {
  let report: Heartbeat

  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      LabeledContent("Path", value: report.transport)
      LabeledContent("Version", value: report.version ?? "Unavailable")
      if let network = report.network { identifier("Network", network) }
      if let device = report.device { identifier("Device", device) }
      if let expiry = report.configurationExpiry { deadline("Policy valid until", expiry) }
      if let expiry = report.sessionExpiry, expiry > 0 { deadline("Session ends", expiry) }
      if let expiry = report.certificateExpiry { deadline("Certificate expires", expiry) }
      if report.renewalDue == true {
        Label("Certificate renewal due", systemImage: "exclamationmark.triangle")
      }
      if let addresses = report.addresses, !addresses.isEmpty {
        Text("Assigned addresses").font(.headline)
        Text(addresses.joined(separator: ", ")).textSelection(.enabled)
      }
      Text("Selected routes (\(report.routes ?? 0))").font(.headline)
      if let prefixes = report.prefixes, !prefixes.isEmpty {
        ScrollView {
          Text(prefixes.joined(separator: "\n")).font(.body.monospaced())
            .frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
        }.frame(maxHeight: 82)
      }
      DisclosureGroup("Review support summary") {
        Text(report.supportSummary).frame(maxWidth: .infinity, alignment: .leading)
          .textSelection(.enabled)
        Button("Copy summary") {
          NSPasteboard.general.clearContents()
          NSPasteboard.general.setString(report.supportSummary, forType: .string)
        }
      }
    }.padding(.top, 8)
  }

  private func identifier(_ label: String, _ value: String) -> some View {
    LabeledContent(label) {
      Text(value).font(.caption.monospaced()).textSelection(.enabled)
    }
  }

  private func deadline(_ label: String, _ seconds: Int) -> some View {
    LabeledContent(
      label,
      value: Date(timeIntervalSince1970: Double(seconds))
        .formatted(date: .abbreviated, time: .standard))
  }
}
