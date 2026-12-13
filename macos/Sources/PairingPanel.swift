import SwiftUI

struct PairingPanel: View {
  @ObservedObject var model: Connection
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  private var step: Int { model.invitation != nil ? 3 : model.copied ? 2 : 1 }
  private var title: String {
    if model.invitation != nil { return "Check the invitation" }
    return model.copied ? "Pairing code copied" : "Add this Mac"
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 10) {
        BrandMark()
        VStack(alignment: .leading, spacing: 2) {
          Text(title).font(.system(size: 14, weight: .semibold))
          Text("Laneway · Step \(step) of 3").font(.system(size: 12)).foregroundStyle(.secondary)
        }
      }
      Divider()
      if let invitation = model.invitation {
        confirm(invitation)
      } else if model.copied {
        hint("Send the copied code to your administrator. Call them and read this check code aloud.")
        code(model.pairing.verification)
        HStack {
          Button("Copy again", action: model.copyCode).buttonStyle(.link)
            .accessibilityLabel("Copy pairing code again")
          Spacer()
          Button("Paste invitation", action: paste).buttonStyle(PrimaryButton())
        }
      } else {
        hint("Send your administrator a pairing code. Keep Laneway open until you get an invitation.")
        Button(action: model.copyCode) { Text("Copy pairing code").frame(maxWidth: .infinity) }
          .buttonStyle(PrimaryButton())
      }
      if model.invitation == nil && !model.networks.isEmpty {
        Button("Back to networks", action: model.resetPairing).buttonStyle(.link)
      }
    }
    .animation(reduceMotion ? nil : .easeInOut(duration: 0.18), value: step)
  }

  private func paste() {
    model.acceptLink(NSPasteboard.general.string(forType: .string) ?? "")
  }

  @ViewBuilder private func confirm(_ invitation: Pairing.Invitation) -> some View {
    Text(invitation.domain).font(.headline).textSelection(.enabled)
      .fixedSize(horizontal: false, vertical: true)
    hint("Call your administrator to check the network address and this second code. Cancel if either differs.")
    code(invitation.fingerprint)
    Toggle("The network and code match", isOn: Binding(
      get: { model.confirmedFingerprint == invitation.fingerprint },
      set: { model.confirmedFingerprint = $0 ? invitation.fingerprint : nil }
    )).toggleStyle(.checkbox)
    hint("macOS will ask for permission to connect.")
    HStack {
      Button("Cancel", action: model.resetPairing).buttonStyle(.plain)
      Spacer()
      TimelineView(.periodic(from: .now, by: 1)) { context in
        if context.date >= invitation.expiry {
          hint("Invitation expired. Ask for a new one.")
        } else {
          Button("Join network", action: model.join).buttonStyle(PrimaryButton())
            .disabled(model.confirmedFingerprint != invitation.fingerprint)
        }
      }
    }
  }

  private func code(_ value: String) -> some View {
    let groups = stride(from: 0, to: value.count, by: 4).map { String(value.dropFirst($0).prefix(4)) }
    return Text(groups.joined(separator: "   "))
      .font(.system(size: 17, weight: .medium, design: .monospaced)).tracking(0.8)
      .frame(maxWidth: .infinity, minHeight: 40)
      .background(.secondary.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
      .accessibilityLabel(value.map(String.init).joined(separator: " "))
  }
}
