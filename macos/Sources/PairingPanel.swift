import SwiftUI

struct PairingPanel: View {
  @ObservedObject var model: Connection
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  private var step: Int { model.invitation != nil ? 3 : model.copied ? 2 : 1 }

  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      HStack(spacing: 5) {
        ForEach(1...3, id: \.self) { index in
          Capsule().fill(index <= step ? Color.accentColor : Color.secondary.opacity(0.2))
            .frame(height: 3)
        }
      }.accessibilityElement(children: .ignore).accessibilityLabel("Step \(step) of 3")
      if let invitation = model.invitation {
        confirm(invitation)
      } else if model.copied {
        title("Pairing code copied")
        hint("Paste it into a message to your administrator. Then call them and read this check code aloud.")
        code(model.pairing.verification)
        hint("When your invitation arrives, open the link or paste it here.")
        primary("Paste invitation", paste)
        Button("Copy pairing code again", action: model.copyCode).buttonStyle(.link)
      } else {
        title("Add this Mac")
        hint("Your administrator needs a pairing code to invite this Mac. Keep Laneway open until you join.")
        primary("Copy pairing code", model.copyCode)
      }
      if model.invitation == nil && !model.networks.isEmpty {
        Button("Back to networks", action: model.resetPairing).buttonStyle(.link)
      }
    }
    .padding(20)
    .animation(reduceMotion ? nil : .easeInOut(duration: 0.18), value: step)
  }

  private func paste() {
    model.acceptLink(NSPasteboard.general.string(forType: .string) ?? "")
  }

  @ViewBuilder private func confirm(_ invitation: Pairing.Invitation) -> some View {
    title("Check the invitation")
    Text(invitation.domain).font(.headline).textSelection(.enabled)
      .fixedSize(horizontal: false, vertical: true)
    hint("Ask your administrator to read the second code over the phone. Cancel if the network or code is different.")
    code(invitation.fingerprint)
    Toggle("The network and code match", isOn: Binding(
      get: { model.confirmedFingerprint == invitation.fingerprint },
      set: { model.confirmedFingerprint = $0 ? invitation.fingerprint : nil }
    )).toggleStyle(.checkbox)
    hint("macOS will ask for permission to connect.")
    TimelineView(.periodic(from: .now, by: 1)) { context in
      if context.date >= invitation.expiry {
        hint("This invitation expired. Ask for a new one.")
      } else {
        primary("Join network", model.join)
          .disabled(model.confirmedFingerprint != invitation.fingerprint)
      }
    }
    Button("Cancel", action: model.resetPairing).buttonStyle(.link)
  }

  private func title(_ text: String) -> some View {
    Text(text).font(.system(size: 21, weight: .semibold))
  }

  private func code(_ value: String) -> some View {
    let groups = stride(from: 0, to: value.count, by: 4).map { String(value.dropFirst($0).prefix(4)) }
    return HStack(spacing: 8) {
      ForEach(groups.indices, id: \.self) { i in
        Text(groups[i]).font(.system(size: 20, weight: .medium, design: .monospaced))
          .tracking(1).frame(maxWidth: .infinity).padding(.vertical, 10)
          .background(.secondary.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
      }
    }.accessibilityElement(children: .ignore)
      .accessibilityLabel(value.map(String.init).joined(separator: " "))
  }

  private func primary(_ title: String, _ action: @escaping () -> Void) -> some View {
    Button(action: action) { Text(title).frame(maxWidth: .infinity) }
      .buttonStyle(PrimaryButton())
  }
}
