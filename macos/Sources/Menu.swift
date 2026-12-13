import SwiftUI

// Use the property wrapper on SDKs where the command-line tools omit SwiftUIMacros.
typealias ViewState<Value> = SwiftUI.State<Value>

struct MenuPanel: View {
  enum Page: String {
    case home = "Laneway"
    case more = "More"
    case details = "Connection details"
    case support = "Support summary"
  }

  @ObservedObject var model: Connection
  @ViewState var page = Page.home
  @ViewState private var visible = false

  private var pairing: Bool { model.pairingVisible && model.phase == .idle }

  var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      if !model.ready {
        if model.message == nil {
          ProgressView("Loading networks…").controlSize(.small).padding(.vertical, 12)
        } else {
          Button("Try again") {
            model.message = nil
            Task { await model.load() }
          }
          .padding(.vertical, 8)
        }
      } else if pairing && page == .home {
        PairingPanel(model: model)
        Divider().padding(.top, 15).padding(.bottom, 4)
        destination(.more)
      } else if page == .home {
        home
      } else {
        secondaryPage
      }
      if let message = model.message {
        Divider().padding(.vertical, 12)
        Label {
          hint(message)
        } icon: {
          Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        }
      }
      if page == .home {
        Divider().padding(.vertical, 4)
        row("Quit Laneway", action: { NSApp.terminate(nil) }) {
          Text("⌘Q").foregroundStyle(.secondary)
        }.keyboardShortcut("q")
      }
    }
    .padding(.horizontal, 18).padding(.top, 17).padding(.bottom, 10)
    .frame(width: 312, alignment: .leading)
    .onChange(of: model.phase) { _, phase in
      if phase != .active { page = .home }
    }
    .onChange(of: model.invitation?.fingerprint) { page = .home }
    .onReceive(NotificationCenter.default.publisher(for: NSPopover.willShowNotification)) { _ in
      visible = true
    }
    .onReceive(NotificationCenter.default.publisher(for: NSPopover.didCloseNotification)) { _ in
      visible = false
      page = .home
    }
  }

  @ViewBuilder private var home: some View {
    HStack(spacing: 10) {
      BrandMark()
      VStack(alignment: .leading, spacing: 2) {
        if model.phase == .idle && model.networks.count > 1 {
          Menu {
            Picker("Network", selection: $model.selected) {
              ForEach(model.networks, id: \.self) { Text($0).tag($0) }
            }.pickerStyle(.inline)
          } label: {
            HStack(spacing: 4) {
              domain
              Image(systemName: "chevron.down").font(.caption.bold())
            }
          }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize(horizontal: false, vertical: true)
            .accessibilityLabel("Choose network").accessibilityValue(model.selected)
        } else if model.phase == .joining {
          Text("Laneway").font(.headline)
        } else { domain }
        Text(model.phase.rawValue).font(.system(size: 12)).foregroundStyle(.secondary)
      }
      Spacer(minLength: 0)
      switch model.phase {
      case .active, .idle:
        Toggle("Connect", isOn: Binding(
          get: { model.phase == .active },
          set: { if $0 { model.connect() } else { model.stop() } }
        ))
        .toggleStyle(ConnectionSwitch())
        .accessibilityLabel("Connect to " + model.selected)
        .help(model.phase == .active ? "Disconnect" : "Connect")
      case .starting, .recovering:
        Button(model.phase == .starting ? "Cancel" : "Disconnect", action: model.stop)
      case .joining, .stopping:
        ProgressView().controlSize(.small)
      }
    }
    .padding(.bottom, 15)
    Divider()
    switch model.phase {
    case .active:
      PrivateServices(model: model, visible: visible).id(visible)
    case .idle:
      row("Add network…", action: {
        model.message = nil
        model.pairingVisible = true
      }) { EmptyView() }.padding(.vertical, 4)
    case .starting: hint("Approve the network request when macOS asks.").padding(.vertical, 12)
    case .recovering: hint("Checking the connection. If this continues, check Wi-Fi or try connecting again.").padding(.vertical, 12)
    case .joining: hint("Checking your invitation…").padding(.vertical, 12)
    case .stopping: hint("Removing private routes…").padding(.vertical, 12)
    }
    Divider().padding(.bottom, 4)
    destination(.more)
  }

  private var domain: some View {
    Text(model.selected).font(.system(size: 14, weight: .semibold))
      .lineLimit(1).truncationMode(.middle).fixedSize(horizontal: false, vertical: true)
      .help(model.selected)
  }

  @ViewBuilder private var secondaryPage: some View {
    Button { page = page == .more ? .home : .more } label: {
      HStack(spacing: 8) {
        Image(systemName: "chevron.left").font(.body.bold())
        Text(page.rawValue).font(.system(size: 14, weight: .semibold))
      }.frame(minHeight: 24)
    }.buttonStyle(.plain).accessibilityLabel("Back").keyboardShortcut(.cancelAction)
    Divider().padding(.top, 12)
    if page == .details, let report = model.heartbeat {
      ConnectionDetails(report: report)
    } else if page == .support, let report = model.heartbeat {
      SupportSummary(report: report)
    } else {
      if let report = model.heartbeat {
        if let address = report.addresses?.first {
          HStack {
            Text("This Mac")
            Spacer()
            CopyValue(text: address)
          }.padding(.top, 12).padding(.bottom, 6)
        }
        destination(.details)
        destination(.support)
        Divider().padding(.vertical, 8)
      }
      VStack(spacing: 0) {
        Toggle(isOn: Binding(get: { model.login }, set: { _ in model.toggleLogin() })) {
          Text("Open at login").frame(maxWidth: .infinity, alignment: .leading)
        }.frame(minHeight: 30)
        Toggle(isOn: Binding(get: { model.alerts }, set: model.setAlerts)) {
          Text("Connection alerts").frame(maxWidth: .infinity, alignment: .leading)
        }.frame(minHeight: 30).disabled(model.requestingAlerts)
      }.toggleStyle(.switch).controlSize(.small).padding(.vertical, 6)
      if model.phase == .idle && !pairing {
        Divider().padding(.vertical, 6)
        row("Forget network…", action: model.forget) { EmptyView() }
      }
    }
  }

  private func destination(_ target: Page) -> some View {
    row(target.rawValue, action: { page = target }) {
      Image(systemName: "chevron.right").font(.caption.bold()).foregroundStyle(.secondary)
    }
  }

  private func row<T: View>(_ title: String, action: @escaping () -> Void, @ViewBuilder trailing: () -> T) -> some View {
    Button(action: action) {
      HStack {
        Text(title)
        Spacer()
        trailing()
      }.frame(minHeight: 29).contentShape(Rectangle())
    }.buttonStyle(RowStyle())
  }
}

private struct ConnectionSwitch: ToggleStyle {
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  func makeBody(configuration: Configuration) -> some View {
    Button { configuration.isOn.toggle() } label: {
      Capsule()
        .fill(configuration.isOn ? Color(red: 0, green: 0.61, blue: 0.54) : Color.secondary.opacity(0.32))
        .frame(width: 38, height: 22)
        .overlay(alignment: configuration.isOn ? .trailing : .leading) {
          Circle().fill(.white).padding(2).shadow(color: .black.opacity(0.16), radius: 1, y: 1)
        }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: configuration.isOn)
        .frame(height: 32).contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .accessibilityRepresentation {
      Toggle(isOn: configuration.$isOn) { configuration.label }.toggleStyle(.switch)
    }
  }
}

struct BrandMark: View {
  private static let mark = Bundle.main.url(forResource: "LanewayMark", withExtension: "icns")
    .flatMap { NSImage(contentsOf: $0) }

  var body: some View {
    if let mark = Self.mark {
      Image(nsImage: mark).resizable().frame(width: 32, height: 32).accessibilityHidden(true)
    }
  }
}

struct RowStyle: ButtonStyle {
  func makeBody(configuration: Configuration) -> some View {
    HoverRow(label: configuration.label, pressed: configuration.isPressed)
  }
  struct HoverRow: View {
    let label: ButtonStyleConfiguration.Label
    let pressed: Bool
    @ViewState private var hover = false
    var body: some View {
      label.background(
        RoundedRectangle(cornerRadius: 7)
          .fill(.primary.opacity(pressed ? 0.12 : hover ? 0.06 : 0)).padding(.horizontal, -8)
      )
      .onHover { hover = $0 }
    }
  }
}

func hint(_ text: String) -> some View {
  Text(text).font(.system(size: 13)).foregroundStyle(.primary.opacity(0.74)).lineSpacing(2)
    .fixedSize(horizontal: false, vertical: true)
}

struct CopyValue: View {
  let text: String
  var canCopy: () -> Bool = { true }
  @ViewState private var copied: String?
  var body: some View {
    Button {
      guard canCopy() else { return }
      NSPasteboard.general.clearContents()
      if NSPasteboard.general.setString(text, forType: .string) { copied = text }
    } label: {
      HStack(spacing: 7) {
        Text(text).font(.system(size: 12, design: .monospaced)).fixedSize(horizontal: false, vertical: true)
        Image(systemName: copied == text ? "checkmark" : "doc.on.doc").frame(width: 14)
      }.foregroundStyle(.primary.opacity(0.74))
    }
    .buttonStyle(.plain).help("Copy " + text).accessibilityLabel("Copy address " + text)
    .task(id: copied) {
      guard copied != nil else { return }
      do { try await Task.sleep(for: .seconds(2)) } catch { return }
      copied = nil
    }
  }
}

struct PrimaryButton: ButtonStyle {
  @Environment(\.isEnabled) private var enabled

  func makeBody(configuration: Configuration) -> some View {
    configuration.label
      .font(.system(size: 13, weight: .medium))
      .foregroundStyle(enabled ? Color.white : .secondary)
      .padding(.horizontal, 15).frame(minHeight: 32)
      .background(
        RoundedRectangle(cornerRadius: 8).fill(enabled ? Color(red: 0.01, green: 0.39, blue: 0.82) : .secondary.opacity(0.10))
      )
      .opacity(configuration.isPressed ? 0.8 : 1)
      .contentShape(Rectangle())
  }
}
