import SwiftUI

// Use the property wrapper on SDKs where the command-line tools omit SwiftUIMacros.
typealias ViewState<Value> = SwiftUI.State<Value>

struct MenuPanel: View {
  private static let mark = Bundle.main.url(forResource: "LanewayMark", withExtension: "icns")
    .flatMap { NSImage(contentsOf: $0) }

  enum Page: String {
    case home = "Laneway"
    case services = "Private services"
    case details = "Connection details"
    case support = "Support summary"
  }

  @ObservedObject var model: Connection
  @ViewState var page = Page.home
  private var pairing: Bool { model.pairingVisible && model.phase == .idle }
  private var current: Page { model.heartbeat == nil ? .home : page }

  var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      HStack(spacing: 9) {
        if current == .home {
          if let mark = Self.mark {
            Image(nsImage: mark).resizable().frame(width: 23, height: 23).accessibilityHidden(true)
          }
        } else {
          Button { page = .home } label: {
            Image(systemName: "chevron.left").frame(width: 23, height: 23)
          }
          .buttonStyle(.plain).accessibilityLabel("Back to connection")
          .keyboardShortcut(.cancelAction)
        }
        Text(current.rawValue).font(.system(size: 15, weight: .semibold))
        Spacer()
        settings
      }
      .padding(.horizontal, 18).frame(height: 52)
      Divider()
      if !model.ready {
        if model.message == nil {
          ProgressView("Loading networks…").controlSize(.small).padding(20)
        } else {
          Button("Try again") {
            model.message = nil
            Task { await model.load() }
          }.padding(18)
        }
      } else if pairing {
        PairingPanel(model: model)
      } else if current == .services {
        PrivateServices(model: model)
      } else if current == .details, let report = model.heartbeat {
        ConnectionDetails(report: report)
      } else if current == .support, let report = model.heartbeat {
        SupportSummary(report: report)
      } else {
        home
      }
      if let message = model.message {
        Divider()
        Label {
          Text(message).fixedSize(horizontal: false, vertical: true)
        } icon: {
          Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        }
        .padding(18)
      }
    }
    .frame(width: 356, alignment: .leading)
    .background(Color(nsColor: .controlBackgroundColor))
    .onChange(of: model.phase) { _, phase in
      if phase != .active { page = .home }
    }
    .onReceive(NotificationCenter.default.publisher(for: NSPopover.didCloseNotification)) { _ in
      page = .home
    }
  }

  private var settings: some View {
    Menu {
      Toggle("Open at login", isOn: Binding(get: { model.login }, set: { _ in model.toggleLogin() }))
      Toggle("Connection alerts", isOn: Binding(get: { model.alerts }, set: model.setAlerts))
        .disabled(model.requestingAlerts)
      if !model.networks.isEmpty && !pairing {
        Divider()
        Button("Add network…") {
          model.message = nil
          model.pairingVisible = true
        }.disabled(model.phase != .idle || !model.ready)
        Button("Forget network…", role: .destructive, action: model.forget)
          .disabled(model.phase != .idle || !model.ready)
      }
      Divider()
      Button("Quit Laneway") { NSApp.terminate(nil) }.keyboardShortcut("q")
    } label: {
      Image(systemName: "gearshape").font(.system(size: 16)).frame(width: 24, height: 24)
    }
    .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
    .help("Settings").accessibilityLabel("Settings")
  }

  @ViewBuilder private var home: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack(spacing: 9) {
        switch model.phase {
        case .active, .idle:
          Circle().fill(model.phase == .active ? Color.green : Color.secondary)
            .frame(width: 9, height: 9)
            .background(Circle().fill(model.phase == .active ? Color.green.opacity(0.15) : Color.secondary.opacity(0.12)).padding(-4))
            .padding(4).accessibilityHidden(true)
        default:
          ProgressView().controlSize(.small)
        }
        Text(model.phase.rawValue).font(.system(size: 21, weight: .semibold))
        Spacer(minLength: 0)
        switch model.phase {
        case .idle:
          Button("Connect", action: model.connect)
            .buttonStyle(PrimaryButton()).keyboardShortcut(.defaultAction)
        case .active, .recovering:
          Button("Disconnect", action: model.stop).controlSize(.large)
        case .starting:
          Button("Cancel", action: model.stop).controlSize(.large)
        case .joining, .stopping:
          EmptyView()
        }
      }
      .frame(minHeight: 34)
      switch model.phase {
      case .joining: hint("Checking your invitation…")
      case .starting: hint("Approve the network request when macOS asks.")
      case .recovering: hint("Checking your connection. If this continues, check Wi-Fi or disconnect and try again.")
      case .stopping: hint("Removing private routes…")
      default: EmptyView()
      }
    }
    .padding(.horizontal, 18).padding(.vertical, 18)
    Divider()
    VStack(spacing: 0) {
      if model.phase != .joining {
        MenuRow(symbol: "network", title: "Network") {
          if model.phase == .idle && model.networks.count > 1 {
            Menu {
              Picker("Network", selection: $model.selected) {
                ForEach(model.networks, id: \.self) { Text($0).tag($0) }
              }.pickerStyle(.inline)
            } label: {
              HStack(spacing: 5) {
                domain
                Image(systemName: "chevron.up.chevron.down").font(.caption.bold())
              }
            }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize(horizontal: false, vertical: true)
              .accessibilityLabel("Choose network").accessibilityValue(model.selected)
          } else { domain }
        }
      }
      if let report = model.heartbeat {
        if let address = report.addresses?.first {
          MenuRow(symbol: "laptopcomputer", title: "This Mac") {
            CopyValue(text: address)
          }
        }
        Divider().padding(.vertical, 5)
        destination(.services, symbol: "square.grid.2x2")
        destination(.details, symbol: "info.circle")
        destination(.support, symbol: "lifepreserver")
      } else if model.phase == .idle && model.message == nil {
        hint("Only private network traffic goes through Laneway.")
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(.horizontal, 18).padding(.top, 5).padding(.bottom, 9)
      }
    }.padding(.vertical, 7)
  }

  private var domain: some View {
    Text(model.selected).multilineTextAlignment(.trailing).fixedSize(horizontal: false, vertical: true).foregroundStyle(.primary.opacity(0.74))
      .help(model.selected)
  }

  private func destination(_ target: Page, symbol: String) -> some View {
    Button { page = target } label: {
      MenuRow(symbol: symbol, title: target.rawValue) {
        Image(systemName: "chevron.right").font(.caption.bold()).foregroundStyle(.secondary)
      }
    }.buttonStyle(RowStyle())
  }
}

private struct RowStyle: ButtonStyle {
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
          .fill(.primary.opacity(pressed ? 0.12 : hover ? 0.06 : 0)).padding(.horizontal, 8)
      )
      .onHover { hover = $0 }
    }
  }
}

private struct MenuRow<Trailing: View>: View {
  let symbol: String
  let title: String
  @ViewBuilder let trailing: () -> Trailing

  var body: some View {
    HStack(spacing: 10) {
      Image(systemName: symbol).font(.system(size: 15)).foregroundStyle(.secondary)
        .frame(width: 18).accessibilityHidden(true)
      Text(title).fixedSize()
      Spacer(minLength: 0)
      trailing()
    }
    .padding(.horizontal, 18).frame(minHeight: 37).contentShape(Rectangle())
  }
}

func hint(_ text: String) -> some View {
  Text(text).foregroundStyle(.primary.opacity(0.74)).lineSpacing(2)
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
        Text(text).font(.system(size: 12, design: .monospaced)).lineLimit(1).truncationMode(.middle)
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
      .padding(.horizontal, 15).frame(minHeight: 31)
      .background(
        Capsule().fill(enabled ? Color(red: 0.01, green: 0.39, blue: 0.82) : .secondary.opacity(0.10))
      )
      .opacity(configuration.isPressed ? 0.8 : 1)
      .contentShape(Capsule())
  }
}
