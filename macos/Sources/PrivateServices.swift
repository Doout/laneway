import SwiftUI

struct PrivateServices: View {
  @ObservedObject var model: Connection
  let visible: Bool
  @FocusState private var searchFocused: Bool
  @ViewState private var directory: ServiceDirectory?
  @ViewState private var failed = false
  @ViewState private var search = ""
  @ViewState private var revision = 0
  @ViewState private var searching = false
  @ViewState private var selected: String?

  var body: some View {
    VStack(alignment: .leading, spacing: 3) {
      if failed {
        HStack {
          hint("Could not load services.")
          Spacer()
          Button("Retry", action: refresh)
        }.frame(minHeight: 34)
      } else if let directory, directory.current(for: model.heartbeat) {
        if directory.services.isEmpty {
          hint("No named services yet. Ask your administrator to check this Mac’s access in Devices.")
            .padding(.vertical, 7)
          Button("Refresh services", action: refresh).buttonStyle(.link)
        } else {
          results(directory)
        }
      } else {
        HStack(spacing: 8) {
          ProgressView().controlSize(.small)
          hint("Checking access…")
        }.frame(minHeight: 34)
      }
    }
    .padding(.vertical, 8)
    .task(id: revision) { if visible { await load() } }
    .onChange(of: search) { selected = nil }
  }

  private func refresh() {
    failed = false
    directory = nil
    revision += 1
  }

  @MainActor private func load() async {
    let profile = model.selected
    while !Task.isCancelled && model.phase == .active && model.selected == profile {
      do {
        let bytes = try await Runtime.request(["desktop", "services", profile])
        let result = try JSONDecoder().decode(ServiceDirectory.self, from: bytes)
        guard !Task.isCancelled, model.selected == profile else { return }
        guard result.current(for: model.heartbeat) else { throw DirectoryError.stale }
        if let selected, !result.services.contains(where: { $0.id == selected }) { self.selected = nil }
        directory = result
        // Refresh while this view is open. Heartbeats also recheck the expiry during a slow fetch.
        let delay = Double(result.expires) - Date.now.timeIntervalSince1970 - 4
        try await Task.sleep(for: .seconds(max(2, delay)))
      } catch {
        guard !Task.isCancelled else { return }
        directory = nil
        failed = true
        return
      }
    }
  }

  private enum DirectoryError: Error { case stale }

  @ViewBuilder private func results(_ directory: ServiceDirectory) -> some View {
    let matches = directory.matching(search)
    HStack(spacing: 8) {
      if searching {
        Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
        TextField("Name, address or port", text: $search).textFieldStyle(.plain)
          .focused($searchFocused).onAppear { searchFocused = true }
          .onSubmit { if matches.count == 1 { selected = matches.first?.id } }
        Button(action: refresh) { Image(systemName: "arrow.clockwise") }
          .buttonStyle(.plain).help("Refresh services").accessibilityLabel("Refresh services")
        Button {
          search = ""
          searching = false
        } label: {
          Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
        }.buttonStyle(.plain).accessibilityLabel("Close search")
      } else {
        Text(directory.services.count == 1 ? "1 service" : "\(directory.services.count) services")
          .font(.system(size: 12, weight: .medium)).foregroundStyle(.secondary)
        Spacer()
        Button { searching = true } label: {
          Image(systemName: "magnifyingglass").foregroundStyle(.secondary).frame(width: 22, height: 22)
        }.buttonStyle(.plain).help("Search services").accessibilityLabel("Search services")
      }
    }.frame(height: 24)

    let count = min(directory.services.count, 6)
    let expanded = matches.first { $0.id == selected }
    let extra = expanded.map { 28 + 23 * $0.addresses.count } ?? 0
    ScrollView {
      if matches.isEmpty {
        hint("No matching services").padding(.vertical, 6)
      } else {
        rows(matches, in: directory).padding(.horizontal, 8)
      }
    }
    .frame(height: CGFloat(count * 28 + extra))
    .padding(.horizontal, -8)
    .scrollBounceBehavior(.basedOnSize)
  }

  private func rows(_ services: [ServiceDirectory.Service], in directory: ServiceDirectory) -> some View {
    LazyVStack(alignment: .leading, spacing: 0) {
      ForEach(services) { service in
        let expanded = selected == service.id
        Button { selected = expanded ? nil : service.id } label: {
          HStack {
            Text(service.name).lineLimit(expanded ? nil : 1).truncationMode(.middle)
              .fontWeight(expanded ? .semibold : .regular)
              .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            Image(systemName: expanded ? "chevron.down" : "chevron.right")
              .font(.caption.bold()).foregroundStyle(.secondary)
          }.frame(minHeight: 28).contentShape(Rectangle())
        }
        .buttonStyle(RowStyle()).help(service.name)
        .accessibilityValue(expanded ? "Expanded" : "Collapsed")
        if expanded {
          VStack(alignment: .leading, spacing: 7) {
            Text(service.access).font(.system(size: 12)).foregroundStyle(.secondary)
              .fixedSize(horizontal: false, vertical: true)
            ForEach(service.addresses, id: \.self) { value in
              CopyValue(text: value) { directory.current(for: model.heartbeat) }
            }
          }.padding(.bottom, 10)
        }
      }
    }
  }
}
