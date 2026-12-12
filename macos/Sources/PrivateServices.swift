import SwiftUI

struct PrivateServices: View {
  @ObservedObject var model: Connection
  @ViewState private var directory: ServiceDirectory?
  @ViewState private var failed = false
  @ViewState private var search = ""
  @ViewState private var revision = 0

  var body: some View {
    VStack(spacing: 0) {
      HStack(spacing: 8) {
        Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
        TextField("Search by name, address or port", text: $search).textFieldStyle(.plain)
        if !search.isEmpty {
          Button { search = "" } label: { Image(systemName: "xmark.circle.fill") }
            .buttonStyle(.plain).accessibilityLabel("Clear search")
        }
        Button(action: refresh) { Image(systemName: "arrow.clockwise").frame(width: 24, height: 24) }
          .buttonStyle(.plain).help("Refresh services").accessibilityLabel("Refresh services")
          .disabled(directory == nil && !failed)
      }
      .padding(.horizontal, 18).padding(.vertical, 9)
      Divider()
      Group {
        if failed {
          VStack(spacing: 12) {
            Text("Could not load services").font(.headline)
            hint("Check your connection and try again.")
            Button("Try again", action: refresh)
          }
        } else if let directory, directory.current(for: model.heartbeat) {
          results(directory)
        } else {
          ProgressView("Checking access…").controlSize(.small)
        }
      }
      .frame(maxWidth: .infinity, minHeight: 264, maxHeight: 264)
    }
    .task(id: revision) { await load() }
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
    if directory.services.isEmpty {
      VStack(spacing: 8) {
        Text("No services shared yet").font(.headline)
        hint("Ask your administrator to share a service with this Mac.")
      }.multilineTextAlignment(.center).padding(24)
    } else if matches.isEmpty {
      VStack(spacing: 8) {
        Text("No matching services").font(.headline)
        Button("Clear search") { search = "" }.buttonStyle(.link)
      }
    } else {
      ScrollView {
        LazyVStack(alignment: .leading, spacing: 0) {
          ForEach(matches) { item in
            VStack(alignment: .leading, spacing: 6) {
              Text(item.name).font(.headline).fixedSize(horizontal: false, vertical: true)
              ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline) {
                  access(item)
                  Spacer(minLength: 8)
                  addresses(item, in: directory)
                }
                VStack(alignment: .leading, spacing: 6) {
                  access(item)
                  addresses(item, in: directory)
                }
              }
            }.padding(.vertical, 12)
            Divider()
          }
        }.padding(.horizontal, 18)
      }
    }
  }

  private func access(_ item: ServiceDirectory.Service) -> some View {
    Text(item.access).font(.system(size: 12)).foregroundStyle(.primary.opacity(0.74))
      .fixedSize(horizontal: false, vertical: true)
  }

  private func addresses(_ item: ServiceDirectory.Service, in directory: ServiceDirectory) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      ForEach(item.addresses, id: \.self) { value in
        CopyValue(text: value) { directory.current(for: model.heartbeat) }
      }
    }
  }
}
