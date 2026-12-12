import Foundation

struct ServiceDirectory: Decodable {
  struct Service: Decodable, Identifiable {
    struct Port: Decodable {
      let first: UInt16
      let last: UInt16
      var label: String { first == last ? String(first) : "\(first)-\(last)" }
    }

    let id: String
    let name: String
    let addresses: [String]
    let `protocol`: String
    let ports: [Port]

    var access: String {
      if self.protocol == "any" { return "All protocols" }
      let transport = self.protocol.uppercased()
      guard !ports.isEmpty else { return transport }
      return transport + " " + ports.map(\.label).joined(separator: ", ")
    }
  }

  let network: String
  let device: String
  let expires: Int
  let services: [Service]

  func current(for heartbeat: Heartbeat?, at now: Date = .now) -> Bool {
    guard let heartbeat, heartbeat.valid(at: now), heartbeat.network == network,
      heartbeat.device == device else { return false }
    let remaining = Double(expires) - now.timeIntervalSince1970
    return remaining > 0 && remaining <= 30
  }

  func matching(_ query: String) -> [Service] {
    let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !term.isEmpty else { return services }
    let port = UInt16(term)
    return services.filter { item in
      item.name.localizedCaseInsensitiveContains(term)
        || item.access.localizedCaseInsensitiveContains(term)
        || item.ports.contains { range in
          guard let port else { return false }
          return port >= range.first && port <= range.last
        }
        || item.addresses.contains { $0.localizedCaseInsensitiveContains(term) }
    }
  }
}
