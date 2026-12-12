import CryptoKit
import Foundation

@main struct Tests {
  static func main() throws {
    // The round-trip test uses a fixed key across two Swift processes.
    let pairing = try Pairing(
      key: P256.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 17, count: 32)))
    if CommandLine.arguments.count == 1 {
      print(pairing.code, pairing.verification)
      return
    }
    let link = CommandLine.arguments[1]
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let invitation = try pairing.open(link, now: now)
    precondition(invitation.domain == "lane.example.org")
    precondition(invitation.fingerprint == CommandLine.arguments[2])
    precondition((try? Pairing().open(link, now: now)) == nil)
    precondition((try? pairing.open(link, now: invitation.expiry)) == nil)
    for bad in [
      link + "?x", link + "#", String(link.dropLast()),
      link.replacingOccurrences(of: "v1/", with: "v2/"),
      String(link.dropLast(4)) + "AAAA",
    ] {
      precondition((try? pairing.open(bad, now: now)) == nil)
    }
    let report = Heartbeat(path: "relay-quic", routes: 1, until: 1_800_000_001)
    precondition(report.valid(at: now))
    let data = Data(
      #"{"path":"tcp-fallback","routes":1,"until":1800000001,"network":"private","device":"laptop","addresses":["10.1.1.1"],"prefixes":["10.0.0.0/8"],"version":"0.4.0","renewalDue":true}"#
        .utf8)
    let detail = try JSONDecoder().decode(Heartbeat.self, from: data)
    precondition(detail.valid(at: now))
    precondition(detail.supportSummary.contains("TCP fallback"))
    precondition(detail.supportSummary.contains("0.4.0"))
    for secret in ["private", "laptop", "10.1.1.1", "10.0.0.0"] {
      precondition(!detail.supportSummary.contains(secret))
    }
    precondition(!report.valid(at: now.addingTimeInterval(1)))
    precondition(!Heartbeat(path: "waiting", routes: 1, until: 1_800_000_005).valid(at: now))
    print("Mac pairing and connection state passed")
  }
}
