import CryptoKit
import Foundation

extension Data {
  fileprivate var urlSafe: String {
    base64EncodedString().replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
  }
}

/// Keep the private key in memory until the user joins or cancels.
struct Pairing {
  let key: P256.KeyAgreement.PrivateKey
  init(key: P256.KeyAgreement.PrivateKey = .init()) { self.key = key }

  var code: String { "mac1." + key.publicKey.x963Representation.urlSafe }

  var verification: String {
    SHA256.hash(data: key.publicKey.x963Representation).prefix(6).map { String(format: "%02X", $0) }
      .joined()
  }

  enum Failure: Error { case invalid, expired }

  struct Invitation {
    let data: Data
    let domain: String
    let fingerprint: String
    let expiry: Date
  }

  private struct Header: Decodable {
    let domain: String
    let expires: Int
  }

  func open(_ link: String, now: Date = .now) throws -> Invitation {
    let prefix = "laneway://join/v1/"
    guard link.utf8.count < 3072, link.hasPrefix(prefix) else { throw Failure.invalid }
    let encoded = String(link.dropFirst(prefix.count))
    let base64 = encoded.replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    guard
      let bytes = Data(
        base64Encoded: base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4)),
      bytes.count > 93, bytes.urlSafe == encoded
    else { throw Failure.invalid }
    let sender = try P256.KeyAgreement.PublicKey(x963Representation: bytes.prefix(65))
    let secret = try key.sharedSecretFromKeyAgreement(with: sender)
    let symmetric = secret.hkdfDerivedSymmetricKey(
      using: SHA256.self, salt: bytes.prefix(65),
      sharedInfo: Data("laneway.mac.invite.v1".utf8), outputByteCount: 32)
    let box = try AES.GCM.SealedBox(combined: bytes.dropFirst(65))
    let payload = try AES.GCM.open(box, using: symmetric)
    let header = try JSONDecoder().decode(Header.self, from: payload)
    guard header.domain.utf8.count <= 259,
      header.domain.wholeMatch(of: /[a-z0-9.\-]+(:[0-9]{1,5})?/) != nil
    else { throw Failure.invalid }
    let expiry = Date(timeIntervalSince1970: Double(header.expires))
    guard expiry > now, expiry.timeIntervalSince(now) <= 960 else { throw Failure.expired }
    let fingerprint = SHA256.hash(data: bytes).prefix(6).map { String(format: "%02X", $0) }.joined()
    return Invitation(
      data: payload, domain: header.domain, fingerprint: fingerprint, expiry: expiry)
  }
}

struct Heartbeat: Decodable {
  let path: String
  let routes: Int?
  let until: Int?
  var observed: Int?
  var network: String?
  var device: String?
  var version: String?
  var addresses: [String]?
  var prefixes: [String]?
  var configurationExpiry: Int?
  var certificateExpiry: Int?
  var sessionExpiry: Int?
  var renewalDue: Bool?

  var transport: String {
    switch path {
    case "direct": return "Direct"
    case "relay-quic": return "Relay (QUIC)"
    case "tcp-fallback": return "Relay (TCP fallback)"
    default: return "Unavailable"
    }
  }

  var supportSummary: String {
    let release = version.flatMap { $0.wholeMatch(of: /[0-9]+\.[0-9]+\.[0-9]+/) == nil ? nil : $0 }
    let renewal = renewalDue.map { $0 ? "Due" : "Not due" } ?? "Unknown"
    return """
      Laneway for Mac
      Version \(release ?? "Unavailable")
      Path \(transport)
      Selected routes \(routes.map(String.init) ?? "Unknown")
      Certificate renewal \(renewal)
      """
  }

  func valid(at date: Date, since wake: Date = .distantPast) -> Bool {
    guard let observed, let until, let routes, routes >= 0,
      ["direct", "relay-quic", "tcp-fallback"].contains(path)
    else { return false }
    let sample = Date(timeIntervalSince1970: Double(observed))
    let age = date.timeIntervalSince(sample)
    guard sample >= wake, age >= 0, age < 4 else { return false }
    let deadlines = [until, configurationExpiry, certificateExpiry, sessionExpiry == 0 ? nil : sessionExpiry]
    return deadlines.compactMap { $0 }.allSatisfy { Double($0) > date.timeIntervalSince1970 }
  }
}
