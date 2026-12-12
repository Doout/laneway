import Foundation
import CryptoKit

// This executable stands in for the runtime. No private routes or logins are needed.
enum Runtime {
  static func request(_ arguments: [String], data: Data = Data()) async throws -> Data {
    if arguments == ["desktop", "join"] { return Data() }
    precondition(arguments == ["desktop", "profiles"])
    return Data(#"["one.example","two.example","lost.example"]"#.utf8)
  }

  static func command(_ arguments: [String]) throws -> Process {
    precondition(arguments.prefix(2) == ["desktop", "connect"])
    let task = Process()
    task.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
    task.arguments = [arguments[2]]
    return task
  }
}

@main struct ConnectionTests {
  @MainActor static func main() async throws {
    if CommandLine.arguments.count == 3 {
      let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 17, count: 32))
      let model = Connection(pairing: Pairing(key: key))
      let fingerprint = CommandLine.arguments[2]
      await model.load()
      model.acceptLink(CommandLine.arguments[1])
      precondition(model.invitation?.fingerprint == fingerprint)
      model.join()
      precondition(model.phase == .idle && model.invitation != nil)
      model.confirmedFingerprint = "another invitation"
      model.join()
      precondition(model.phase == .idle && model.invitation != nil)
      model.confirmedFingerprint = fingerprint
      model.resetPairing()
      precondition(model.confirmedFingerprint == nil && model.invitation == nil)
      model.acceptLink(CommandLine.arguments[1])
      precondition(model.invitation == nil)
      let verified = Connection(pairing: Pairing(key: key))
      await verified.load()
      verified.acceptLink(CommandLine.arguments[1])
      verified.confirmedFingerprint = fingerprint
      verified.join()
      precondition(verified.phase == .joining && verified.confirmedFingerprint == nil)
      print("Invitation confirmation and cancellation checks passed")
      return
    }
    if CommandLine.arguments.count == 2 {
      let domain = CommandLine.arguments[1]
      if domain == "lost.example" { exit(1) }
      let now = Int(Date.now.timeIntervalSince1970)
      let status: [String: Any] = [
        "path": "direct", "observed": now, "until": now + 60, "routes": 1, "device": domain,
      ]
      try FileHandle.standardOutput.write(contentsOf: JSONSerialization.data(withJSONObject: status))
      try FileHandle.standardOutput.write(contentsOf: Data([10]))
      _ = try FileHandle.standardInput.readToEnd()
      exit(domain == "one.example" ? 0 : 1)
    }
    let model = Connection()
    await model.load()
    precondition(model.networks.count == 3)
    for domain in model.networks {
      model.selected = domain
      var stopped: Bool?
      model.onStopped = { stopped = $0 }
      model.connect()
      if domain != "lost.example" {
        try await waitUntil { model.phase == .active }
        precondition(model.heartbeat?.device == domain)
        model.sleepChanged(true)
        precondition(model.heartbeat == nil && model.phase == .recovering)
        model.sleepChanged(false)
        precondition(model.phase == .recovering)
        model.stop()
      }
      try await waitUntil { stopped != nil }
      precondition(model.phase == .idle && model.heartbeat == nil)
      precondition(stopped == (domain == "one.example"))
      precondition((model.message == nil) == (domain == "one.example"))
    }
    print("Mac runtime ownership, sleep and cleanup checks passed")
  }

  @MainActor static func waitUntil(_ ready: () -> Bool) async throws {
    for _ in 0..<500 {
      if ready() { return }
      try await Task.sleep(for: .milliseconds(10))
    }
    fatalError("Menu did not reach the expected state")
  }
}
