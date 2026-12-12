import Foundation

enum Runtime {
  static let executable = URL(
    fileURLWithPath: "/Library/Application Support/Laneway/Mac/lanewayd-rs")
  static let home = FileManager.default.homeDirectoryForCurrentUser
  static let profiles = home.appendingPathComponent(
    "Library/Application Support/Laneway/Mac/profiles")

  enum Failure: Error { case installation, operation }

  static func command(_ arguments: [String]) throws -> Process {
    // Never run a substituted binary, even for an unprivileged request containing an invitation.
    var current = executable
    while current.path != "/" {
      let attributes = try FileManager.default.attributesOfItem(atPath: current.path)
      let kind: FileAttributeType = current == executable ? .typeRegular : .typeDirectory
      guard attributes[.type] as? FileAttributeType == kind,
        attributes[.ownerAccountID] as? Int == 0,
        let permissions = attributes[.posixPermissions] as? Int,
        permissions & 0o022 == 0
      else { throw Failure.installation }
      current.deleteLastPathComponent()
    }
    let task = Process()
    task.executableURL = executable
    task.arguments = ["_client"] + arguments
    task.environment = [
      "HOME": home.path, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
      "LANEWAY_PROFILE_DIR": profiles.path, "TMPDIR": "/private/tmp",
    ]
    task.standardError = FileHandle.nullDevice
    return task
  }

  static func request(_ arguments: [String], data: Data = Data()) async throws -> Data {
    try await Task.detached {
      let task = try command(arguments)
      let input = Pipe()
      let output = Pipe()
      task.standardInput = input
      task.standardOutput = output
      try task.run()
      try input.fileHandleForWriting.write(contentsOf: data)
      try input.fileHandleForWriting.close()
      let result = try output.fileHandleForReading.readToEnd() ?? Data()
      task.waitUntilExit()
      guard task.terminationStatus == 0 else { throw Failure.operation }
      return result
    }.value
  }
}
