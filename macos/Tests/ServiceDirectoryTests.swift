import Foundation

@main struct ServiceDirectoryTests {
  static func main() throws {
    let data = Data("""
      {"network":"work","device":"mac","expires":1800000020,"services":[
        {"id":"a","name":"Studio / Files","addresses":["100.96.0.2","fd00::2"],
         "protocol":"tcp","ports":[{"first":445,"last":445},{"first":8000,"last":8010}]},
        {"id":"b","name":"Studio / Library","addresses":["100.96.0.3"],
         "protocol":"any","ports":[]}
      ]}
      """.utf8)
    let directory = try JSONDecoder().decode(ServiceDirectory.self, from: data)
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    var report = Heartbeat(path: "direct", routes: 1, until: 1_800_000_100,
      observed: 1_800_000_000, network: "work", device: "mac")
    precondition(directory.current(for: report, at: now))
    precondition(!directory.current(for: nil, at: now))
    precondition(!directory.current(for: report, at: now.addingTimeInterval(4)))
    report.device = "other"
    precondition(!directory.current(for: report, at: now))
    report.device = "mac"
    report.network = "home"
    precondition(!directory.current(for: report, at: now))
    report.network = "work"
    report.observed = 1_800_000_019
    precondition(directory.current(for: report, at: now.addingTimeInterval(19)))
    precondition(!directory.current(for: report, at: now.addingTimeInterval(20)))
    precondition(directory.matching(" ").count == 2)
    precondition(directory.matching(" files ").first?.access == "TCP 445, 8000-8010")
    precondition(directory.matching("Library").first?.access == "All protocols")
    precondition(directory.matching("fd00::2").count == 1)
    precondition(directory.matching("445").count == 1)
    precondition(directory.matching("8005").count == 1)
    precondition(directory.matching("unknown").isEmpty)
    precondition(!report.supportSummary.contains("Studio"))
    print("Private service search, scope and expiry checks passed")
  }
}
